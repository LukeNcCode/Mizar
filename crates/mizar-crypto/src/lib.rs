use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use mizar_format::{Codec, SectionType};
use rand_core::{OsRng, RngCore};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Security upper bound on KDF memory (2 GiB) to prevent memory-exhaustion DoS from untrusted headers.
pub const MAX_KDF_MEM_KIB: u32 = 2 * 1024 * 1024;
pub const MIN_KDF_MEM_KIB: u32 = 256;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid Argon2id KDF parameters: {0}")]
    InvalidKdfParams(String),
    #[error("key derivation failed: {0}")]
    KdfFailed(String),
    #[error("wrong password or corrupted archive header")]
    WrongPassword,
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decryption failed (wrong password or data tampered)")]
    DecryptionFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfPreset {
    /// Standard desktop protection: 64 MiB RAM, 3 iterations, 4 lanes.
    Standard,
    /// High-security cold archival protection: 256 MiB RAM, 4 iterations, 4 lanes.
    High,
    /// Lightweight preset strictly for fast unit/integration tests.
    TestFast,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub mem_kib: u32,
    pub iters: u32,
    pub parallel: u32,
}

impl KdfPreset {
    pub fn params(self) -> KdfParams {
        match self {
            Self::Standard => KdfParams {
                mem_kib: 64 * 1024,
                iters: 3,
                parallel: 4,
            },
            Self::High => KdfParams {
                mem_kib: 256 * 1024,
                iters: 4,
                parallel: 4,
            },
            Self::TestFast => KdfParams {
                mem_kib: 1024,
                iters: 1,
                parallel: 1,
            },
        }
    }
}

impl KdfParams {
    pub fn validate(self) -> Result<(), CryptoError> {
        if self.mem_kib < MIN_KDF_MEM_KIB || self.mem_kib > MAX_KDF_MEM_KIB {
            return Err(CryptoError::InvalidKdfParams(format!(
                "mem_kib={} outside safe range [{}..={}]",
                self.mem_kib, MIN_KDF_MEM_KIB, MAX_KDF_MEM_KIB
            )));
        }
        if self.iters == 0 || self.iters > 64 {
            return Err(CryptoError::InvalidKdfParams(format!(
                "iters={} outside safe range [1..=64]",
                self.iters
            )));
        }
        if self.parallel == 0 || self.parallel > 64 {
            return Err(CryptoError::InvalidKdfParams(format!(
                "parallel={} outside safe range [1..=64]",
                self.parallel
            )));
        }
        Ok(())
    }
}

pub fn generate_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn generate_nonce() -> [u8; 24] {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Domain-separated derived keys kept in memory with automatic zeroization on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKeys {
    salt: [u8; 16],
    verify_key: [u8; 32],
    chunk_key: [u8; 32],
    meta_key: [u8; 32],
}

impl MasterKeys {
    pub fn derive(
        password: &[u8],
        salt: [u8; 16],
        params: KdfParams,
    ) -> Result<Self, CryptoError> {
        params.validate()?;
        let argon_params = Params::new(params.mem_kib, params.iters, params.parallel, Some(32))
            .map_err(|e| CryptoError::InvalidKdfParams(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

        let mut master = [0u8; 32];
        argon2
            .hash_password_into(password, &salt, &mut master)
            .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;

        let verify_key = blake3::derive_key("mizar v1 key verifier", &master);
        let chunk_key = blake3::derive_key("mizar v1 chunk aead", &master);
        let meta_key = blake3::derive_key("mizar v1 metadata aead", &master);
        master.zeroize();

        Ok(Self {
            salt,
            verify_key,
            chunk_key,
            meta_key,
        })
    }

    /// Computes the keyed BLAKE3 header verifier binding all header metadata fields (`0..48`),
    /// preventing tampering with `encryption_mode`, `tier`, `flags`, `kdf_*`, `salt`, or `created_at`.
    pub fn key_verifier_for_header(&self, header_prefix_48: &[u8; 48]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.verify_key);
        hasher.update(b"mizar-v1-hdr-mac");
        hasher.update(header_prefix_48);
        *hasher.finalize().as_bytes()
    }

    /// Constant-time check against the authenticated header key verifier.
    pub fn verify_header(
        &self,
        header_prefix_48: &[u8; 48],
        expected: &[u8; 32],
    ) -> Result<(), CryptoError> {
        let actual = self.key_verifier_for_header(header_prefix_48);
        let mut diff = 0u8;
        for (a, b) in actual.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(CryptoError::WrongPassword)
        }
    }

    /// Computes a keyed BLAKE3-256 MAC over the archive header, metadata sections, and snapshot chain link.
    /// Prevents active attackers from forging `SnapshotFooter`, swapping manifests, or tampering with
    /// filenames/history links even in `ContentOnly` mode.
    pub fn compute_root_mac(
        &self,
        header: &[u8; 96],
        ct_section: &[u8],
        mf_section: &[u8],
        idx_dir_section: &[u8],
        prev_footer_offset: u64,
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.verify_key);
        hasher.update(b"mizar-v1-root-mac");
        hasher.update(header);
        hasher.update(blake3::hash(ct_section).as_bytes());
        hasher.update(blake3::hash(mf_section).as_bytes());
        hasher.update(blake3::hash(idx_dir_section).as_bytes());
        hasher.update(&prev_footer_offset.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    fn build_chunk_aad(&self, chunk_id: u32, codec: Codec, raw_len: u32) -> [u8; 30] {
        let mut aad = [0u8; 30];
        aad[0..16].copy_from_slice(&self.salt);
        aad[16..21].copy_from_slice(b"chunk");
        aad[21..25].copy_from_slice(&chunk_id.to_le_bytes());
        aad[25] = codec as u8;
        aad[26..30].copy_from_slice(&raw_len.to_le_bytes());
        aad
    }

    fn build_section_aad(
        &self,
        section_type: SectionType,
        section_index: u32,
        codec: Codec,
        raw_len: u32,
    ) -> [u8; 33] {
        let mut aad = [0u8; 33];
        aad[0..16].copy_from_slice(&self.salt);
        aad[16..23].copy_from_slice(b"section");
        aad[23] = section_type as u8;
        aad[24..28].copy_from_slice(&section_index.to_le_bytes());
        aad[28] = codec as u8;
        aad[29..33].copy_from_slice(&raw_len.to_le_bytes());
        aad
    }

    pub fn encrypt_chunk(
        &self,
        chunk_id: u32,
        codec: Codec,
        raw_len: u32,
        compressed: &[u8],
    ) -> Result<([u8; 24], Vec<u8>), CryptoError> {
        let cipher = XChaCha20Poly1305::new((&self.chunk_key).into());
        let nonce_bytes = generate_nonce();
        let aad = self.build_chunk_aad(chunk_id, codec, raw_len);
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: compressed,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;
        Ok((nonce_bytes, ciphertext))
    }

    pub fn decrypt_chunk(
        &self,
        chunk_id: u32,
        codec: Codec,
        raw_len: u32,
        nonce: &[u8; 24],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let cipher = XChaCha20Poly1305::new((&self.chunk_key).into());
        let aad = self.build_chunk_aad(chunk_id, codec, raw_len);
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)
    }

    pub fn encrypt_section(
        &self,
        section_type: SectionType,
        section_index: u32,
        codec: Codec,
        raw_len: u32,
        compressed: &[u8],
    ) -> Result<([u8; 24], Vec<u8>), CryptoError> {
        let cipher = XChaCha20Poly1305::new((&self.meta_key).into());
        let nonce_bytes = generate_nonce();
        let aad = self.build_section_aad(section_type, section_index, codec, raw_len);
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: compressed,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;
        Ok((nonce_bytes, ciphertext))
    }

    pub fn decrypt_section(
        &self,
        section_type: SectionType,
        section_index: u32,
        codec: Codec,
        raw_len: u32,
        nonce: &[u8; 24],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let cipher = XChaCha20Poly1305::new((&self.meta_key).into());
        let aad = self.build_section_aad(section_type, section_index, codec, raw_len);
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip_and_tamper_detection() {
        let salt = generate_salt();
        let keys = MasterKeys::derive(b"secret-pass", salt, KdfPreset::TestFast.params()).unwrap();
        let mut hdr_prefix = [0u8; 48];
        hdr_prefix[24..40].copy_from_slice(&salt);
        let verifier = keys.key_verifier_for_header(&hdr_prefix);
        assert!(keys.verify_header(&hdr_prefix, &verifier).is_ok());

        // Flipping any bit in header prefix (e.g. encryption_mode) must fail verification!
        let mut tampered_hdr = hdr_prefix;
        tampered_hdr[9] ^= 1;
        assert!(keys.verify_header(&tampered_hdr, &verifier).is_err());

        let wrong = MasterKeys::derive(b"wrong-pass", salt, KdfPreset::TestFast.params()).unwrap();
        assert!(wrong.verify_header(&hdr_prefix, &verifier).is_err());

        let (nonce, mut ct) = keys.encrypt_chunk(7, Codec::Zstd, 128, b"hello mizar").unwrap();
        let pt = keys.decrypt_chunk(7, Codec::Zstd, 128, &nonce, &ct).unwrap();
        assert_eq!(pt, b"hello mizar");

        // Swapping chunk_id fails AAD verification!
        assert!(keys.decrypt_chunk(8, Codec::Zstd, 128, &nonce, &ct).is_err());
        // Flipping 1 bit fails Poly1305 tag!
        ct[0] ^= 0x01;
        assert!(keys.decrypt_chunk(7, Codec::Zstd, 128, &nonce, &ct).is_err());
    }
}
