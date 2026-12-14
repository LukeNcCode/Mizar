use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Cursor, Read};
use rayon::prelude::*;
use regex_syntax::hir::{Hir, HirKind, Literal};
use roaring::RoaringBitmap;
use thiserror::Error;

/// Default number of hash-partitioned index buckets (enables localized reads & future HTTP Range search).
pub const DEFAULT_NUM_BUCKETS: u32 = 64;

#[derive(Debug, Error)]
pub enum IndexError {
    #[error("invalid index bucket binary format: {0}")]
    Malformed(String),
    #[error("invalid regular expression: {0}")]
    InvalidRegex(#[from] regex::Error),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Canonical 64-bit key for index features:
/// - Tag `0`: 3-byte ASCII/UTF-8 lowercase trigram (`(0 << 56) | b0<<16 | b1<<8 | b2`)
/// - Tag `1`: 2-char CJK/non-ASCII Unicode bigram (`(1 << 56) | c0<<24 | c1`)
/// - Tag `2`: single CJK/non-ASCII Unicode char (`(2 << 56) | c0`) for 1-char Chinese searches!
#[inline]
fn ascii_trigram_key(b0: u8, b1: u8, b2: u8) -> u64 {
    ((b0.to_ascii_lowercase() as u64) << 16)
        | ((b1.to_ascii_lowercase() as u64) << 8)
        | (b2.to_ascii_lowercase() as u64)
}

#[inline]
fn unicode_bigram_key(c0: char, c1: char) -> u64 {
    (1u64 << 56) | (((c0 as u32 as u64) & 0x00FF_FFFF) << 24) | ((c1 as u32 as u64) & 0x00FF_FFFF)
}

#[inline]
fn unicode_unigram_key(c0: char) -> u64 {
    (2u64 << 56) | ((c0 as u32 as u64) & 0x00FF_FFFF)
}

#[inline]
pub fn bucket_for_gram(gram: u64, num_buckets: u32) -> u32 {
    // SplitMix64 avalanche so grams spread evenly across buckets
    let mut z = gram.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z % (num_buckets.max(1) as u64)) as u32
}

const ASCII_LOWER: [u8; 128] = {
    let mut t = [0u8; 128];
    let mut i = 0usize;
    while i < 128 {
        t[i] = if i >= b'A' as usize && i <= b'Z' as usize {
            (i as u8) + 32
        } else {
            i as u8
        };
        i += 1;
    }
    t
};

const ASCII_IS_WS: [bool; 128] = {
    let mut t = [false; 128];
    t[b'\t' as usize] = true;
    t[b'\n' as usize] = true;
    t[0x0C] = true;
    t[b'\r' as usize] = true;
    t[b' ' as usize] = true;
    t
};

/// L2-cache-resident 256 KiB flat bitset extractor for ASCII trigrams + Unicode CJK bigrams/unigrams.
/// Eliminates SipHash per-trigram hashing and skips UTF-8 char decoding on pure-ASCII chunks (~30x faster).
pub struct GramExtractor {
    ascii_bits: Box<[u64; 32768]>, // 128^3 = 2,097,152 bits = 256 KiB
    dirty_words: Vec<u16>,
    unicode_grams: Vec<u64>,
}

impl Default for GramExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl GramExtractor {
    pub fn new() -> Self {
        Self {
            ascii_bits: vec![0u64; 32768].into_boxed_slice().try_into().unwrap(),
            dirty_words: Vec::with_capacity(4096),
            unicode_grams: Vec::new(),
        }
    }

    /// Extracts all unique indexable grams from `text` into `out` (appends unique grams for this chunk).
    pub fn extract_into_vec(&mut self, text: &str, out: &mut Vec<u64>) {
        let bytes = text.as_bytes();
        let all_ascii = bytes.is_ascii();

        if bytes.len() >= 3 {
            let bits = self.ascii_bits.as_mut_slice();
            if all_ascii {
                let mut l0 = ASCII_LOWER[(bytes[0] & 0x7F) as usize] as usize;
                let mut l1 = ASCII_LOWER[(bytes[1] & 0x7F) as usize] as usize;
                let mut w0 = ASCII_IS_WS[(bytes[0] & 0x7F) as usize];
                let mut w1 = ASCII_IS_WS[(bytes[1] & 0x7F) as usize];
                for &raw_b in &bytes[2..] {
                    let b = (raw_b & 0x7F) as usize;
                    let l2 = ASCII_LOWER[b] as usize;
                    let w2 = ASCII_IS_WS[b];
                    if !(w0 & w1 & w2) {
                        let idx = (l0 << 14) | (l1 << 7) | l2;
                        let word_idx = idx >> 6;
                        let mask = 1u64 << (idx & 63);
                        let slot = &mut bits[word_idx];
                        let old = *slot;
                        if old == 0 {
                            self.dirty_words.push(word_idx as u16);
                        }
                        *slot = old | mask;
                    }
                    l0 = l1;
                    l1 = l2;
                    w0 = w1;
                    w1 = w2;
                }
            } else {
                for w in bytes.windows(3) {
                    if (w[0] | w[1] | w[2]) < 0x80 {
                        let b0 = w[0] as usize;
                        let b1 = w[1] as usize;
                        let b2 = w[2] as usize;
                        if !(ASCII_IS_WS[b0] & ASCII_IS_WS[b1] & ASCII_IS_WS[b2]) {
                            let idx = ((ASCII_LOWER[b0] as usize) << 14)
                                | ((ASCII_LOWER[b1] as usize) << 7)
                                | (ASCII_LOWER[b2] as usize);
                            let word_idx = idx >> 6;
                            let mask = 1u64 << (idx & 63);
                            let slot = &mut bits[word_idx];
                            let old = *slot;
                            if old == 0 {
                                self.dirty_words.push(word_idx as u16);
                            }
                            *slot = old | mask;
                        }
                    }
                }
            }

            // Drain dirty words and reset bitset to all-zero in O(unique words)
            for &word_idx_u16 in &self.dirty_words {
                let word_idx = word_idx_u16 as usize;
                let mut word = bits[word_idx];
                bits[word_idx] = 0;
                let base = word_idx << 6;
                while word != 0 {
                    let tz = word.trailing_zeros() as usize;
                    word &= word - 1;
                    let idx = base | tz;
                    let l0 = ((idx >> 14) & 0x7F) as u64;
                    let l1 = ((idx >> 7) & 0x7F) as u64;
                    let l2 = (idx & 0x7F) as u64;
                    out.push((l0 << 16) | (l1 << 8) | l2);
                }
            }
            self.dirty_words.clear();
        }

        // Skip UTF-8 char decoding completely on pure-ASCII chunks!
        if !all_ascii {
            self.unicode_grams.clear();
            let mut prev_non_ascii: Option<char> = None;
            for ch in text.chars() {
                if !ch.is_ascii() {
                    let lower = ch.to_lowercase().next().unwrap_or(ch);
                    self.unicode_grams.push(unicode_unigram_key(lower));
                    if let Some(p) = prev_non_ascii {
                        self.unicode_grams.push(unicode_bigram_key(p, lower));
                    }
                    prev_non_ascii = Some(lower);
                } else {
                    prev_non_ascii = None;
                }
            }
            if !self.unicode_grams.is_empty() {
                self.unicode_grams.sort_unstable();
                self.unicode_grams.dedup();
                out.extend_from_slice(&self.unicode_grams);
                self.unicode_grams.clear();
            }
        }
    }
}

/// Extracts all indexable grams (ASCII trigrams + CJK/Unicode bigrams & unigrams) from a UTF-8 text chunk.
pub fn extract_grams_into(text: &str, out: &mut HashSet<u64>) {
    let mut ext = GramExtractor::new();
    let mut tmp = Vec::with_capacity(1024);
    ext.extract_into_vec(text, &mut tmp);
    out.reserve(tmp.len());
    out.extend(tmp);
}

/// Extracts query grams required for an exact substring literal match.
/// Returns empty vec if literal is too short (e.g., 1-2 ASCII chars) -> triggers safe full-text-chunk scan fallback.
pub fn query_grams_for_literal(query: &str) -> Vec<u64> {
    let mut grams = Vec::new();
    let bytes = query.as_bytes();

    // Collect ASCII trigrams inside the literal
    if bytes.len() >= 3 {
        for w in bytes.windows(3) {
            if w[0] < 0x80 && w[1] < 0x80 && w[2] < 0x80 {
                if !(w[0].is_ascii_whitespace()
                    && w[1].is_ascii_whitespace()
                    && w[2].is_ascii_whitespace())
                {
                    grams.push(ascii_trigram_key(w[0], w[1], w[2]));
                }
            }
        }
    }

    // Collect non-ASCII bigrams (or unigram if only 1 CJK char)
    let mut non_ascii_run: Vec<char> = Vec::new();
    for ch in query.chars() {
        if !ch.is_ascii() {
            non_ascii_run.push(ch.to_lowercase().next().unwrap_or(ch));
        } else {
            flush_non_ascii_run(&non_ascii_run, &mut grams);
            non_ascii_run.clear();
        }
    }
    flush_non_ascii_run(&non_ascii_run, &mut grams);

    grams.sort_unstable();
    grams.dedup();
    grams
}

fn flush_non_ascii_run(run: &[char], out: &mut Vec<u64>) {
    if run.len() == 1 {
        out.push(unicode_unigram_key(run[0]));
    } else if run.len() >= 2 {
        for w in run.windows(2) {
            out.push(unicode_bigram_key(w[0], w[1]));
        }
    }
}

/// Boolean query plan compiled from either a literal string or a regular expression.
#[derive(Debug, Clone)]
pub enum QueryPlan {
    /// Cannot prune via index (e.g., `.*` or 1-char ASCII) -> scan all text chunks safely.
    ScanAll,
    /// Single gram posting lookup.
    Gram(u64),
    /// Intersection (all sub-plans must match the chunk).
    And(Vec<QueryPlan>),
    /// Union (any sub-plan may match the chunk).
    Or(Vec<QueryPlan>),
}

impl QueryPlan {
    pub fn from_literal(literal: &str) -> Self {
        let grams = query_grams_for_literal(literal);
        if grams.is_empty() {
            Self::ScanAll
        } else if grams.len() == 1 {
            Self::Gram(grams[0])
        } else {
            Self::And(grams.into_iter().map(Self::Gram).collect())
        }
    }

    /// Compiles a regex into a conservative (zero false-negative) gram pruning plan.
    pub fn from_regex(pattern: &str) -> Result<Self, IndexError> {
        let hir = regex_syntax::parse(pattern)
            .map_err(|e| IndexError::InvalidRegex(regex::Error::Syntax(e.to_string())))?;
        Ok(hir_to_plan(&hir))
    }

    pub fn required_buckets(&self, num_buckets: u32) -> HashSet<u32> {
        let mut set = HashSet::new();
        self.collect_buckets(num_buckets, &mut set);
        set
    }

    fn collect_buckets(&self, num_buckets: u32, out: &mut HashSet<u32>) {
        match self {
            Self::ScanAll => {}
            Self::Gram(g) => {
                out.insert(bucket_for_gram(*g, num_buckets));
            }
            Self::And(items) | Self::Or(items) => {
                for item in items {
                    item.collect_buckets(num_buckets, out);
                }
            }
        }
    }

    /// Evaluates the query plan against loaded buckets.
    /// Returns `None` if `ScanAll` is required, or `Some(bitmap)` of candidate chunk IDs.
    pub fn evaluate(&self, buckets: &HashMap<u32, IndexBucket>, num_buckets: u32) -> Option<RoaringBitmap> {
        match self {
            Self::ScanAll => None,
            Self::Gram(g) => {
                let bid = bucket_for_gram(*g, num_buckets);
                let bm = buckets
                    .get(&bid)
                    .and_then(|b| b.postings.get(g))
                    .cloned()
                    .unwrap_or_default();
                Some(bm)
            }
            Self::And(items) => {
                let mut acc: Option<RoaringBitmap> = None;
                for item in items {
                    if let Some(sub) = item.evaluate(buckets, num_buckets) {
                        acc = match acc {
                            None => Some(sub),
                            Some(prev) => Some(prev & sub),
                        };
                        if acc.as_ref().is_some_and(|b| b.is_empty()) {
                            return acc;
                        }
                    }
                }
                acc
            }
            Self::Or(items) => {
                let mut acc = RoaringBitmap::new();
                for item in items {
                    match item.evaluate(buckets, num_buckets) {
                        None => return None, // Any unbounded branch forces ScanAll (zero false negatives)
                        Some(sub) => acc |= sub,
                    }
                }
                Some(acc)
            }
        }
    }
}

fn hir_to_plan(hir: &Hir) -> QueryPlan {
    match hir.kind() {
        HirKind::Literal(Literal(bytes)) => {
            if let Ok(s) = std::str::from_utf8(bytes) {
                QueryPlan::from_literal(s)
            } else {
                QueryPlan::ScanAll
            }
        }
        HirKind::Capture(c) => hir_to_plan(&c.sub),
        HirKind::Concat(subs) => {
            // Merge adjacent literals first so `foo` + `bar` becomes `foobar`!
            let mut merged_plans = Vec::new();
            let mut lit_buf = Vec::new();
            for s in subs {
                if let HirKind::Literal(Literal(b)) = s.kind() {
                    lit_buf.extend_from_slice(b);
                } else {
                    if !lit_buf.is_empty() {
                        if let Ok(st) = std::str::from_utf8(&lit_buf) {
                            let p = QueryPlan::from_literal(st);
                            if !matches!(p, QueryPlan::ScanAll) {
                                merged_plans.push(p);
                            }
                        }
                        lit_buf.clear();
                    }
                    let p = hir_to_plan(s);
                    if !matches!(p, QueryPlan::ScanAll) {
                        merged_plans.push(p);
                    }
                }
            }
            if !lit_buf.is_empty() {
                if let Ok(st) = std::str::from_utf8(&lit_buf) {
                    let p = QueryPlan::from_literal(st);
                    if !matches!(p, QueryPlan::ScanAll) {
                        merged_plans.push(p);
                    }
                }
            }
            match merged_plans.len() {
                0 => QueryPlan::ScanAll,
                1 => merged_plans.pop().unwrap(),
                _ => QueryPlan::And(merged_plans),
            }
        }
        HirKind::Alternation(subs) => {
            let mut plans = Vec::with_capacity(subs.len());
            for s in subs {
                let p = hir_to_plan(s);
                if matches!(p, QueryPlan::ScanAll) {
                    return QueryPlan::ScanAll;
                }
                plans.push(p);
            }
            if plans.is_empty() {
                QueryPlan::ScanAll
            } else {
                QueryPlan::Or(plans)
            }
        }
        HirKind::Repetition(rep) => {
            if rep.min >= 1 {
                hir_to_plan(&rep.sub)
            } else {
                QueryPlan::ScanAll
            }
        }
        _ => QueryPlan::ScanAll,
    }
}

/// One hash-partitioned bucket mapping `gram_key -> RoaringBitmap<ChunkID>`.
#[derive(Debug, Default, Clone)]
pub struct IndexBucket {
    pub postings: BTreeMap<u64, RoaringBitmap>,
}

impl IndexBucket {
    /// Ultra-compact encoding:
    /// - Sorted grams are delta-varint encoded (1-3 bytes per gram instead of 8 bytes).
    /// - Sparse posting lists (<= 16 chunks) use inline delta-varint (3 bytes vs 20+ bytes Roaring header).
    /// - Dense posting lists (> 16 chunks) use RoaringBitmap (tag 0xFF).
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.postings.len() * 6);
        write_varint(&mut out, self.postings.len() as u64);
        let mut prev_gram = 0u64;
        for (&gram, bm) in &self.postings {
            write_varint(&mut out, gram - prev_gram);
            prev_gram = gram;
            let card = bm.len();
            if card <= 16 {
                out.push(card as u8);
                let mut prev_cid = 0u64;
                for cid in bm.iter() {
                    write_varint(&mut out, (cid as u64) - prev_cid);
                    prev_cid = cid as u64;
                }
            } else {
                out.push(0xFF);
                let mut bm_bytes = Vec::new();
                bm.serialize_into(&mut bm_bytes)?;
                write_varint(&mut out, bm_bytes.len() as u64);
                out.extend_from_slice(&bm_bytes);
            }
        }
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self, IndexError> {
        let mut cur = Cursor::new(data);
        let count = read_varint(&mut cur)? as usize;
        if count > 5_000_000 {
            return Err(IndexError::Malformed("excessive postings count".into()));
        }
        let mut postings = BTreeMap::new();
        let mut prev_gram = 0u64;
        for _ in 0..count {
            let delta = read_varint(&mut cur)?;
            let gram = prev_gram
                .checked_add(delta)
                .ok_or_else(|| IndexError::Malformed("gram overflow".into()))?;
            prev_gram = gram;

            let mut tag = [0u8; 1];
            cur.read_exact(&mut tag)?;
            let bm = if tag[0] == 0xFF {
                let len_u64 = read_varint(&mut cur)?;
                let remaining = data.len().saturating_sub(cur.position() as usize);
                if len_u64 > remaining as u64 {
                    return Err(IndexError::Malformed(
                        "roaring bitmap length exceeds remaining bucket bytes".into(),
                    ));
                }
                let len = len_u64 as usize;
                let mut bm_buf = vec![0u8; len];
                cur.read_exact(&mut bm_buf)?;
                RoaringBitmap::deserialize_from(&bm_buf[..])
                    .map_err(|e| IndexError::Malformed(e.to_string()))?
            } else if tag[0] <= 16 {
                let card = tag[0] as usize;
                let mut bm = RoaringBitmap::new();
                let mut prev_cid = 0u64;
                for _ in 0..card {
                    let d = read_varint(&mut cur)?;
                    let cid = prev_cid
                        .checked_add(d)
                        .ok_or_else(|| IndexError::Malformed("chunk_id overflow".into()))?;
                    if cid > u32::MAX as u64 {
                        return Err(IndexError::Malformed("chunk_id exceeds u32::MAX".into()));
                    }
                    prev_cid = cid;
                    bm.insert(cid as u32);
                }
                bm
            } else {
                return Err(IndexError::Malformed(format!(
                    "invalid inline posting list tag: {}",
                    tag[0]
                )));
            };
            postings.insert(gram, bm);
        }
        Ok(Self { postings })
    }
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn read_varint(cur: &mut Cursor<&[u8]>) -> Result<u64, IndexError> {
    let mut out = 0u64;
    let mut shift = 0u32;
    loop {
        let mut b = [0u8; 1];
        cur.read_exact(&mut b)?;
        let byte = b[0];
        if shift >= 64 || (shift == 63 && byte > 1) {
            return Err(IndexError::Malformed("varint overflow".into()));
        }
        out |= ((byte & 0x7F) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Ok(out);
        }
        shift += 7;
    }
}

/// Incremental builder collecting text chunks into partitioned index buckets.
pub struct IndexBuilder {
    num_buckets: u32,
    buckets: Vec<IndexBucket>,
}

impl IndexBuilder {
    pub fn new(num_buckets: u32) -> Self {
        let nb = num_buckets.max(1);
        Self {
            num_buckets: nb,
            buckets: (0..nb).map(|_| IndexBucket::default()).collect(),
        }
    }

    pub fn from_existing(num_buckets: u32, existing: Vec<(u32, IndexBucket)>) -> Self {
        let mut builder = Self::new(num_buckets);
        for (bid, bucket) in existing {
            if (bid as usize) < builder.buckets.len() {
                builder.buckets[bid as usize] = bucket;
            }
        }
        builder
    }

    pub fn num_buckets(&self) -> u32 {
        self.num_buckets
    }

    pub fn index_chunk(&mut self, chunk_id: u32, text: &str) {
        let mut ext = GramExtractor::new();
        let mut grams = Vec::with_capacity(1024);
        ext.extract_into_vec(text, &mut grams);
        for g in grams {
            let bid = bucket_for_gram(g, self.num_buckets) as usize;
            self.buckets[bid]
                .postings
                .entry(g)
                .or_default()
                .insert(chunk_id);
        }
    }

    /// Multi-core parallel index construction over `(chunk_id, raw_utf8_bytes)` items.
    /// Produces bit-identical `IndexBucket`s to sequential `index_chunk`, 20x–50x faster!
    pub fn build_parallel(num_buckets: u32, items: &[(u32, &[u8])]) -> Vec<(u32, IndexBucket)> {
        let nb = num_buckets.max(1) as usize;
        if items.is_empty() {
            return Vec::new();
        }

        // Phase 1: Each Rayon worker reuses one L2-resident 256 KiB GramExtractor and partitions
        // extracted `(gram, chunk_id)` pairs into `nb` worker-local bucket buffers.
        let worker_shards: Vec<Vec<Vec<(u64, u32)>>> = items
            .par_iter()
            .fold(
                || (GramExtractor::new(), Vec::<u64>::with_capacity(4096), vec![Vec::<(u64, u32)>::new(); nb]),
                |(mut ext, mut tmp, mut local_buckets), &(cid, raw)| {
                    tmp.clear();
                    let text: Cow<'_, str> = match std::str::from_utf8(raw) {
                        Ok(s) => Cow::Borrowed(s),
                        Err(_) => String::from_utf8_lossy(raw),
                    };
                    ext.extract_into_vec(&text, &mut tmp);
                    for &g in &tmp {
                        let bid = bucket_for_gram(g, nb as u32) as usize;
                        local_buckets[bid].push((g, cid));
                    }
                    (ext, tmp, local_buckets)
                },
            )
            .map(|(_, _, local_buckets)| local_buckets)
            .collect();

        // Phase 2: Merge, sort, and build RoaringBitmaps for each bucket in parallel!
        let mut buckets: Vec<(u32, IndexBucket)> = (0..nb)
            .into_par_iter()
            .filter_map(|bid| {
                let total: usize = worker_shards.iter().map(|s| s[bid].len()).sum();
                if total == 0 {
                    return None;
                }
                let mut pairs = Vec::with_capacity(total);
                for shard in &worker_shards {
                    pairs.extend_from_slice(&shard[bid]);
                }
                pairs.sort_unstable();

                let mut postings = BTreeMap::new();
                let mut i = 0usize;
                while i < pairs.len() {
                    let g = pairs[i].0;
                    let mut bm = RoaringBitmap::new();
                    let mut last_cid = u32::MAX;
                    let mut first = true;
                    while i < pairs.len() && pairs[i].0 == g {
                        let cid = pairs[i].1;
                        if first || cid != last_cid {
                            bm.insert(cid);
                            last_cid = cid;
                            first = false;
                        }
                        i += 1;
                    }
                    postings.insert(g, bm);
                }
                Some((bid as u32, IndexBucket { postings }))
            })
            .collect();
        buckets.sort_unstable_by_key(|(bid, _)| *bid);
        buckets
    }

    /// Streams a batch of `(chunk_id, raw_utf8_bytes)` items into this `IndexBuilder` in parallel
    /// across CPU cores, retaining only compact `RoaringBitmap` postings so callers can immediately
    /// drop raw chunk bytes after each compression wave.
    pub fn index_batch_parallel(&mut self, items: &[(u32, &[u8])]) {
        if items.is_empty() {
            return;
        }
        let nb = self.num_buckets.max(1) as usize;
        if items.len() <= 2 {
            let mut ext = GramExtractor::new();
            let mut tmp = Vec::with_capacity(4096);
            for &(cid, raw) in items {
                tmp.clear();
                let text: Cow<'_, str> = match std::str::from_utf8(raw) {
                    Ok(s) => Cow::Borrowed(s),
                    Err(_) => String::from_utf8_lossy(raw),
                };
                ext.extract_into_vec(&text, &mut tmp);
                for &g in &tmp {
                    let bid = bucket_for_gram(g, self.num_buckets) as usize;
                    self.buckets[bid].postings.entry(g).or_default().insert(cid);
                }
            }
            return;
        }

        let worker_shards: Vec<Vec<Vec<(u64, u32)>>> = items
            .par_iter()
            .fold(
                || (GramExtractor::new(), Vec::<u64>::with_capacity(4096), vec![Vec::<(u64, u32)>::new(); nb]),
                |(mut ext, mut tmp, mut local_buckets), &(cid, raw)| {
                    tmp.clear();
                    let text: Cow<'_, str> = match std::str::from_utf8(raw) {
                        Ok(s) => Cow::Borrowed(s),
                        Err(_) => String::from_utf8_lossy(raw),
                    };
                    ext.extract_into_vec(&text, &mut tmp);
                    for &g in &tmp {
                        let bid = bucket_for_gram(g, nb as u32) as usize;
                        local_buckets[bid].push((g, cid));
                    }
                    (ext, tmp, local_buckets)
                },
            )
            .map(|(_, _, local_buckets)| local_buckets)
            .collect();

        self.buckets
            .par_iter_mut()
            .enumerate()
            .for_each(|(bid, bucket)| {
                let total: usize = worker_shards.iter().map(|s| s[bid].len()).sum();
                if total == 0 {
                    return;
                }
                let mut pairs = Vec::with_capacity(total);
                for shard in &worker_shards {
                    pairs.extend_from_slice(&shard[bid]);
                }
                pairs.sort_unstable();

                let mut i = 0usize;
                while i < pairs.len() {
                    let g = pairs[i].0;
                    let bm = bucket.postings.entry(g).or_default();
                    let mut last_cid = u32::MAX;
                    let mut first = true;
                    while i < pairs.len() && pairs[i].0 == g {
                        let cid = pairs[i].1;
                        if first || cid != last_cid {
                            bm.insert(cid);
                            last_cid = cid;
                            first = false;
                        }
                        i += 1;
                    }
                }
            });
    }

    pub fn finish(self) -> Vec<(u32, IndexBucket)> {
        self.buckets
            .into_iter()
            .enumerate()
            .filter(|(_, b)| !b.postings.is_empty())
            .map(|(i, b)| (i as u32, b))
            .collect()
    }

    /// Finalizes the index with an adaptive `target_num_buckets`, re-partitioning accumulated
    /// postings without needing to re-scan raw text chunks.
    pub fn finish_repartitioned(self, target_num_buckets: u32) -> Vec<(u32, IndexBucket)> {
        let target = target_num_buckets.max(1);
        if target == self.num_buckets {
            return self.finish();
        }
        let mut out: Vec<IndexBucket> = (0..target).map(|_| IndexBucket::default()).collect();
        for bucket in self.buckets {
            for (g, bm) in bucket.postings {
                let bid = bucket_for_gram(g, target) as usize;
                match out[bid].postings.get_mut(&g) {
                    Some(existing) => *existing |= bm,
                    None => {
                        out[bid].postings.insert(g, bm);
                    }
                }
            }
        }
        out.into_iter()
            .enumerate()
            .filter(|(_, b)| !b.postings.is_empty())
            .map(|(i, b)| (i as u32, b))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_cjk_and_regex_pruning() {
        let mut builder = IndexBuilder::new(16);
        builder.index_chunk(0, "Mizar is a fast archive engine written in Rust.");
        builder.index_chunk(1, "开阳星免解压毫秒级全文检索支持中文和正则表达式！");
        builder.index_chunk(2, "2026-12-12 ERROR ERR_4096 disk latency spike");

        let built: HashMap<u32, IndexBucket> = builder.finish().into_iter().collect();

        // English literal (case-insensitive trigram)
        let p1 = QueryPlan::from_literal("archive");
        let r1 = p1.evaluate(&built, 16).unwrap();
        assert!(r1.contains(0) && !r1.contains(1) && !r1.contains(2));

        // Chinese CJK bigram
        let p2 = QueryPlan::from_literal("免解压");
        let r2 = p2.evaluate(&built, 16).unwrap();
        assert!(!r2.contains(0) && r2.contains(1) && !r2.contains(2));

        // Single Chinese character search
        let p3 = QueryPlan::from_literal("星");
        let r3 = p3.evaluate(&built, 16).unwrap();
        assert!(r3.contains(1));

        // Regex pruning
        let p4 = QueryPlan::from_regex("ERR_[0-9]{4}").unwrap();
        let r4 = p4.evaluate(&built, 16).unwrap();
        assert!(!r4.contains(0) && !r4.contains(1) && r4.contains(2));
    }

    #[test]
    fn rejects_crafted_oom_roaring_length_and_invalid_tag() {
        // count=1, gram_delta=1, tag=0xFF, len=100_000_000 (varint) with 0 trailing bytes -> must error, NOT OOM!
        let mut crafted = Vec::new();
        write_varint(&mut crafted, 1);
        write_varint(&mut crafted, 1);
        crafted.push(0xFF);
        write_varint(&mut crafted, 100_000_000);
        assert!(IndexBucket::decode(&crafted).is_err());

        // Invalid inline posting tag (e.g. 200) must also be rejected
        let mut bad_tag = Vec::new();
        write_varint(&mut bad_tag, 1);
        write_varint(&mut bad_tag, 1);
        bad_tag.push(200);
        assert!(IndexBucket::decode(&bad_tag).is_err());
    }

    #[test]
    fn parallel_index_builder_matches_sequential_bit_for_bit() {
        let samples: Vec<(u32, Vec<u8>)> = vec![
            (0, b"Mizar Fast Engine 2026   \t\r\n   Hello WORLD! ABC abc".to_vec()),
            (1, "中英文混合测试：Mizar引擎支持免解压秒搜 12345！".as_bytes().to_vec()),
            (2, b"2026-12-14 [ERROR] trace_id=DEADBEEF latency=42ms".to_vec()),
            (2, "重复 ChunkID 合并测试 (rich doc + raw)".as_bytes().to_vec()),
            (5, vec![b'a', b'b', b'c', 0xFF, 0xFE, b'x', b'y', b'z']),
        ];

        let mut seq = IndexBuilder::new(16);
        for (cid, raw) in &samples {
            let s = String::from_utf8_lossy(raw);
            seq.index_chunk(*cid, &s);
        }
        let seq_buckets = seq.finish();

        let par_refs: Vec<(u32, &[u8])> = samples.iter().map(|(c, b)| (*c, b.as_slice())).collect();
        let par_buckets = IndexBuilder::build_parallel(16, &par_refs);

        assert_eq!(seq_buckets.len(), par_buckets.len());
        for ((bid1, b1), (bid2, b2)) in seq_buckets.iter().zip(par_buckets.iter()) {
            assert_eq!(bid1, bid2);
            assert_eq!(b1.encode().unwrap(), b2.encode().unwrap());
        }
    }
}
