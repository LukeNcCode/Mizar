use mizar_core::MizarError;
use mizar_format::FormatError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiLang {
    ZhCn,
    ZhTw,
    En,
    Ja,
}

impl UiLang {
    pub fn from_code(code: Option<&str>) -> Self {
        let Some(raw) = code else {
            return Self::detect_system();
        };
        let low = raw.trim().to_ascii_lowercase();
        if low.starts_with("zh-tw")
            || low.starts_with("zh-hk")
            || low.starts_with("zh-mo")
            || low.starts_with("zh-hant")
        {
            Self::ZhTw
        } else if low.starts_with("zh") {
            Self::ZhCn
        } else if low.starts_with("ja") {
            Self::Ja
        } else if low.starts_with("en") {
            Self::En
        } else {
            Self::En
        }
    }

    #[cfg_attr(windows, allow(dead_code))]
    pub fn from_posix_locale(raw: &str) -> Option<Self> {
        let first = raw.split(':').next()?.trim();
        let stripped = first
            .split('.')
            .next()
            .unwrap_or(first)
            .split('@')
            .next()
            .unwrap_or(first)
            .trim();
        if stripped.is_empty()
            || stripped.eq_ignore_ascii_case("c")
            || stripped.eq_ignore_ascii_case("posix")
        {
            return None;
        }
        let norm = stripped.replace('_', "-");
        Some(Self::from_code(Some(&norm)))
    }

    pub fn detect_system() -> Self {
        #[cfg(windows)]
        {
            #[link(name = "kernel32")]
            extern "system" {
                fn GetUserDefaultUILanguage() -> u16;
            }
            let lang_id = unsafe { GetUserDefaultUILanguage() };
            let primary = lang_id & 0x03ff;
            let sub = (lang_id >> 10) & 0x3f;
            match primary {
                0x04 => {
                    // Chinese: sublang 0x01=TW, 0x03=HK, 0x05=MO -> Traditional
                    if matches!(sub, 0x01 | 0x03 | 0x05) {
                        Self::ZhTw
                    } else {
                        Self::ZhCn
                    }
                }
                0x11 => Self::Ja,
                _ => Self::En,
            }
        }
        #[cfg(not(windows))]
        {
            for var in ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"] {
                if let Ok(val) = std::env::var(var) {
                    if let Some(lang) = Self::from_posix_locale(&val) {
                        return lang;
                    }
                }
            }
            Self::En
        }
    }

    pub fn tr<'a>(self, zh_cn: &'a str, zh_tw: &'a str, en: &'a str, ja: &'a str) -> &'a str {
        match self {
            Self::ZhCn => zh_cn,
            Self::ZhTw => zh_tw,
            Self::En => en,
            Self::Ja => ja,
        }
    }
}

pub fn classify_mizar_error(lang: UiLang, e: MizarError) -> (&'static str, String) {
    match e {
        MizarError::PasswordRequired => (
            "PASSWORD_REQUIRED",
            lang.tr(
                "此压缩包已加密，请输入密码解锁",
                "此壓縮包已加密，請輸入密碼解鎖",
                "This archive is encrypted. Enter the password to unlock.",
                "このアーカイブは暗号化されています。パスワードを入力してください。",
            )
            .to_string(),
        ),
        MizarError::Crypto(_) => (
            "WRONG_PASSWORD",
            lang.tr(
                "密码错误或压缩包数据校验未通过，请重新输入",
                "密碼錯誤或壓縮包資料校驗未通過，請重新輸入",
                "Incorrect password or authentication failed. Please try again.",
                "パスワードが正しくないか、検証に失敗しました。再入力してください。",
            )
            .to_string(),
        ),
        MizarError::ZipBombDetected(detail) => ("ZIP_BOMB", detail),
        MizarError::InvalidArchive(detail) => ("INVALID_ARCHIVE", detail),
        MizarError::IntegrityFailed(detail) => ("INTEGRITY_FAILED", detail),
        MizarError::Format(fe) => match fe {
            FormatError::UnsafePath(pe) => ("SECURITY_BLOCK", pe.to_string()),
            FormatError::SectionTooLarge(_, _) | FormatError::ChunkTooLarge(_, _) => {
                ("ZIP_BOMB", fe.to_string())
            }
            FormatError::HeaderCrcMismatch | FormatError::FooterCrcMismatch => {
                ("INTEGRITY_FAILED", fe.to_string())
            }
            FormatError::Io(io_e) => ("ERROR", io_e.to_string()),
            other => ("INVALID_ARCHIVE", other.to_string()),
        },
        MizarError::Chunk(ce) => {
            let msg = ce.to_string();
            let low = msg.to_ascii_lowercase();
            let code = if low.contains("zip-bomb")
                || low.contains("size mismatch")
                || low.contains("exceed")
            {
                "ZIP_BOMB"
            } else {
                "INVALID_ARCHIVE"
            };
            (code, msg)
        }
        other => ("ERROR", other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::UiLang;

    #[test]
    fn parses_posix_locales_for_unix_systems() {
        assert_eq!(UiLang::from_posix_locale("zh_CN.UTF-8"), Some(UiLang::ZhCn));
        assert_eq!(UiLang::from_posix_locale("zh_TW.UTF-8"), Some(UiLang::ZhTw));
        assert_eq!(UiLang::from_posix_locale("zh_HK.UTF-8"), Some(UiLang::ZhTw));
        assert_eq!(UiLang::from_posix_locale("ja_JP.UTF-8"), Some(UiLang::Ja));
        assert_eq!(UiLang::from_posix_locale("en_US.UTF-8"), Some(UiLang::En));
        assert_eq!(UiLang::from_posix_locale("zh_CN:en_US"), Some(UiLang::ZhCn));
        assert_eq!(UiLang::from_posix_locale("C.UTF-8"), None);
        assert_eq!(UiLang::from_posix_locale("POSIX"), None);
    }
}
