//! Проверка доменных имён и группировка с учётом публичных суффиксов.

use std::borrow::Cow;

const PSL_EXACT: u8 = 1;
const PSL_EXCEPTION: u8 = 2;
const PSL_WILDCARD: u8 = 4;

struct SuffixState {
    first: u16,
    len: u16,
    flags: u8,
}

include!(concat!(env!("OUT_DIR"), "/psl_index.rs"));

impl SuffixState {
    fn child(&self, label: &str) -> Option<&'static Self> {
        let first = usize::from(self.first);
        let edges = &PSL_EDGES[first..first + usize::from(self.len)];
        let slot = edges
            .binary_search_by_key(&label.as_bytes(), |&edge| {
                let offset = usize::from(edge as u16);
                let len = (edge >> 16 & 0x3f) as usize;
                &PSL_LABELS.as_bytes()[offset..offset + len]
            })
            .ok()?;
        Some(&PSL_STATES[(edges[slot] >> 22) as usize])
    }
}

/// Нормализовать имя DNS в ASCII по тем же строгим правилам, что и r2o.
///
/// Принимается одна точка в конце. IP-литералы, не-ASCII символы, пустые
/// части и неверное положение дефисов отклоняются: их нельзя безопасно
/// использовать для группировки регистрируемых доменов.
pub fn normalize(name: &str) -> Result<String, &'static str> {
    normalize_ascii(name).map(Cow::into_owned)
}

/// Проверенное имя DNS. Строка в нижнем регистре заимствуется из источника.
pub struct DomainName<'a>(Cow<'a, str>);

impl<'a> DomainName<'a> {
    pub fn parse(name: &'a str) -> Result<Self, &'static str> {
        normalize_ascii(name).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn registrable_domain(&self) -> Option<&str> {
        Some(&self.0[registrable_start(&self.0)?..])
    }
}

/// Проверить имя DNS и заимствовать его, если регистр менять не требуется.
pub fn normalize_ascii(name: &str) -> Result<Cow<'_, str>, &'static str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return Err("domain name length is invalid");
    }

    let mut label_len = 0;
    let mut has_non_digit = false;
    let mut previous = None;
    let mut needs_fold = false;

    for byte in name.bytes() {
        match byte {
            b'.' => {
                if label_len == 0 || previous == Some(b'-') {
                    return Err("domain name contains an invalid label");
                }
                label_len = 0;
                previous = Some(byte);
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' => {
                if label_len == 0 && byte == b'-' {
                    return Err("domain label starts with a hyphen");
                }
                label_len += 1;
                if label_len > 63 {
                    return Err("domain label exceeds 63 bytes");
                }
                has_non_digit |= !byte.is_ascii_digit();
                needs_fold |= byte.is_ascii_uppercase();
                previous = Some(byte);
            }
            _ => return Err("domain name must contain only ASCII DNS characters"),
        }
    }

    if label_len == 0 || previous == Some(b'-') {
        return Err("domain name contains an invalid final label");
    }
    // Нечисловое имя из одной метки допустимо. Для регистрируемого домена
    // нужна ещё метка публичного суффикса.
    if !has_non_digit {
        return Err("numeric IP literals are not domain names");
    }
    if needs_fold {
        Ok(Cow::Owned(name.to_ascii_lowercase()))
    } else {
        Ok(Cow::Borrowed(name))
    }
}

/// Вернуть регистрируемый домен по самому длинному правилу снимка PSL.
/// Исключение отменяет последний уровень правила, а wildcard занимает одну метку.
pub fn registrable_domain(name: &str) -> Option<String> {
    let name = normalize_ascii(name).ok()?;
    let start = registrable_start(&name)?;
    if start == 0 {
        Some(name.into_owned())
    } else {
        Some(name[start..].to_owned())
    }
}

pub(crate) fn registrable_domain_len(name: &str) -> Option<usize> {
    let name = normalize_ascii(name).ok()?;
    Some(name.len() - registrable_start(&name)?)
}

fn registrable_start(name: &str) -> Option<usize> {
    let suffix = public_suffix_start(name)?;
    let prefix = name.get(..suffix.checked_sub(1)?)?;
    Some(prefix.rfind('.').map_or(0, |dot| dot + 1))
}

fn public_suffix_start(name: &str) -> Option<usize> {
    let mut state = &PSL_STATES[usize::from(PSL_ROOT)];
    let mut end = name.len();
    let mut parent = end;
    let mut suffix = None;
    let mut exception = None;
    for label in name.rsplit('.') {
        let start = end - label.len();
        if state.flags & PSL_WILDCARD != 0 {
            suffix = Some(start);
        }
        let Some(child) = state.child(label) else {
            break;
        };
        if child.flags & PSL_EXACT != 0 {
            suffix = Some(start);
        }
        if child.flags & PSL_EXCEPTION != 0 {
            exception = Some(parent);
        }
        if start == 0 {
            break;
        }
        state = child;
        parent = start;
        end = start - 1;
    }
    exception.or(suffix).filter(|&start| start < name.len())
}

/// Проверить, совпадает ли `name` с суффиксом или является его поддоменом.
/// C `SCHED_DECOY` (`core/sched.c:356`): имя-приманка D2K, не цель.
pub const SCHED_DECOY: &str = "disk.rzd.ru";

/// C `is_telegram_tunnel_domain` (`core/sched.c:8167-8178`): точное
/// `telegram.org` или поддомен с границей DNS-метки, без учёта регистра.
pub fn is_telegram_tunnel_domain(name: &str) -> bool {
    const DOMAIN: &[u8] = b"telegram.org";
    let bytes = name.as_bytes();
    if bytes.len() == DOMAIN.len() {
        return bytes.eq_ignore_ascii_case(DOMAIN);
    }
    if bytes.len() <= DOMAIN.len() || bytes[bytes.len() - DOMAIN.len() - 1] != b'.' {
        return false;
    }
    bytes[bytes.len() - DOMAIN.len()..].eq_ignore_ascii_case(DOMAIN)
}

/// C `!strcasecmp(name, SCHED_DECOY)` в `on_suspect`.
pub fn is_sched_decoy(name: &str) -> bool {
    name.eq_ignore_ascii_case(SCHED_DECOY)
}

pub fn is_member(name: &str, suffix: &str) -> bool {
    let (Ok(name), Ok(suffix)) = (normalize_ascii(name), normalize_ascii(suffix)) else {
        return false;
    };
    if !public_suffix_start(&suffix).is_some_and(|start| start > 0) {
        return false;
    }
    name == suffix
        || name
            .strip_suffix(suffix.as_ref())
            .is_some_and(|prefix| prefix.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::{SCHED_DECOY, is_sched_decoy, is_telegram_tunnel_domain};

    #[test]
    fn telegram_tunnel_matches_dns_label_boundary_like_c() {
        for name in [
            "telegram.org",
            "TELEGRAM.ORG",
            "web.telegram.org",
            "a.b.Telegram.Org",
            ".telegram.org",
        ] {
            assert!(is_telegram_tunnel_domain(name), "{name}");
        }
        for name in [
            "",
            "telegram.or",
            "nottelegram.org",
            "xtelegram.org",
            "telegram.org.evil",
            "telegram.org.",
            "telegramxorg",
        ] {
            assert!(!is_telegram_tunnel_domain(name), "{name}");
        }
    }

    #[test]
    fn sched_decoy_matches_case_insensitively_like_c() {
        assert!(is_sched_decoy(SCHED_DECOY));
        assert!(is_sched_decoy("DISK.RZD.RU"));
        assert!(!is_sched_decoy("disk.rzd.ru."));
        assert!(!is_sched_decoy("ddos-guard.net"));
    }
}
