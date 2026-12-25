//! Проверка доменных имён и группировка с учётом публичных суффиксов.

use arrayvec::{ArrayString, ArrayVec};
use std::sync::LazyLock;

const PSL_EXACT: u64 = 1;
const PSL_WILDCARD: u64 = 2;
const PSL_EXCEPTION: u64 = 4;

/// Готовый FST-индекс PSL, собранный `build.rs` из `data/psl_rules.txt`.
static PSL_RULES_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/psl_rules.fst"));
static PSL_RULES: LazyLock<fst::Map<&'static [u8]>> =
    LazyLock::new(|| fst::Map::new(PSL_RULES_BYTES).expect("встроенный индекс PSL повреждён"));

fn rule_flags(rule: &str) -> u64 {
    PSL_RULES.get(rule.as_bytes()).unwrap_or(0)
}

/// Нормализовать имя DNS в ASCII по тем же строгим правилам, что и r2o.
///
/// Принимается одна точка в конце. IP-литералы, не-ASCII символы, пустые
/// части и неверное положение дефисов отклоняются: их нельзя безопасно
/// использовать для группировки регистрируемых доменов.
pub fn normalize(name: &str) -> Result<String, &'static str> {
    // Сначала проверяем длину и символы в стековом буфере: для невалидного
    // или слишком длинного имени куча не выделяется вовсе.
    let mut normalized = ArrayString::<253>::new();
    normalize_into(name, |byte| normalized.try_push(char::from(byte)).is_ok())?;
    Ok(normalized.to_string())
}

fn normalize_into(name: &str, mut push: impl FnMut(u8) -> bool) -> Result<(), &'static str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return Err("domain name length is invalid");
    }

    let mut label_len = 0;
    let mut has_non_digit = false;
    let mut previous = None;

    for byte in name.bytes() {
        let byte = byte.to_ascii_lowercase();
        match byte {
            b'.' => {
                if label_len == 0 || previous == Some(b'-') {
                    return Err("domain name contains an invalid label");
                }
                label_len = 0;
                previous = Some(byte);
                if !push(byte) {
                    return Err("domain name length is invalid");
                }
            }
            b'a'..=b'z' | b'0'..=b'9' | b'-' => {
                if label_len == 0 && byte == b'-' {
                    return Err("domain label starts with a hyphen");
                }
                label_len += 1;
                if label_len > 63 {
                    return Err("domain label exceeds 63 bytes");
                }
                has_non_digit |= !byte.is_ascii_digit();
                previous = Some(byte);
                if !push(byte) {
                    return Err("domain name length is invalid");
                }
            }
            _ => return Err("domain name must contain only ASCII DNS characters"),
        }
    }

    if label_len == 0 || previous == Some(b'-') {
        return Err("domain name contains an invalid final label");
    }
    // C `r2o_domain_normalize` принимает односоставное нечисловое имя
    // (`localhost`); ограничение на ≥2 метки относится только к base/member,
    // где нужен известный суффикс PSL.
    if !has_non_digit {
        return Err("numeric IP literals are not domain names");
    }
    Ok(())
}

/// Вернуть регистрируемый домен по точному алгоритму C `r2o_domain_base`:
/// самое длинное правило побеждает, exception снимает один уровень,
/// wildcard `*.suffix` добавляет метку, неизвестный TLD — отказ.
pub fn registrable_domain(name: &str) -> Option<String> {
    let normalized = normalize(name).ok()?;
    registrable_domain_normalized(&normalized)
}

/// Регистрируемый домен для уже нормализованного `normalize` имени:
/// повторная проверка и нормализация не нужны.
pub fn registrable_domain_normalized(normalized: &str) -> Option<String> {
    let mut starts = ArrayVec::<u8, 128>::new();
    starts.try_push(0).ok()?;
    for (index, byte) in normalized.bytes().enumerate() {
        if byte == b'.' {
            let start = u8::try_from(index + 1).ok()?;
            starts.try_push(start).ok()?;
        }
    }
    let count = starts.len();
    let mut suffix_count = 0;
    let mut exception_count = 0;
    for (index, &start) in starts.iter().enumerate() {
        let start = usize::from(start);
        let suffix = &normalized[start..];
        let labels = count - index;
        let flags = rule_flags(suffix);
        if flags & PSL_EXCEPTION != 0 && labels > exception_count {
            exception_count = labels;
        }
        if flags & PSL_EXACT != 0 && labels > suffix_count {
            suffix_count = labels;
        }
        if index > 0 && flags & PSL_WILDCARD != 0 && labels + 1 > suffix_count {
            suffix_count = labels + 1;
        }
    }
    if exception_count != 0 {
        suffix_count = exception_count - 1;
    }
    if suffix_count == 0 || count <= suffix_count {
        return None;
    }
    let start = usize::from(starts[count - suffix_count - 1]);
    Some(normalized[start..].to_string())
}

/// Проверить, совпадает ли `name` с суффиксом или является его поддоменом.
/// C `SCHED_DECOY` (`core/sched.c:356`): имя-приманка R2O, не цель.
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
    let mut name_buf = ArrayString::<253>::new();
    let mut suffix_buf = ArrayString::<253>::new();
    if normalize_into(name, |byte| name_buf.try_push(char::from(byte)).is_ok()).is_err()
        || normalize_into(suffix, |byte| suffix_buf.try_push(char::from(byte)).is_ok()).is_err()
    {
        return false;
    }
    if registrable_domain_normalized(&suffix_buf).is_none() {
        return false;
    }
    name_buf == suffix_buf
        || name_buf
            .strip_suffix(suffix_buf.as_str())
            .is_some_and(|prefix| prefix.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::{
        SCHED_DECOY, is_sched_decoy, is_telegram_tunnel_domain, normalize, registrable_domain,
        registrable_domain_normalized,
    };
    use std::sync::LazyLock;

    static LEGACY_RULES: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
        include_str!("../data/psl_rules.txt")
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect()
    });

    fn legacy_rule_exists(rule: &str) -> bool {
        LEGACY_RULES.binary_search(&rule).is_ok()
    }

    fn legacy_registrable_domain(name: &str) -> Option<String> {
        let normalized = normalize(name).ok()?;
        let mut starts = Vec::with_capacity(16);
        starts.push(0);
        for (index, byte) in normalized.bytes().enumerate() {
            if byte == b'.' {
                starts.push(index + 1);
            }
        }
        let count = starts.len();
        let mut suffix_count = 0;
        let mut exception_count = 0;
        let mut pattern = String::with_capacity(normalized.len() + 2);
        for (index, &start) in starts.iter().enumerate() {
            let suffix = &normalized[start..];
            let labels = count - index;
            pattern.clear();
            pattern.push('!');
            pattern.push_str(suffix);
            if legacy_rule_exists(&pattern) && labels > exception_count {
                exception_count = labels;
            }
            if legacy_rule_exists(suffix) && labels > suffix_count {
                suffix_count = labels;
            }
            if index > 0 {
                pattern.clear();
                pattern.push_str("*.");
                pattern.push_str(suffix);
                if legacy_rule_exists(&pattern) && labels + 1 > suffix_count {
                    suffix_count = labels + 1;
                }
            }
        }
        if exception_count != 0 {
            suffix_count = exception_count - 1;
        }
        if suffix_count == 0 || count <= suffix_count {
            return None;
        }
        let start = starts[count - suffix_count - 1];
        Some(normalized[start..].to_string())
    }

    #[test]
    fn fst_psl_matches_legacy_rules_on_differential_corpus() {
        let mut corpus = vec![
            "localhost".to_owned(),
            "example.com".to_owned(),
            "WWW.Example.COM.".to_owned(),
            "a.b.example.not-a-real-tld".to_owned(),
            "123".to_owned(),
            "bad..example.com".to_owned(),
            "x.city.kawasaki.jp".to_owned(),
            "www.city.kawasaki.jp".to_owned(),
            "a.b.us-east-1.cs.amazonlightsail.com".to_owned(),
        ];
        for line in include_str!("../data/psl_rules.txt").lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let rule = line
                .strip_prefix('!')
                .or_else(|| line.strip_prefix("*."))
                .unwrap_or(line);
            corpus.push(rule.to_owned());
            corpus.push(format!("x.{rule}"));
            corpus.push(format!("a.b.{rule}"));
            if line.starts_with("*.") {
                corpus.push(format!("x.y.{rule}"));
            }
        }
        for line in include_str!("../data/r2o_tcp1620_whitelist.txt").lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            corpus.push(line.to_owned());
            corpus.push(format!("www.{line}"));
            corpus.push(format!("a.b.{line}"));
        }
        for domain in &corpus {
            assert_eq!(
                registrable_domain(domain),
                legacy_registrable_domain(domain),
                "PLD расходится для {domain}"
            );
        }
    }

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
    fn нормализация_проверяет_длину_и_метки_до_выделения_строки() {
        let max_name = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(max_name.len(), 253);
        assert_eq!(normalize(&max_name).unwrap(), max_name);
        assert_eq!(
            normalize(&format!("{max_name}.")).unwrap(),
            max_name,
            "одна завершающая точка снимается до проверки длины"
        );
        let too_long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );
        assert_eq!(too_long.len(), 254);
        assert!(normalize(&too_long).is_err());
        assert!(normalize(&format!("{}.example", "a".repeat(64))).is_err());
        assert_eq!(normalize("EXAMPLE.COM").unwrap(), "example.com");
        assert_eq!(
            registrable_domain_normalized("www.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            registrable_domain("WWW.Example.COM.").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn sched_decoy_matches_case_insensitively_like_c() {
        assert!(is_sched_decoy(SCHED_DECOY));
        assert!(is_sched_decoy("DISK.RZD.RU"));
        assert!(!is_sched_decoy("disk.rzd.ru."));
        assert!(!is_sched_decoy("ddos-guard.net"));
    }
}
