//! Загружает из исходного репозитория и расшифровывает стандартный список
//! доменов Cloudflare proxy.
//!
//! Исходный репозиторий хранит обфусцированный список доменов CF proxy.
//! Для каждой записи используется простой шифр Цезаря: каждая буква префикса
//! домена сдвинута **вперёд** на `n` позиций, где `n` — число букв в префиксе;
//! окончание `.co.uk` заменено на `.com`. Расшифровка отменяет сдвиг и
//! восстанавливает исходное окончание.
//!
//! Эталонная реализация на Python:
//!   <https://github.com/Flowseal/tg-ws-proxy/blob/main/proxy/config.py#L36>

pub(crate) mod http;

use tracing::warn;

use crate::outbound::OutboundConnector;
use http::https_get;

const DOMAINS_URL_HOST: &str = "raw.githubusercontent.com";
const DOMAINS_URL_PATH: &str = "/Flowseal/tg-ws-proxy/refs/heads/main/.github/cfproxy-domains.txt";

/// Исходное доменное окончание, которому соответствует закодированное `.com`.
const REAL_SUFFIX: &str = ".co.uk";
pub(crate) const MIN_VALID_DOMAINS: usize = 3;

/// Встроенный запасной список (обфусцированный), используемый при сбое загрузки с GitHub.
///
/// Синхронизирован с константой `_CFPROXY_ENC` в эталонной реализации на Python.
static FALLBACK_ENCODED: &[&str] = &[
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "dmohrsgmohcrwb.com",
    "vwbmtmoi.com",
    "khgrre.com",
    "ulihssf.com",
    "tmhqsdqmfpmk.com",
    "xwuwoqbm.com",
    "orgcnunpj.com",
    "zhkuldz.com",
    "zypoljnslxa.com",
    "efabnxaowuzs.com",
    "zaftuzsftqdq.com",
];

/// Расшифровать один закодированный домен.
///
/// Алгоритм повторяет `_dd()` из эталонной реализации на Python:
///  1. Требовать окончание `.com`; если его нет — вернуть `None`.
///  2. Посчитать буквы в префиксе и получить `n`.
///  3. Сдвинуть каждую букву **назад** на `n` позиций по модулю 26,
///     сохранив регистр; остальные символы оставить без изменений.
///  4. Заменить `.com` на `.co.uk`.
pub fn deobfuscate(s: &str) -> Option<String> {
    let prefix = s.strip_suffix(".com")?;
    let n = prefix.chars().filter(|c| c.is_ascii_alphabetic()).count() as i32;
    let decoded: String = prefix
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                let v = ((c as i32 - b'a' as i32) - n).rem_euclid(26) as u8 + b'a';
                v as char
            } else if c.is_ascii_uppercase() {
                let v = ((c as i32 - b'A' as i32) - n).rem_euclid(26) as u8 + b'A';
                v as char
            } else {
                c
            }
        })
        .collect();
    Some(format!("{}{}", decoded, REAL_SUFFIX))
}

/// C `tg_cf_domain_pool_parse_remote`: 64 КиБ, без NUL, до 32 уникальных.
pub fn parse_remote_domains(text: &str) -> Result<Vec<String>, String> {
    if text.len() > 64 * 1024 || text.as_bytes().contains(&0) {
        return Err("список CF-доменов слишком большой или содержит NUL".to_string());
    }
    let mut domains: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in text.split('\n') {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(decoded) = deobfuscate(trimmed) else {
            continue;
        };
        let Some(normalized) = normalize_domain(&decoded) else {
            continue;
        };
        if seen.insert(normalized.clone()) && domains.len() < 32 {
            domains.push(normalized);
        }
    }
    Ok(domains)
}

/// Разобрать текстовый список доменов без возврата ошибки (unit-тесты).
#[cfg(test)]
fn parse_domain_list(text: &str) -> Vec<String> {
    parse_remote_domains(text).unwrap_or_default()
}

pub(crate) use r2o_core::telegram_cf::{
    normalize_proxy_domain as normalize_domain, valid_proxy_domain as valid_domain,
};

pub(crate) fn normalize_domain_pool(domains: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    domains
        .iter()
        .filter_map(|domain| normalize_domain(domain))
        .filter(|domain| seen.insert(domain.clone()))
        .collect()
}

pub(crate) fn fallback_domains() -> Vec<String> {
    FALLBACK_ENCODED
        .iter()
        .filter_map(|s| deobfuscate(s))
        .collect()
}

/// Загрузить стандартный список доменов CF proxy через прямое исходящее соединение.
///
/// Эта функция сохраняет исходный публичный интерфейс. Исполняемый файл прокси
/// использует [`fetch_default_domains_with_outbound`], чтобы учитывать настройки
/// исходящих соединений.
pub async fn fetch_default_domains() -> Vec<String> {
    let outbound = OutboundConnector::direct();
    fetch_default_domains_with_outbound(&outbound).await
}

/// Загрузить стандартный список доменов CF proxy через заданный исходящий
/// адаптер, расшифровать его и вернуть домены. При любой ошибке использовать
/// встроенный список.
pub async fn fetch_default_domains_with_outbound(outbound: &OutboundConnector) -> Vec<String> {
    match fetch_flowseal_domains_with_outbound(outbound).await {
        Ok(domains) => domains,
        Err(error) => {
            warn!(
                "не удалось обновить список доменов Cloudflare ({error}), используется встроенный список"
            );
            fallback_domains()
        }
    }
}

/// Получить и проверить текущий список Flowseal, не подменяя ошибку резервным набором.
pub(crate) async fn fetch_flowseal_domains_with_outbound(
    outbound: &OutboundConnector,
) -> Result<Vec<String>, String> {
    let body = https_get(DOMAINS_URL_HOST, DOMAINS_URL_PATH, outbound).await?;
    let domains = parse_remote_domains(&body)?;
    if domains.len() < MIN_VALID_DOMAINS {
        return Err(format!(
            "список Flowseal содержит только {} корректных доменов; требуется не меньше {MIN_VALID_DOMAINS}",
            domains.len()
        ));
    }
    Ok(domains)
}

#[cfg(test)]
mod tests;
