//! Извлекает и деобфускирует список доменов прокси-сервера Cloudflare по умолчанию из вышестоящего
//! репозитория.
//!
//! Восходящий репозиторий хранит запутанный список прокси-доменов CF. В каждой записи используется
//! простой шифр Цезаря: каждый буквенный символ в префиксе домена сдвигается **вперед** на `n`
//! (общее количество буквенных символов в этом префиксе), а реальный суффикс `.co.uk` заменяется на
//! `.com`. Деобфускация отменяет сдвиг и восстанавливает исходный суффикс.
//!
//! Эталонная реализация Python:
//! <https://github.com/Flowseal/tg-ws-proxy/blob/main/proxy/config.py#L36>

mod http;

use std::future::Future;
use std::time::Duration;

use tracing::{debug, warn};

use crate::outbound::OutboundConnector;
use http::https_get;

const DOMAINS_URL_HOST: &str = "raw.githubusercontent.com";
const DOMAINS_URL_PATH: &str = "/Flowseal/tg-ws-proxy/refs/heads/main/.github/cfproxy-domains.txt";

/// Настоящий суффикс TLD, которому соответствует закодированный `.com`.
const REAL_SUFFIX: &str = ".co.uk";

/// Встроенный резервный список (скрытый), используемый в случае сбоя выборки GitHub.
///
/// Синхронизируется с константой `_CFPROXY_ENC` в справочнике Python.
static FALLBACK_ENCODED: &[&str] = &[
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
];

/// Деобфускация одного закодированного домена.
///
/// Алгоритм (отражает `_dd()` в справочнике Python):
/// 1. Требуется суффикс `.com`; верните `None`, если он отсутствует.
/// 2. Посчитайте количество букв в префиксе -> `n`.
/// 3. Сдвинуть каждый буквенный символ **назад** на `n` (мод. 26),
/// сохранение дела; оставьте символы, не являющиеся буквами, без изменений.
/// 4. Добавьте `.co.uk` вместо `.com`.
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

/// Разобрать список доменов в виде обычного текста (по одному домену в строке; комментарии `#`
/// игнорируются). Перед включением каждая строка деобфускируется.
fn parse_domain_list(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(deobfuscate)
        .collect()
}

/// Декодированный встроенный список `--default-domains` служит до тех пор, пока выборка не будет
/// успешной.
pub fn fallback_domains() -> Vec<String> {
    FALLBACK_ENCODED
        .iter()
        .filter_map(|s| deobfuscate(s))
        .collect()
}

/// Получите список доменов CF-прокси по умолчанию, используя прямое исходящее соединение.
///
/// При этом сохраняется исходный общедоступный API. Двоичный файл прокси использует
/// [`fetch_default_domains_with_outbound`], поэтому при выборке учитывается конфигурация исходящего
/// прокси.
pub async fn fetch_default_domains() -> Vec<String> {
    let outbound = OutboundConnector::direct();
    fetch_default_domains_with_outbound(&outbound).await
}

/// Получите список доменов прокси-сервера CF по умолчанию через предоставленный исходящий
/// соединитель, деобфусцируйте его и верните декодированные домены. При любой ошибке возвращается к
/// встроенному списку.
pub async fn fetch_default_domains_with_outbound(outbound: &OutboundConnector) -> Vec<String> {
    match try_fetch_default_domains(outbound).await {
        Ok(domains) => domains,
        Err(e) => {
            warn!(
                "Failed to fetch default CF domain list ({}); using built-in fallback",
                e
            );
            fallback_domains()
        }
    }
}

/// Получите и декодируйте список доменов CF-прокси по умолчанию, не откатываясь назад.
///
/// Пустой список также является ошибкой: `--default-domains` ничего не внесёт, что хуже, чем
/// встроенная пятёрка.
pub async fn try_fetch_default_domains(
    outbound: &OutboundConnector,
) -> Result<Vec<String>, String> {
    let body = https_get(DOMAINS_URL_HOST, DOMAINS_URL_PATH, outbound).await?;
    let domains = parse_domain_list(&body);
    if domains.is_empty() {
        return Err("the list from GitHub was empty".to_string());
    }
    Ok(domains)
}

/// Задержки между фоновыми повторными выборками после сбоя при загрузке.
///
/// Выборка при запуске выполняется до привязки прослушивателя, что на маршрутизаторе обычно
/// происходит до включения восходящего канала или DNS (#159). Встроенный список тем временем
/// поддерживает обслуживание прокси, но это самый маленький список из существующих, и без повторной
/// попытки он остается в использовании до следующего перезапуска. Удвоение с 15 с достигает
/// 5-минутного ограничения и прекращается примерно через час: после этого сеть работает, а сам
/// GitHub недоступен, и еще один GET каждые несколько минут до конца пробега ничего не купит.
pub fn refetch_delays() -> impl Iterator<Item = Duration> {
    const FIRST: Duration = Duration::from_secs(15);
    const CAP: Duration = Duration::from_secs(300);
    const ATTEMPTS: usize = 15;
    std::iter::successors(Some(FIRST), |d| Some((*d * 2).min(CAP))).take(ATTEMPTS)
}

/// Повторяйте `fetch` после каждого из `delays`, пока не будет получен список.
///
/// Возвращает `None`, как только `delays` закончится. Сбои регистрируются при отладке: вызывающая
/// сторона уже однажды предупредила, что встроенный список используется.
pub async fn refetch<F, Fut>(
    delays: impl IntoIterator<Item = Duration>,
    mut fetch: F,
) -> Option<Vec<String>>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Vec<String>, String>>,
{
    for delay in delays {
        tokio::time::sleep(delay).await;
        match fetch().await {
            Ok(domains) => return Some(domains),
            Err(e) => debug!("Default CF domain list re-fetch failed: {}", e),
        }
    }
    None
}

#[cfg(test)]
mod tests;
