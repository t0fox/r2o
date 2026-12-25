use std::cell::Cell;
use std::time::Duration;

use tg_ws_proxy_rs::default_domains::{
    deobfuscate, fetch_default_domains_with_outbound, refetch, refetch_delays,
};
use tg_ws_proxy_rs::outbound::OutboundConnector;

mod common;

use common::{await_proxy_request, install_rustls_provider, rejecting_http_proxy};

#[test]
fn deobfuscate_restores_the_real_suffix_and_shift() {
    // Каждый буквенный символ в префиксе сдвигается назад на число.
    // алфавитных символов, которые он содержит, и `.com` отображается в `.co.uk`.
    assert_eq!(deobfuscate("virkgj.com").as_deref(), Some("pclead.co.uk"));
}

#[test]
fn deobfuscate_rejects_anything_that_is_not_a_com_domain() {
    assert!(deobfuscate("example.org").is_none());
    assert!(deobfuscate("nocomhere").is_none());
    assert!(deobfuscate("").is_none());
}

#[tokio::test]
async fn default_domain_fetch_attempts_github_through_outbound_proxy_before_fallback() {
    install_rustls_provider();

    let (proxy_addr, proxy_task) = rejecting_http_proxy().await;
    let outbound =
        OutboundConnector::from_config(Some(&format!("http://{proxy_addr}")), None, false).unwrap();

    let domains = fetch_default_domains_with_outbound(&outbound).await;

    // Извлечение прошло через исходящий прокси-сервер...
    let request = await_proxy_request(proxy_task).await;
    assert!(request.starts_with("CONNECT raw.githubusercontent.com:443 HTTP/1.1"));

    // ...и его ошибка вернулась во встроенный список, а не покинула его
    // прокси вообще без доменов CF.
    assert!(!domains.is_empty());
    assert!(
        domains.iter().all(|domain| domain.ends_with(".co.uk")),
        "fallback list should be deobfuscated, got {domains:?}"
    );
}

#[test]
fn refetch_backs_off_to_a_cap_and_gives_up_after_about_an_hour() {
    // #159: раньше загрузка без WAN оставляла весь запуск на встроенном
    // список. Повторная попытка должна начаться достаточно скоро, чтобы успеть поймать восходящее соединение.
    // и остановимся, как только станет ясно, что сам GitHub недостижим.
    let delays: Vec<_> = refetch_delays().collect();

    assert_eq!(delays[0], Duration::from_secs(15));
    assert!(delays.windows(2).all(|w| w[1] >= w[0]));
    assert_eq!(*delays.last().unwrap(), Duration::from_secs(300));
    let total: Duration = delays.iter().sum();
    assert!(
        (Duration::from_secs(50 * 60)..=Duration::from_secs(70 * 60)).contains(&total),
        "retries span {total:?}"
    );
}

#[tokio::test]
async fn refetch_keeps_trying_until_the_list_arrives() {
    let calls = Cell::new(0);
    let fetched = refetch([Duration::from_millis(1); 5], || {
        calls.set(calls.get() + 1);
        let n = calls.get();
        async move {
            if n < 3 {
                Err("Try again".to_string())
            } else {
                Ok(vec!["pclead.co.uk".to_string()])
            }
        }
    })
    .await;

    assert_eq!(fetched, Some(vec!["pclead.co.uk".to_string()]));
    assert_eq!(calls.get(), 3, "stopped retrying once the list arrived");
}

#[tokio::test]
async fn refetch_gives_up_once_the_delays_run_out() {
    let calls = Cell::new(0);
    let fetched = refetch([Duration::from_millis(1); 3], || {
        calls.set(calls.get() + 1);
        async { Err::<Vec<String>, _>("Network unreachable".to_string()) }
    })
    .await;

    assert_eq!(fetched, None);
    assert_eq!(calls.get(), 3);
}
