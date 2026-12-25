//! Реэкспорт общего разбиения ClientHello из встроенного движка Telegram.
//!
//! Реализация живёт в `tg_ws_proxy_rs::tls_split`, чтобы тип потока
//! `TgWsStream` у R2O и вендора совпадал: `RouterUpstream::Ws` передаёт
//! соединение через границу крейтов без обёрток и копий.

pub use tg_ws_proxy_rs::tls_split::{SplitTcpStream, TlsSplitMode};
