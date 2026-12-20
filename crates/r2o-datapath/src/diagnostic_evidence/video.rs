//! Последние именованные видеопотоки. Источник прогресса — штатные события
//! исполнителя. Новых захватов, счётчиков пакетов или декодирования QUIC нет.

use super::{Evidence, Kind, endpoint, flow_token};
use r2o_core::control::{KEY_LEN, SHAPE_ECH_TCP, SHAPE_LEGACY, SHAPE_MODERN, SHAPE_QUIC};
use r2o_core::packet::PacketView;
use r2o_datapath::flow_journal::{R2oFlowJournal, R2oFlowJournalEntry};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::hash::RandomState;
use std::net::SocketAddr;

const CAPACITY: usize = 128;
const _: () = assert!(CAPACITY <= u8::MAX as usize + 1);
const MAX_NAME: usize = 96;
const MAX_GAP_MS: u64 = 240_000;

#[derive(Default)]
pub(super) struct VideoLog {
    // У потока постоянный слот. В очереди меняют место только номера слотов.
    // Индекс содержит только открытые строки, по одному слоту на токен.
    rows: Vec<Row>,
    recent: VecDeque<u8>,
    active: HashMap<u64, u8>,
    pub(super) seen: u64,
    missed: u64,
    overwritten: u64,
}

struct Row {
    token: u64,
    server: Option<SocketAddr>,
    target: Box<str>,
    tcp: bool,
    first_ms: u64,
    last_ms: u64,
    reply_ms: Option<u64>,
    server_hello: Option<bool>,
    bytes: Option<u32>,
    execution_id: Option<u64>,
    plan_stage: Option<&'static str>,
    outcome: &'static str,
    code: Option<u8>,
}

impl Row {
    fn record(&mut self, entry: &R2oFlowJournalEntry) {
        let at = entry.at_ns / 1_000_000;
        self.last_ms = self.last_ms.max(at);
        let stage = match entry.kind {
            Kind::PlanApplied => Some("prepared"),
            Kind::PlanDone => Some("executed"),
            Kind::PlanRefused => Some("refused"),
            Kind::PlanUnsent => Some("unsent"),
            Kind::PlanDamaged => Some("damaged"),
            _ => None,
        };
        if let Some(stage) = stage {
            self.plan_stage = Some(stage);
            self.execution_id = (entry.execution_id != 0).then_some(entry.execution_id);
            return;
        }
        if self.tcp
            && matches!(
                entry.kind,
                Kind::Exchange | Kind::R2oTcpStall | Kind::R2oTcpRst | Kind::R2oTcpRstCut
            )
        {
            self.server_hello = Some(self.server_hello.unwrap_or(false) || entry.server_hello);
        }
        self.outcome = match entry.kind {
            Kind::Exchange => {
                self.reply_ms
                    .get_or_insert(at.saturating_sub(self.first_ms));
                // TCP сообщает накопленный объём на момент события, UDP — размер
                // первой ответной датаграммы. Ни один счётчик не равен размеру видео.
                self.bytes = Some(self.bytes.unwrap_or(0).max(entry.num));
                "exchange"
            }
            Kind::R2oTcpStall | Kind::R2oQuicStall => "stall",
            Kind::R2oTcpSilent | Kind::R2oQuicSuspect => "silent",
            Kind::R2oTcpFinRetry => "fin-retry",
            Kind::R2oTcpRst => "rst",
            Kind::R2oTcpRstAfterApp => "rst-after-data",
            Kind::R2oTcpRstCut => "rst-filtered",
            Kind::Suspect if entry.code == 2 => "repeated-hello",
            _ => return,
        };
        self.code = (entry.code != 0).then_some(entry.code);
    }

    fn snapshot(&self) -> Value {
        json!({
            "flow": format!("{:016x}", self.token),
            "server": self.server,
            "target": self.target,
            "transport": if self.tcp { "tcp" } else { "quic" },
            "first_at_monotonic_ms": self.first_ms,
            "at_monotonic_ms": self.last_ms,
            "first_reply_ms": self.reply_ms,
            "server_hello": self.server_hello,
            "observed_response_bytes": self.bytes,
            "execution_id": self.execution_id,
            "plan_stage": self.plan_stage,
            "outcome": self.outcome,
            "code": self.code,
        })
    }
}

impl VideoLog {
    fn insert(&mut self, row: Row) {
        let token = row.token;
        let slot = if self.rows.len() < CAPACITY {
            self.rows.push(row);
            (self.rows.len() - 1) as u8
        } else {
            let slot = self.recent.pop_front().expect("полный видеожурнал");
            let evicted = self.rows[slot as usize].token;
            // На той же пятёрке адресов уже мог открыться новый поток.
            if self.active.get(&evicted) == Some(&slot) {
                self.active.remove(&evicted);
            }
            self.rows[slot as usize] = row;
            self.overwritten = self.overwritten.saturating_add(1);
            slot
        };
        self.active.insert(token, slot);
        self.recent.push_back(slot);
    }

    fn consume(&mut self, journal: &R2oFlowJournal, salt: &RandomState) {
        let pending = journal.added().wrapping_sub(self.seen);
        self.seen = journal.added();
        let count = journal.count();
        self.missed = self
            .missed
            .saturating_add(pending.saturating_sub(count as u64));
        if pending == 0 || self.active.is_empty() {
            return;
        }
        let from = count - pending.min(count as u64) as usize;
        for entry in journal.iter().skip(from) {
            if matches!(
                entry.kind,
                Kind::Hello
                    | Kind::Observation
                    | Kind::Shape
                    | Kind::R2oVoiceProof
                    | Kind::R2oVoiceSuspect
            ) {
                continue;
            }
            let token = flow_token(salt, &entry.key);
            let Some(&slot) = self.active.get(&token) else {
                continue;
            };
            let row = &mut self.rows[slot as usize];
            let at = entry.at_ns / 1_000_000;
            if at < row.first_ms || at.saturating_sub(row.last_ms) > MAX_GAP_MS {
                continue;
            }
            row.record(entry);
            if matches!(entry.kind, Kind::R2oTcpRst | Kind::R2oTcpRstAfterApp) {
                self.active.remove(&token);
            }
            if self.recent.back() != Some(&slot)
                && let Some(index) = self.recent.iter().rposition(|&id| id == slot)
            {
                self.recent.remove(index);
                self.recent.push_back(slot);
            }
        }
    }

    pub(super) fn snapshot(&self, inode: Option<u64>) -> Value {
        let mut snapshot = json!({
            "session_inode": inode,
            "capacity": CAPACITY,
            "overwritten": self.overwritten,
            "missed_events": self.missed,
        });
        snapshot["rows"] = Value::Array(
            self.recent
                .iter()
                .map(|&slot| self.rows[slot as usize].snapshot())
                .collect(),
        );
        snapshot
    }
}

impl Evidence {
    pub(crate) fn update_video(&mut self, journal: &R2oFlowJournal) {
        if let Some(salt) = &self.session {
            self.video.consume(journal, salt);
        }
    }

    // Вызывается перед отправкой уже подготовленного HELLO. Берём имя до
    // усечения общим журналом, снимок ClientHello и адрес клиента не храним.
    pub(crate) fn video_hello(
        &mut self,
        journal: &R2oFlowJournal,
        view: Option<PacketView>,
        at_ns: u64,
        body: &[u8],
    ) -> Option<u64> {
        let salt = self.session.as_ref()?;
        let (key, tail) = body.split_first_chunk::<KEY_LEN>()?;
        let (&len, rest) = tail.split_first()?;
        if !matches!(key[0], 4 | 6) {
            return None;
        }
        let token = flow_token(salt, key);
        self.video.consume(journal, salt);
        // Новый HELLO даже другого сервиса на прежней пятёрке завершает
        // сопоставление со старой записью, не стирая её из истории.
        self.video.active.remove(&token);
        let len = usize::from(len);
        if len > MAX_NAME
            || !matches!(
                (key[37], rest.get(len).copied()),
                (6, Some(SHAPE_MODERN | SHAPE_LEGACY | SHAPE_ECH_TCP)) | (17, Some(SHAPE_QUIC))
            )
        {
            return None;
        }
        let name = std::str::from_utf8(&rest[..len]).ok()?;
        if !name
            .as_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
            || !crate::app::r2o_quic_video_deny_name(name.as_bytes())
        {
            return None;
        }
        let server = view.and_then(|v| {
            if v.src == v.dst || v.protocol != key[37] {
                return None;
            }
            [false, true]
                .into_iter()
                .filter_map(|high| endpoint(key, high))
                .find(|ip| ip.ip() == v.dst.as_ip_addr())
        });
        let at = at_ns / 1_000_000;
        self.video.insert(Row {
            token,
            server,
            target: name.into(),
            tcp: key[37] == 6,
            first_ms: at,
            last_ms: at,
            reply_ms: None,
            server_hello: None,
            bytes: None,
            execution_id: None,
            plan_stage: None,
            outcome: "hello",
            code: None,
        });
        Some(token)
    }

    // Локальный отказ QUIC учитываем только после успешной выдачи NF_DROP
    // для того же Initial, в котором наблюдали имя.
    pub(crate) fn video_quic_denied(&mut self, token: u64) {
        if let Some(&slot) = self.video.active.get(&token)
            && self.video.recent.back() == Some(&slot)
            && !self.video.rows[slot as usize].tcp
        {
            self.video.rows[slot as usize].outcome = "quic-denied";
            self.video.active.remove(&token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2o_core::addr::Address;
    use r2o_datapath::capture::{QuicHello, TcpFlowKey, TcpHello};
    use r2o_datapath::engine::R2oTcpExchangeEvent;
    use r2o_datapath::r2o_quic::R2oUdpExchangeEvent;

    const HOST: &str = "rr1---sn-test.googlevideo.com";
    const MS: u64 = 1_000_000;

    fn hello(ipv6: bool, tcp: bool, name: &str) -> (PacketView, [u8; KEY_LEN], Vec<u8>) {
        let (src, dst) = if ipv6 {
            ("2001:db8:ffff::25", "2001:db8::8")
        } else {
            ("192.0.2.21", "203.0.113.8")
        };
        let src = Address::parse(src).unwrap();
        let dst = Address::parse(dst).unwrap();
        let key = TcpFlowKey {
            low_address: if ipv6 { dst } else { src },
            high_address: if ipv6 { src } else { dst },
            low_port: if !ipv6 { 53001 } else { 443 },
            high_port: if !ipv6 { 443 } else { 53001 },
        };
        let mut wire = key.wire_key();
        let body = if tcp {
            TcpHello {
                key,
                host: Some(name.as_bytes().to_vec()),
                shape: SHAPE_MODERN,
                r2o_wire_len: Some(430),
                client_hello: Some(b"private-client-data".to_vec()),
                tcp_has_timestamp: Some(true),
                tcp_client_is_low: None,
                tcp_options: None,
            }
            .event_body()
        } else {
            wire[37] = 17;
            QuicHello {
                key: wire,
                host: name.as_bytes().to_vec(),
                snapshot: None,
                r2o_first_hello: true,
            }
            .event_body()
            .unwrap()
        };
        let view = PacketView {
            src,
            dst,
            total_len: 0,
            l4_offset: 0,
            family: src.family(),
            protocol: wire[37],
            hop_limit: 30,
            traffic_class: 0,
            flow_label: 0,
            fragment: 0,
            ip_id: 0,
        };
        (view, wire, body)
    }

    #[test]
    fn tcp_video_progress_survives_generic_churn_and_distinguishes_rst() {
        for ipv6 in [false, true] {
            let (view, key, body) = hello(ipv6, true, HOST);
            let mut j = R2oFlowJournal::with_capacity(8).unwrap();
            let mut e = Evidence::default();
            assert!(e.video_hello(&j, Some(view), MS, &body).is_none());
            e.set_enabled(true);
            e.video_hello(&j, Some(view), MS, &body).unwrap();
            for kind in [Kind::PlanApplied, Kind::PlanDone] {
                j.push(R2oFlowJournalEntry {
                    key,
                    kind,
                    execution_id: 91,
                    at_ns: 2 * MS,
                    ..Default::default()
                });
            }
            for (ms, num) in [(81, 1400), (111, 4888)] {
                j.record_tcp_exchange(
                    ms * MS,
                    &R2oTcpExchangeEvent {
                        key,
                        code: 22,
                        num,
                        tos: 4,
                        server_hello: true,
                        planned: 1,
                    },
                );
            }
            j.push(R2oFlowJournalEntry {
                key,
                kind: Kind::R2oTcpRstAfterApp,
                code: 5,
                at_ns: 115 * MS,
                ..Default::default()
            });
            let snapshot = e.snapshot(&j, 120 * MS);
            let row = &snapshot["video"]["rows"][0];
            assert_eq!(row["flow"], snapshot["journal"][0]["flow"]);
            assert_eq!(
                row["server"],
                SocketAddr::new(view.dst.as_ip_addr(), 443).to_string()
            );
            assert_eq!(row["execution_id"], 91);
            assert_eq!(row["plan_stage"], "executed");
            assert_eq!(row["outcome"], "rst-after-data");
            assert_eq!(row["first_reply_ms"], 80);
            assert_eq!(row["observed_response_bytes"], 4888);
            assert_eq!(row["server_hello"], true);
            assert_eq!(row["target"], HOST);
            let serialized = row.to_string();
            for sensitive in [
                view.src.to_string().as_str(),
                "53001",
                "private-client-data",
            ] {
                assert!(!serialized.contains(sensitive));
            }
            for _ in 0..50 {
                j.push(R2oFlowJournalEntry::default());
            }
            let later = e.snapshot(&j, 200 * MS);
            assert_eq!(later["video"]["missed_events"], 42);
            assert_eq!(&later["video"]["rows"][0], row);
        }
    }

    #[test]
    fn video_quic_deny_is_not_remote_failure_or_tls_success() {
        let mut j = R2oFlowJournal::with_capacity(8).unwrap();
        let mut e = Evidence::default();
        e.set_enabled(true);
        let (view, key, body) = hello(true, false, HOST);
        let token = e.video_hello(&j, Some(view), MS, &body).unwrap();
        e.video_quic_denied(token);
        e.video_hello(&j, Some(view), 2 * MS, &body).unwrap();
        j.record_udp_exchange(
            3 * MS,
            &R2oUdpExchangeEvent {
                key,
                code: 0,
                num: 1210,
            },
        );
        j.push(R2oFlowJournalEntry {
            key,
            kind: Kind::R2oQuicStall,
            at_ns: 20 * MS,
            code: 7,
            ..Default::default()
        });
        let snapshot = e.snapshot(&j, 22 * MS);
        let rows = snapshot["video"]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["outcome"], "quic-denied");
        assert!(rows[0]["observed_response_bytes"].is_null());
        assert_eq!(rows[1]["outcome"], "stall");
        assert_eq!(rows[1]["observed_response_bytes"], 1210);
        assert_eq!(rows[1]["transport"], "quic");
        assert!(rows[1]["server_hello"].is_null());
    }

    #[test]
    fn no_cross_service_correlation_or_payload_on_reused_tuple() {
        let mut j = R2oFlowJournal::with_capacity(4).unwrap();
        let mut e = Evidence::default();
        e.set_enabled(true);
        let (view, key, body) = hello(false, true, HOST);
        e.video_hello(&j, Some(view), MS, &body).unwrap();
        for host in [
            "ordinary.example",
            "/secret?token=123.googlevideo.com",
            "notgooglevideo.com",
            "googlevideo.com.invalid",
            "",
        ] {
            let (_, _, other) = hello(false, true, host);
            assert!(e.video_hello(&j, Some(view), 2 * MS, &other).is_none());
        }
        j.push(R2oFlowJournalEntry {
            key,
            kind: Kind::Exchange,
            at_ns: 3 * MS,
            num: 1024,
            ..Default::default()
        });
        let snapshot = e.snapshot(&j, 4 * MS);
        let rows = snapshot["video"]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["outcome"], "hello");
        assert!(rows[0]["observed_response_bytes"].is_null());
        assert!(rows[0]["server_hello"].is_null());
    }

    #[test]
    fn full_video_log_keeps_recent_replies_and_forgets_only_evicted_slots() {
        for ipv6 in [false, true] {
            let (view, key, body) = hello(ipv6, true, HOST);
            let mut j = R2oFlowJournal::with_capacity(8).unwrap();
            let mut e = Evidence::default();
            e.set_enabled(true);
            let port = if ipv6 { 35 } else { 33 };
            let mut keys = Vec::new();
            for index in 0..=CAPACITY {
                let mut next = key;
                next[port..port + 2].copy_from_slice(&(53001 + index as u16).to_be_bytes());
                let mut hello = body.clone();
                hello[..KEY_LEN].copy_from_slice(&next);
                if index == CAPACITY {
                    // Прогресс первой записи должен защитить её от вытеснения.
                    j.push(R2oFlowJournalEntry {
                        key,
                        kind: Kind::Exchange,
                        at_ns: index as u64 * MS,
                        num: 2048,
                        ..Default::default()
                    });
                }
                let token = e
                    .video_hello(&j, Some(view), index as u64 * MS, &hello)
                    .unwrap();
                keys.push((token, next));
            }
            assert_eq!(e.video.rows.len(), 128);
            assert_eq!(e.video.recent.len(), 128);
            assert_eq!(e.video.active.len(), 128);
            assert!(!e.video.active.contains_key(&keys[1].0));
            for (index, bytes) in [(1, 9999), (0, 4096)] {
                j.push(R2oFlowJournalEntry {
                    key: keys[index].1,
                    kind: Kind::Exchange,
                    at_ns: 150 * MS,
                    num: bytes,
                    ..Default::default()
                });
            }
            let snapshot = e.snapshot(&j, 160 * MS);
            let rows = snapshot["video"]["rows"].as_array().unwrap();
            let latest = rows.last().unwrap();
            assert_eq!(latest["flow"], format!("{:016x}", keys[0].0));
            assert_eq!(latest["observed_response_bytes"], 4096);
            assert_eq!(latest["first_reply_ms"], CAPACITY);
            assert!(rows[CAPACITY - 2]["observed_response_bytes"].is_null());
            assert_eq!(snapshot["video"]["overwritten"], 1);
            let serialized = snapshot["video"].to_string();
            assert!(!serialized.contains(&view.src.to_string()));
            assert!(!serialized.contains("private-client-data"));
        }
    }

    #[test]
    fn full_video_health_snapshot_fits_with_worst_case_lookups_and_names() {
        let mut e = Evidence::default();
        e.set_enabled(true);
        let max_ms = u64::MAX / MS;
        let name = format!("{}.{}.googlevideo.com", "x".repeat(51), "y".repeat(28));
        assert_eq!(name.len(), MAX_NAME);
        for id in 0..CAPACITY {
            e.video.insert(Row {
                token: id as u64,
                server: Some(
                    "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535"
                        .parse()
                        .unwrap(),
                ),
                target: name.as_str().into(),
                tcp: true,
                first_ms: max_ms,
                last_ms: max_ms,
                reply_ms: Some(max_ms),
                server_hello: Some(false),
                bytes: Some(u32::MAX),
                execution_id: Some(u64::MAX),
                plan_stage: Some("prepared"),
                outcome: "rst-after-data",
                code: None,
            });
        }
        let video = e.video.snapshot(Some(u64::MAX));
        let size = video.to_string().len();
        assert!(size <= 60 * 1024);
        let mut health = json!({"other": "x".repeat(35 * 1024), "flow_evidence": {}});
        health["flow_evidence"]["video"] = video;
        let total = health.to_string().len();
        eprintln!(
            "video rows={CAPACITY}, bytes={size}, health bytes={total}, slot bytes={}",
            std::mem::size_of::<Row>()
        );
        assert!(total <= 96 * 1024);
    }

    #[test]
    fn bounded_video_rows_and_session_change() {
        use std::{fs, os::unix::fs::MetadataExt};
        let dir = std::env::temp_dir().join(format!("r2o-video-marker-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let flag = dir.join("enabled");
        fs::write(&flag, []).unwrap();
        let mut e = Evidence::default();
        let mut j = R2oFlowJournal::with_capacity(4).unwrap();
        e.sync_session(&dir, &j);
        let name = format!("{}.{}.googlevideo.com", "x".repeat(51), "y".repeat(28));
        let (view, key, body) = hello(true, true, &name);
        for at in 0..=CAPACITY as u64 {
            e.video_hello(&j, Some(view), at * MS, &body).unwrap();
            j.push(R2oFlowJournalEntry {
                key,
                kind: Kind::PlanDone,
                at_ns: at * MS,
                execution_id: u64::MAX,
                ..Default::default()
            });
            j.push(R2oFlowJournalEntry {
                key,
                kind: Kind::Exchange,
                at_ns: at * MS,
                num: u32::MAX,
                ..Default::default()
            });
        }
        let snapshot = e.snapshot(&j, 130 * MS);
        let video = &snapshot["video"];
        assert_eq!(video["session_inode"], fs::metadata(&flag).unwrap().ino());
        assert_eq!(video["overwritten"], 1);
        assert_eq!(video["rows"].as_array().unwrap().len(), CAPACITY);
        assert_eq!(video["capacity"], 128);
        assert!(video.to_string().len() <= 60 * 1024);
        assert_eq!(video["rows"][0]["first_at_monotonic_ms"], 1);
        assert_eq!(
            video["rows"][CAPACITY - 1]["first_at_monotonic_ms"],
            CAPACITY
        );
        assert_eq!(video["rows"][CAPACITY - 1]["plan_stage"], "executed");
        assert_eq!(e.video.active.len(), 1);
        let next = dir.join("enabled.next");
        fs::write(&next, []).unwrap();
        fs::rename(next, &flag).unwrap();
        e.sync_session(&dir, &j);
        let after = e.snapshot(&j, 140 * MS);
        assert_ne!(after["video"]["session_inode"], video["session_inode"]);
        assert_eq!(after["video"]["rows"], json!([]));
        assert_eq!(after["journal"], json!([]));
        fs::write(dir.join("paused"), []).unwrap();
        e.sync_session(&dir, &j);
        assert!(e.snapshot(&j, 150 * MS).is_null());
        fs::remove_dir_all(dir).unwrap();
    }
}
