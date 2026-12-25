//! Локальные для планировщика подсказки порядка. Вызывающий всё равно проверяет
//! политику продукта, диапазоны адресов, сертификат и живую HTTP-проверку.
use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const CAPACITY: usize = 128;
pub(super) const PER_FAMILY: usize = 4;
const TTL: Duration = Duration::from_secs(36 * 3600);

struct Entry {
    host: Box<str>,
    ip: IpAddr,
    elapsed: Duration,
    seen: Instant,
}

#[derive(Default)]
pub(super) struct Reserve(VecDeque<Entry>);

impl Reserve {
    pub(super) fn note(&mut self, host: &str, ip: IpAddr, elapsed: Duration, now: Instant) {
        self.0.retain(|entry| {
            now.saturating_duration_since(entry.seen) < TTL
                && !(entry.host.as_ref() == host && entry.ip == ip)
        });
        let same_family =
            |entry: &Entry| entry.host.as_ref() == host && entry.ip.is_ipv4() == ip.is_ipv4();
        if self.0.iter().filter(|e| same_family(e)).count() >= PER_FAMILY {
            if let Some(i) = self.0.iter().position(same_family) {
                self.0.remove(i);
            }
        }
        if self.0.len() >= CAPACITY {
            self.0.pop_front();
        }
        self.0.push_back(Entry {
            host: host.into(),
            ip,
            elapsed,
            seen: now,
        });
    }

    pub(super) fn candidates(&self, host: &str, now: Instant) -> Vec<IpAddr> {
        let mut entries: Vec<_> = self
            .0
            .iter()
            .filter(|e| e.host.as_ref() == host && now.saturating_duration_since(e.seen) < TTL)
            .collect();
        entries.sort_by_key(|e| e.elapsed);
        entries.into_iter().map(|e| e.ip).collect()
    }
    pub(super) fn elapsed(&self, host: &str, ip: IpAddr) -> Option<Duration> {
        self.0
            .iter()
            .rev()
            .find(|e| e.host.as_ref() == host && e.ip == ip)
            .map(|e| e.elapsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_exact_host_order_and_expiry() {
        let mut cache = Reserve::default();
        let now = Instant::now();
        for n in 1..=6 {
            for ip in [
                IpAddr::from([192, 0, 2, n]),
                format!("2001:db8::{n}").parse().unwrap(),
            ] {
                cache.note("a", ip, Duration::from_millis(100 - n as u64), now);
            }
        }
        let ranked = cache.candidates("a", now);
        assert_eq!(ranked.len(), 8);
        assert_eq!(ranked[0], IpAddr::from([192, 0, 2, 6]));
        assert!(ranked[1].is_ipv6());
        assert!(cache.candidates("b", now).is_empty());
        cache.note("a", ranked[0], Duration::from_secs(2), now);
        assert_eq!(cache.candidates("a", now).last(), Some(&ranked[0]));
        assert!(cache.candidates("a", now + TTL).is_empty());
        for i in 0..200 {
            cache.note(&i.to_string(), ranked[0], Duration::from_millis(1), now);
        }
        assert_eq!(cache.0.len(), CAPACITY);
        assert!(cache.candidates("a", now).is_empty());
    }
}
