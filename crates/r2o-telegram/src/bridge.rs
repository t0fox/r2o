//! Общие тайм-ауты и трекеры активности Telegram-тракта.
//!
//! Сам двунаправленный мост и переоткрытие Worker-туннеля находятся во
//! встроенном движке `tg-ws-proxy-rs`; здесь остались только константы и
//! вспомогательные типы, общие для R2O и HTTP/2-медиа.

use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[cfg(test)]
use tokio::sync::Notify;

pub(crate) const FIRST_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MEDIA_RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);
/// Короткий предел простоя медиа в Worker-туннеле: на мобильных сетях он
/// замирает после ~16 КиБ, поэтому ждать 20 с до переподключения слишком долго.
pub(crate) const WORKER_MEDIA_RESPONSE_TIMEOUT: Duration = Duration::from_secs(6);
pub(crate) const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

#[cfg(test)]
#[derive(Default)]
pub(crate) struct ResponseProgress {
    pending_since: Mutex<Option<tokio::time::Instant>>,
    changed: Notify,
}

#[cfg(test)]
impl ResponseProgress {
    pub(crate) fn sent(&self) {
        let mut pending = self.pending_since.lock().unwrap();
        if pending.is_none() {
            *pending = Some(tokio::time::Instant::now());
            self.changed.notify_one();
        }
    }

    pub(crate) fn received(&self) {
        if self.pending_since.lock().unwrap().take().is_some() {
            self.changed.notify_one();
        }
    }

    pub(crate) async fn stalled(&self, timeout: Duration) {
        loop {
            let changed = self.changed.notified();
            let pending = *self.pending_since.lock().unwrap();
            let Some(sent) = pending else {
                changed.await;
                continue;
            };
            tokio::select! {
                biased;
                _ = changed => {}
                _ = tokio::time::sleep_until(sent + timeout) => {
                    if *self.pending_since.lock().unwrap() == Some(sent) {
                        return;
                    }
                }
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct PayloadActivity {
    started: tokio::time::Instant,
    last_payload_ms: Arc<AtomicUsize>,
}

impl PayloadActivity {
    pub(crate) fn new() -> Self {
        Self {
            started: tokio::time::Instant::now(),
            last_payload_ms: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub(crate) fn touch(&self) {
        self.last_payload_ms.store(
            self.started.elapsed().as_millis() as usize,
            Ordering::Relaxed,
        );
    }

    pub(crate) async fn idle_reached(&self, idle_timeout: Duration) {
        let idle_ms = idle_timeout.as_millis().min(usize::MAX as u128) as usize;
        loop {
            let elapsed_ms = self.started.elapsed().as_millis() as usize;
            let last_payload_ms = self.last_payload_ms.load(Ordering::Relaxed);
            let idle_for_ms = elapsed_ms.wrapping_sub(last_payload_ms);
            if idle_for_ms >= idle_ms {
                return;
            }

            let remaining_ms = (idle_ms - idle_for_ms) as u64;
            tokio::time::sleep(Duration::from_millis(remaining_ms)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PayloadActivity, ResponseProgress};
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn media_stall_requires_upload_without_download_progress() {
        let progress = ResponseProgress::default();
        let timeout = Duration::from_secs(20);
        let stalled = progress.stalled(timeout);
        tokio::pin!(stalled);
        assert!(
            tokio::time::timeout(timeout * 2, &mut stalled)
                .await
                .is_err()
        );

        progress.sent();
        assert!(
            tokio::time::timeout(timeout / 2, &mut stalled)
                .await
                .is_err()
        );
        progress.received();
        assert!(
            tokio::time::timeout(timeout * 2, &mut stalled)
                .await
                .is_err()
        );

        progress.sent();
        assert!(
            tokio::time::timeout(timeout / 2, &mut stalled)
                .await
                .is_err()
        );
        progress.sent();
        stalled.await;
    }

    #[tokio::test(start_paused = true)]
    async fn activity_resets_the_idle_deadline() {
        let activity = PayloadActivity::new();
        let touched = activity.clone();
        let (touch_tx, touch_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            touched.touch();
            let _ = touch_tx.send(());
        });
        let started = tokio::time::Instant::now();
        let idle = activity.idle_reached(Duration::from_millis(30));
        tokio::pin!(idle);

        tokio::select! {
            _ = &mut idle => panic!("тайм-аут простоя истёк до запланированных данных"),
            result = touch_rx => result.expect("задача передачи должна сообщать о своей активности"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(29), &mut idle)
                .await
                .is_err()
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        idle.await;

        assert_eq!(started.elapsed(), Duration::from_millis(40));
    }
}
