use super::MAX_H2_PACKET;
use super::{Session, time_left};
#[cfg(test)]
use crate::MTU;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::{mpsc, oneshot};

const CAPACITY: usize = 32;
const IDLE_SHRINK_AFTER: std::time::Duration = std::time::Duration::from_secs(30);

pub(super) struct Worker {
    inbox: Arc<Inbox>,
    transmit: Option<mpsc::Sender<Packet>>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

struct Inbox {
    event: File,
    incoming: Mutex<Incoming>,
}

struct Incoming {
    packets: VecDeque<Packet>,
    error: Option<io::Error>,
    /// Момент опустошения очереди для отложенного возврата памяти.
    empty_since: Option<Instant>,
}

struct Packet {
    bytes: [u8; MAX_H2_PACKET],
    len: usize,
}

impl Packet {
    fn new(data: &[u8]) -> Self {
        let mut bytes = [0; MAX_H2_PACKET];
        bytes[..data.len()].copy_from_slice(data);
        Self {
            bytes,
            len: data.len(),
        }
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Worker {
    pub fn spawn(runtime: tokio::runtime::Runtime, mut session: Session) -> io::Result<Self> {
        let inbox = Arc::new(Inbox::new()?);
        let (transmit, mut outbound) = mpsc::channel::<Packet>(CAPACITY);
        let (stop, mut stopping) = oneshot::channel();
        let shared = inbox.clone();
        let thread = std::thread::Builder::new()
            .name("r2o-warp-masque".into())
            .stack_size(384 * 1024)
            .spawn(move || {
                let result = runtime.block_on(async {
                    let mut incoming = [0; MAX_H2_PACKET];
                    loop {
                        tokio::select! {
                            _ = &mut stopping => return Ok(()),
                            packet = outbound.recv() => {
                                let Some(packet) = packet else { return Ok(()) };
                                session.write(packet.bytes()).await?;
                            }
                            result = session.receive(&mut incoming) => {
                                let count = result?;
                                shared.push(&incoming[..count])?;
                            }
                        }
                    }
                });
                if let Err(error) = result {
                    shared.finish(error);
                }
            })?;
        Ok(Self {
            inbox,
            transmit: Some(transmit),
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.inbox.event.as_raw_fd()
    }

    pub fn write(&self, data: &[u8]) -> io::Result<()> {
        let sender = self.transmit.as_ref().ok_or(io::ErrorKind::BrokenPipe)?;
        match sender.try_reserve() {
            Ok(slot) => slot.send(Packet::new(data)),
            Err(mpsc::error::TrySendError::Full(_)) => return Err(io::ErrorKind::WouldBlock.into()),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.check()?;
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
        Ok(())
    }

    pub fn receive(&self, buffer: &mut [u8], deadline: Instant) -> io::Result<usize> {
        loop {
            let time = time_left(deadline)?;
            if let Some(len) = self.inbox.pop(buffer)? {
                return Ok(len);
            }
            let mut descriptor = libc::pollfd {
                fd: self.raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = time.as_millis().saturating_add(1).min(i32::MAX as u128) as i32;
            // SAFETY: descriptor остаётся доступен ядру до возврата poll.
            let result = unsafe { libc::poll(&mut descriptor, 1, millis) };
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }

    pub fn check(&self) -> io::Result<()> {
        let incoming = self
            .inbox
            .incoming
            .lock()
            .map_err(|_| io::Error::other("очередь MASQUE недоступна"))?;
        if let Some(error) = &incoming.error {
            return Err(io::Error::new(error.kind(), error.to_string()));
        }
        Ok(())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.transmit.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Inbox {
    fn new() -> io::Result<Self> {
        // SAFETY: eventfd не принимает указателей. Успешный вызов передаёт владение дескриптором.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd создан выше и один раз передаётся File.
        let event = unsafe { File::from_raw_fd(fd) };
        Ok(Self {
            event,
            incoming: Mutex::new(Incoming {
                packets: VecDeque::new(),
                error: None,
                empty_since: Some(Instant::now()),
            }),
        })
    }

    fn push(&self, bytes: &[u8]) -> io::Result<()> {
        let mut incoming = self
            .incoming
            .lock()
            .map_err(|_| io::Error::other("очередь MASQUE недоступна"))?;
        if incoming.packets.len() == CAPACITY {
            return Ok(());
        }
        if incoming.packets.is_empty() {
            if incoming
                .empty_since
                .is_some_and(|since| since.elapsed() >= IDLE_SHRINK_AFTER)
            {
                incoming.packets.shrink_to(0);
            }
            incoming.empty_since = None;
            self.wake()?;
        }
        incoming.packets.push_back(Packet::new(bytes));
        Ok(())
    }

    fn finish(&self, error: io::Error) {
        if let Ok(mut incoming) = self.incoming.lock() {
            if incoming.packets.is_empty() {
                let _ = self.wake();
            }
            incoming.error = Some(error);
        }
    }

    fn pop(&self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        let mut incoming = self
            .incoming
            .lock()
            .map_err(|_| io::Error::other("очередь MASQUE недоступна"))?;
        if let Some(error) = &incoming.error {
            return Err(io::Error::new(error.kind(), error.to_string()));
        }
        while let Some(packet) = incoming.packets.pop_front() {
            // Дескриптор готов, пока в очереди есть пакеты или ошибка.
            if incoming.packets.is_empty() {
                (&self.event).read_exact(&mut [0; 8])?;
                incoming.empty_since = Some(Instant::now());
            }
            if packet.len <= buffer.len() {
                buffer[..packet.len].copy_from_slice(packet.bytes());
                return Ok(Some(packet.len));
            }
        }
        Ok(None)
    }

    fn wake(&self) -> io::Result<()> {
        (&self.event).write_all(&1_u64.to_ne_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_survives_partial_queue_drain_and_reports_failure() {
        let inbox = Inbox::new().unwrap();
        let ready = || {
            let mut fd = libc::pollfd {
                fd: inbox.event.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: fd доступен ядру до возврата неблокирующей проверки.
            assert!(unsafe { libc::poll(&mut fd, 1, 0) } >= 0);
            fd.revents & libc::POLLIN != 0
        };
        let mut output = [0; MTU];
        assert!(!ready());
        inbox.push(&[1]).unwrap();
        inbox.push(&[2]).unwrap();
        assert!(ready());
        assert_eq!(inbox.pop(&mut output).unwrap(), Some(1));
        assert_eq!(output[0], 1);
        assert!(ready());
        assert_eq!(inbox.pop(&mut output).unwrap(), Some(1));
        assert_eq!(output[0], 2);
        assert!(!ready());
        inbox.finish(io::ErrorKind::BrokenPipe.into());
        assert!(ready());
        assert_eq!(
            inbox.pop(&mut output).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
