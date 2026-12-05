use r2o_core::control::FRAME_MAX;
use std::borrow::Cow;
use std::io::{self, IoSlice, Write};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;
use std::sync::Arc;

pub(super) const CATALOG_SYNC_CHUNK: usize = 8;
#[cfg(any(target_os = "linux", test))]
const CATALOG_BATCH_BYTES: usize = 16 * 1024;

#[derive(Debug, Default)]
pub(super) struct CatalogFrame {
    prefix: Box<[u8]>,
    records: Option<Arc<Vec<u8>>>,
}

impl From<Vec<u8>> for CatalogFrame {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            prefix: bytes.into_boxed_slice(),
            records: None,
        }
    }
}

impl CatalogFrame {
    pub(super) fn prefix(&self) -> &[u8] {
        &self.prefix
    }

    pub(super) fn kind(&self) -> Option<u16> {
        Some(u16::from_be_bytes(*self.prefix.get(4..)?.first_chunk()?))
    }

    pub(super) fn records<'a>(&'a self, inline: &'a [u8]) -> &'a [u8] {
        self.records.as_deref().map_or(inline, Vec::as_slice)
    }

    pub(super) fn wire(&self) -> Cow<'_, [u8]> {
        if let Some(records) = &self.records {
            let mut wire = Vec::with_capacity(self.prefix.len() + records.len());
            wire.extend_from_slice(&self.prefix);
            wire.extend_from_slice(records);
            Cow::Owned(wire)
        } else {
            Cow::Borrowed(&self.prefix)
        }
    }
    #[inline(never)]
    pub(super) fn write(&self, out: &mut impl Write) -> io::Result<()> {
        let Some(records) = &self.records else {
            return out.write_all(&self.prefix);
        };
        let mut slices = [IoSlice::new(&self.prefix), IoSlice::new(records)];
        write_slices(out, &mut slices)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn write_batch<'a>(
        frames: impl Iterator<Item = &'a CatalogFrame>,
        socket: &mut UnixStream,
    ) -> io::Result<usize> {
        Self::write_batch_with(frames, socket, send_batch_now)
    }

    #[cfg(any(target_os = "linux", test))]
    fn write_batch_with<'a, W: Write>(
        frames: impl Iterator<Item = &'a CatalogFrame>,
        out: &mut W,
        mut try_send: impl FnMut(&mut W, &[IoSlice<'_>]) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let mut slices = [IoSlice::new(&[]); 2 * CATALOG_SYNC_CHUNK];
        let mut ends = [(0, 0); CATALOG_SYNC_CHUNK + 1];
        let mut count = 0;
        let mut bytes = 0;
        let mut slices_used = 0;
        for frame in frames.take(CATALOG_SYNC_CHUNK) {
            let records = frame.records(&[]);
            let frame_len = frame.prefix.len() + records.len();
            if frame.prefix.is_empty() || frame_len > CATALOG_BATCH_BYTES - bytes {
                break;
            }
            slices[slices_used] = IoSlice::new(&frame.prefix);
            slices_used += 1;
            if !records.is_empty() {
                slices[slices_used] = IoSlice::new(records);
                slices_used += 1;
            }
            bytes += frame_len;
            count += 1;
            ends[count] = (bytes, slices_used);
        }
        if count < 2 {
            return Ok(0);
        }
        let mut written = match try_send(out, &slices[..slices_used]) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(0),
        };
        if written == bytes {
            return Ok(count);
        }
        let complete = ends[1..=count].partition_point(|&(end, _)| end <= written);
        let (start, first) = ends[complete];
        written -= start;
        if written == 0 {
            return Ok(complete);
        }

        // Завершаем начатый кадр до отправки следующего. При обрыве поток больше непригоден.
        let mut tail = &mut slices[first..ends[complete + 1].1];
        IoSlice::advance_slices(&mut tail, written);
        write_slices(out, tail)?;
        Ok(complete + 1)
    }
}

#[inline(never)]
fn write_slices(out: &mut impl Write, mut remaining: &mut [IoSlice<'_>]) -> io::Result<()> {
    while !remaining.is_empty() {
        match out.write_vectored(remaining) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "не удалось дописать управляющий кадр каталога",
                ));
            }
            Ok(bytes) => IoSlice::advance_slices(&mut remaining, bytes),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn send_batch_now(socket: &mut UnixStream, slices: &[IoSlice<'_>]) -> io::Result<usize> {
    // Нулевая структура задаёт отправку по подключённому сокету без служебных данных.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = slices.as_ptr().cast::<libc::iovec>().cast_mut();
    message.msg_iovlen = slices.len() as _;
    // IoSlice совпадает с iovec по ABI. sendmsg читает срезы только во время вызова.
    let result = unsafe {
        libc::sendmsg(
            socket.as_raw_fd(),
            &message,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result as usize)
    }
}

pub(super) enum CatalogPlanRecords {
    Inline(Vec<u8>),
    Shared(Arc<Vec<u8>>),
}

impl CatalogPlanRecords {
    pub(super) fn new(bytes: Vec<u8>) -> Self {
        // Короткие планы отправляются одним буфером без общего владения.
        if bytes.len() >= 256 {
            Self::Shared(Arc::new(bytes))
        } else {
            Self::Inline(bytes)
        }
    }

    pub(super) fn frame(
        &self,
        encode: impl FnOnce(&[u8]) -> Result<Vec<u8>, &'static str>,
    ) -> Result<CatalogFrame, &'static str> {
        match self {
            Self::Inline(records) => encode(records).map(CatalogFrame::from),
            Self::Shared(records) => {
                // Штатный кодировщик проверяет цель и строит кадр без записей плана.
                let mut prefix = encode(&[])?;
                let len = prefix.len() - 4 + records.len();
                if len > FRAME_MAX {
                    return Err("кадр слишком длинный");
                }
                prefix[..4].copy_from_slice(&(len as u32).to_be_bytes());
                Ok(CatalogFrame {
                    prefix: prefix.into_boxed_slice(),
                    records: Some(Arc::clone(records)),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2o_core::control::{SHAPE_MODERN, encode_set_endpoint, encode_set_name, read_frame};

    #[test]
    fn общие_байты_дают_прежние_кадры_для_имени_и_endpoint() {
        let payload = vec![0x31; 1_500];
        let plans = CatalogPlanRecords::new(payload.clone());
        let name = |records: &[u8]| encode_set_name("profile.example", SHAPE_MODERN, 4, records);
        let endpoint = |records: &[u8]| {
            encode_set_endpoint("[2001:db8::8]:8443".parse().unwrap(), SHAPE_MODERN, records)
        };
        let for_name = plans.frame(name).unwrap();
        let for_endpoint = plans.frame(endpoint).unwrap();
        assert!(Arc::ptr_eq(
            for_name.records.as_ref().unwrap(),
            for_endpoint.records.as_ref().unwrap()
        ));
        assert_eq!(for_name.wire().as_ref(), name(&payload).unwrap());
        assert_eq!(for_endpoint.wire().as_ref(), endpoint(&payload).unwrap());
        let contiguous = CatalogPlanRecords::Inline(payload.clone())
            .frame(name)
            .unwrap();
        assert!(contiguous.records.is_none());
        assert_eq!(contiguous.prefix(), for_name.wire().as_ref());

        let name = |records: &[u8]| encode_set_name("x", SHAPE_MODERN, 4, records);
        assert!(
            CatalogPlanRecords::new(vec![0; FRAME_MAX - 6])
                .frame(name)
                .is_ok()
        );
        assert!(
            CatalogPlanRecords::new(vec![0; FRAME_MAX - 5])
                .frame(name)
                .is_err()
        );
    }

    #[test]
    fn частичные_записи_продолжаются_с_точной_позиции() {
        #[derive(Default)]
        struct PartialWriter {
            writes: usize,
            bytes: Vec<u8>,
        }

        impl Write for PartialWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.writes += 1;
                if self.writes == 2 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let len = data.len().min(7);
                self.bytes.extend_from_slice(&data[..len]);
                Ok(len)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let payload: Vec<_> = (0..256).map(|byte| byte as u8).collect();
        let plans = CatalogPlanRecords::new(payload);
        let second_plan = CatalogPlanRecords::new(vec![10; 482]);
        let mut writer = PartialWriter::default();
        for (plan, host) in [
            (&plans, "xyz"),
            (&plans, "abc"),
            (&plans, "longer-name.example"),
            (&second_plan, "x"),
            (&plans, "xy"),
        ] {
            let frame = plan
                .frame(|records| encode_set_name(host, SHAPE_MODERN, 4, records))
                .unwrap();
            writer.bytes.clear();
            frame.write(&mut writer).unwrap();
            assert_eq!(writer.bytes, frame.wire().as_ref());
            let decoded = read_frame(&mut writer.bytes.as_slice()).unwrap();
            let records = 1 + host.len() + 2;
            assert_eq!(&decoded.body[records..], frame.records(&[]));
        }
    }

    #[test]
    fn пакет_сохраняет_порядок_кадров_и_ограничивает_размер() {
        let payload = vec![0x31; 1_500];
        let plan = CatalogPlanRecords::new(payload);
        let first = encode_set_name("first.example", SHAPE_MODERN, 4, &[])
            .unwrap()
            .into();
        let second = plan
            .frame(|records| encode_set_name("second.example", SHAPE_MODERN, 4, records))
            .unwrap();
        let large = CatalogFrame::from(vec![0; CATALOG_BATCH_BYTES]);
        let mut wire = Vec::new();
        let sent = CatalogFrame::write_batch_with(
            [&first, &second, &large, &first].into_iter(),
            &mut wire,
            |wire, slices| {
                assert_eq!(slices.len(), 3);
                for slice in slices {
                    wire.extend_from_slice(slice);
                }
                Ok(wire.len())
            },
        )
        .unwrap();
        assert_eq!(sent, 2);
        assert_eq!(
            wire,
            [first.wire().as_ref(), second.wire().as_ref()].concat()
        );
    }

    #[test]
    fn после_короткой_записи_дописывается_только_начатый_кадр() {
        #[derive(Default)]
        struct ShortWriter {
            bytes: Vec<u8>,
            writes: usize,
        }

        impl Write for ShortWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.writes += 1;
                if self.writes == 1 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let count = bytes.len().min(7);
                self.bytes.extend_from_slice(&bytes[..count]);
                Ok(count)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let plan = CatalogPlanRecords::new(vec![19; 256]);
        let frame = plan
            .frame(|records| encode_set_name("one.example", SHAPE_MODERN, 6, records))
            .unwrap();
        let complete = frame.wire();
        let expected = [complete.as_ref(), complete.as_ref()].concat();
        let written = complete.len() + 5;
        let mut out = ShortWriter::default();
        let sent = CatalogFrame::write_batch_with([&frame; 3].into_iter(), &mut out, |out, _| {
            out.bytes.extend_from_slice(&expected[..written]);
            Ok(written)
        })
        .unwrap();
        assert_eq!(sent, 2);
        assert_eq!(out.bytes, expected);

        let mut out = ShortWriter::default();
        let sent = CatalogFrame::write_batch_with([&frame; 2].into_iter(), &mut out, |_, _| {
            Err(io::ErrorKind::WouldBlock.into())
        })
        .unwrap();
        assert_eq!(sent, 0);
        assert_eq!(out.writes, 0);
        assert!(out.bytes.is_empty());
    }
}
