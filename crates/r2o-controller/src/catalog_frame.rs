use r2o_core::control::FRAME_MAX;
use std::borrow::Cow;
use std::io::{self, Write};
use std::sync::Arc;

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
}

#[derive(Default)]
pub(super) struct CatalogFrameWriter {
    buffer: Vec<u8>,
    cached: Option<(Arc<Vec<u8>>, usize)>,
}

impl CatalogFrameWriter {
    pub(super) fn write(&mut self, frame: &CatalogFrame, out: &mut impl Write) -> io::Result<()> {
        let Some(records) = &frame.records else {
            return out.write_all(&frame.prefix);
        };
        let prefix_len = frame.prefix.len();
        if self
            .cached
            .as_ref()
            .is_none_or(|(plan, len)| *len != prefix_len || !Arc::ptr_eq(plan, records))
        {
            self.buffer.resize(prefix_len, 0);
            self.buffer.extend_from_slice(records);
            self.cached = Some((Arc::clone(records), prefix_len));
        }
        // Кадр начинается с начала выделенного буфера, независимо от длины имени.
        self.buffer[..prefix_len].copy_from_slice(&frame.prefix);
        out.write_all(&self.buffer)
    }
}

pub(super) enum CatalogPlanRecords {
    Inline(Vec<u8>),
    Shared(Arc<Vec<u8>>),
}

#[derive(Clone, Copy)]
pub(super) enum CatalogPlanStorage {
    Contiguous,
    Shared,
}

impl CatalogPlanStorage {
    // В Malta QEMU сборка кадров при отправке замедляла синхронизацию службы MIPS.
    pub(super) const SERVICE: Self = if cfg!(target_arch = "mips") {
        Self::Contiguous
    } else {
        Self::Shared
    };
}

impl CatalogPlanRecords {
    pub(super) fn new(bytes: Vec<u8>, storage: CatalogPlanStorage) -> Self {
        // Короткие планы отправляются одним буфером без общего владения.
        if bytes.len() >= 256 && matches!(storage, CatalogPlanStorage::Shared) {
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
        let plans = CatalogPlanRecords::new(payload.clone(), CatalogPlanStorage::Shared);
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
        let contiguous = CatalogPlanRecords::new(payload.clone(), CatalogPlanStorage::Contiguous)
            .frame(name)
            .unwrap();
        assert!(contiguous.records.is_none());
        assert_eq!(contiguous.prefix(), for_name.wire().as_ref());

        let name = |records: &[u8]| encode_set_name("x", SHAPE_MODERN, 4, records);
        assert!(
            CatalogPlanRecords::new(vec![0; FRAME_MAX - 6], CatalogPlanStorage::Shared)
                .frame(name)
                .is_ok()
        );
        assert!(
            CatalogPlanRecords::new(vec![0; FRAME_MAX - 5], CatalogPlanStorage::Shared)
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
        let plans = CatalogPlanRecords::new(payload, CatalogPlanStorage::Shared);
        let second_plan = CatalogPlanRecords::new(vec![10; 482], CatalogPlanStorage::Shared);
        let mut frame_writer = CatalogFrameWriter::default();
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
            frame_writer.write(&frame, &mut writer).unwrap();
            assert_eq!(writer.bytes, frame.wire().as_ref());
            let decoded = read_frame(&mut writer.bytes.as_slice()).unwrap();
            let records = 1 + host.len() + 2;
            assert_eq!(&decoded.body[records..], frame.records(&[]));
        }
    }
}
