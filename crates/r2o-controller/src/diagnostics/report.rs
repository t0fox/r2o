//! Сериализация снимка без копирования колец и полного буфера JSON.

use super::{
    MEMORY_HISTORY_CAPACITY, MEMORY_HISTORY_FIELDS, REPORT_MAX, Recorder, SAMPLE_INTERVAL,
};
use serde::Serialize;
use serde::ser::{SerializeMap, SerializeSeq, SerializeTuple};
use serde_json::Value;
use std::fs::File;
use std::io::{BufWriter, Write};

#[derive(Clone)]
#[cfg_attr(test, derive(Default))]
pub(super) struct MemoryRow {
    pub(super) at: u64,
    pub(super) mono_s: u64,
    pub(super) rss_kib: Option<i32>,
    pub(super) vm_data_kib: Option<i32>,
    pub(super) vm_swap_kib: Option<i32>,
    pub(super) rollup_status: u8,
    pub(super) rollup_errno: Option<i32>,
    pub(super) rollup: Option<[Option<i32>; 5]>,
    pub(super) rss_anon_kib: Option<i32>,
    pub(super) bytes: [Option<i32>; 6],
    pub(super) counts: [u8; 4],
    pub(super) epoch: u64,
}

struct RelativeRow<'a>(&'a MemoryRow, (u64, u64));

impl Serialize for RelativeRow<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (row, (at, mono_s)) = (self.0, self.1);
        let mut fields = serializer.serialize_tuple(MEMORY_HISTORY_FIELDS.len())?;
        fields.serialize_element(&row.at.saturating_sub(at))?;
        fields.serialize_element(&row.mono_s.saturating_sub(mono_s))?;
        fields.serialize_element(&row.rss_kib)?;
        fields.serialize_element(&row.vm_data_kib)?;
        fields.serialize_element(&row.vm_swap_kib)?;
        fields.serialize_element(&row.rollup_status)?;
        fields.serialize_element(&row.rollup_errno)?;
        fields.serialize_element(&row.rollup)?;
        fields.serialize_element(&row.rss_anon_kib)?;
        for n in &row.bytes {
            fields.serialize_element(n)?;
        }
        for n in &row.counts {
            fields.serialize_element(n)?;
        }
        fields.serialize_element(&row.epoch)?;
        fields.end()
    }
}

struct Rows<'a> {
    recorder: &'a Recorder,
    skip: usize,
    base: (u64, u64),
}

impl Serialize for Rows<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq =
            serializer.serialize_seq(Some(self.recorder.memory_history.len() - self.skip))?;
        for row in self.recorder.memory_history.iter().skip(self.skip) {
            seq.serialize_element(&RelativeRow(row, self.base))?;
        }
        seq.end()
    }
}

#[derive(Serialize)]
struct History<'a> {
    capacity: usize,
    sample_interval_ms: u128,
    time_base: [Option<u64>; 2],
    smaps_rollup_status_codes: [&'static str; 5],
    fields: [&'static str; 20],
    samples: Rows<'a>,
}

struct Samples<'a>(&'a Recorder, usize);

impl Serialize for Samples<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.samples.iter().skip(self.1))
    }
}

#[derive(Serialize)]
struct ReportBudget {
    max_bytes: usize,
    omitted_samples: usize,
    omitted_memory_rows: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    omitted_sections: Option<[&'static str; 2]>,
}

struct Header<'a> {
    value: &'a Value,
    compact: bool,
}

impl Serialize for Header<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Some(fields) = self.value.as_object().filter(|_| self.compact) else {
            return self.value.serialize(serializer);
        };
        #[derive(Serialize)]
        struct Local<'a> {
            kernel_nfqueue: &'a Value,
            voice_admission_rejections: &'a Value,
        }
        let mut map = serializer.serialize_map(Some(fields.len()))?;
        for (key, value) in fields {
            if key == "observation_pipeline" {
                map.serialize_entry(
                    key,
                    &Local {
                        kernel_nfqueue: &value["kernel_nfqueue"],
                        voice_admission_rejections: &value["voice_admission_rejections"],
                    },
                )?;
            } else {
                map.serialize_entry(key, value)?;
            }
        }
        map.end()
    }
}

#[derive(Serialize)]
struct ReportView<'a> {
    #[serde(flatten)]
    current: Header<'a>,
    anomalies: &'a std::collections::VecDeque<Value>,
    events: &'a std::collections::VecDeque<super::StoredEvent>,
    limit_transitions: &'a std::collections::VecDeque<Value>,
    samples: Samples<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    samples_overwritten: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_budget: Option<ReportBudget>,
    memory_history: History<'a>,
    memory_history_overwritten: u64,
}

pub(super) struct Report<'a> {
    recorder: &'a Recorder,
    current: Value,
}

impl<'a> Report<'a> {
    pub(super) fn new(recorder: &'a Recorder, current: Value) -> Self {
        Self { recorder, current }
    }

    fn view(&self, sample_skip: usize, memory_skip: usize, compact: bool) -> ReportView<'_> {
        let recorder = self.recorder;
        let base = recorder
            .memory_history
            .front()
            .map(|row| (row.at, row.mono_s));
        ReportView {
            current: Header {
                value: &self.current,
                compact,
            },
            anomalies: &recorder.anomalies,
            events: &recorder.events,
            limit_transitions: &recorder.limits,
            samples: Samples(recorder, sample_skip),
            samples_overwritten: (!recorder.secondary).then(|| {
                recorder
                    .sample_total
                    .saturating_sub((recorder.samples.len() - sample_skip) as u64)
            }),
            report_budget: (!recorder.secondary).then_some(ReportBudget {
                max_bytes: REPORT_MAX,
                omitted_samples: sample_skip,
                omitted_memory_rows: memory_skip,
                omitted_sections: compact.then_some([
                    "observation_pipeline.families",
                    "observation_pipeline.firewall",
                ]),
            }),
            memory_history: History {
                capacity: MEMORY_HISTORY_CAPACITY,
                sample_interval_ms: SAMPLE_INTERVAL.as_millis(),
                time_base: base.map_or([None; 2], |(at, mono_s)| [Some(at), Some(mono_s)]),
                smaps_rollup_status_codes: [
                    "not-read",
                    "unavailable",
                    "ok",
                    "parse-error",
                    "unsupported",
                ],
                fields: MEMORY_HISTORY_FIELDS,
                samples: Rows {
                    recorder,
                    skip: memory_skip,
                    base: base.unwrap_or_default(),
                },
            },
            memory_history_overwritten: recorder
                .memory_total
                .saturating_sub((recorder.memory_history.len() - memory_skip) as u64),
        }
    }

    fn bounded_view(&self) -> serde_json::Result<ReportView<'_>> {
        let samples = &self.recorder.samples;
        let memory = &self.recorder.memory_history;
        let sample_count = samples.len();
        let mut sample_skip = sample_count.saturating_sub(1);
        let mut memory_skip = memory.len().saturating_sub(1);
        if self.recorder.secondary {
            return Ok(self.view(sample_skip, memory_skip, false));
        }
        // Резервируем весь журнал и самые свежие точки. Размеры сэмплов уже
        // посчитаны при попадании в кольцо, поэтому базовая оценка идёт без
        // повторной сериализации сэмплов. Числа пропусков в заголовке могут
        // только уменьшиться.
        let mut latest = self.view(sample_count, memory_skip, false);
        let sample_size = |sample: &super::StoredSample| -> serde_json::Result<usize> {
            let size = sample.r2o_serialized_size();
            if size != 0 {
                Ok(size)
            } else {
                serialized_size(sample)
            }
        };
        let latest_sample_bytes = match samples.back() {
            Some(sample) => sample_size(sample)?,
            None => 0,
        };
        let mut required = serialized_size(&latest)?.saturating_add(latest_sample_bytes);
        // Два снимка datapath и снимок firewall могут занять до 3 × 96 КиБ.
        // При нехватке места даже для одной точки оставляем их экспорт runtime.
        if required > REPORT_MAX && self.current["observation_pipeline"].is_object() {
            latest = self.view(sample_count, memory_skip, true);
            required = serialized_size(&latest)?.saturating_add(latest_sample_bytes);
        }
        let mut space = REPORT_MAX.saturating_sub(required);
        for sample in samples.iter().rev().skip(1) {
            let size = sample_size(sample)?.saturating_add(1);
            if size > space {
                break;
            }
            space -= size;
            sample_skip -= 1;
        }
        for row in memory.iter().rev().skip(1) {
            let size = serialized_size(&RelativeRow(row, latest.memory_history.samples.base))? + 1;
            if size > space {
                break;
            }
            space -= size;
            memory_skip -= 1;
        }
        Ok(self.view(sample_skip, memory_skip, latest.current.compact))
    }
}

pub(super) trait SerializeReport {
    fn write_to(&self, writer: impl Write) -> serde_json::Result<()>;
}

impl SerializeReport for Report<'_> {
    fn write_to(&self, writer: impl Write) -> serde_json::Result<()> {
        serde_json::to_writer(writer, &self.bounded_view()?)
    }
}

#[cfg(test)]
impl SerializeReport for Value {
    fn write_to(&self, writer: impl Write) -> serde_json::Result<()> {
        serde_json::to_writer(writer, self)
    }
}

/// Учитывает точный размер, пишет на диск максимум REPORT_MAX байт.
struct BoundedWriter<W> {
    writer: W,
    size: usize,
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let remaining = REPORT_MAX.saturating_sub(self.size);
        self.writer
            .write_all(&bytes[..bytes.len().min(remaining)])?;
        self.size += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

pub(super) fn serialized_size(value: &impl Serialize) -> serde_json::Result<usize> {
    let mut counter = BoundedWriter {
        writer: std::io::sink(),
        size: 0,
    };
    serde_json::to_writer(&mut counter, value)?;
    Ok(counter.size)
}

pub(super) fn write_bounded(
    file: &mut File,
    report: &impl SerializeReport,
) -> Result<(), (&'static str, i32)> {
    let io_error = |err: std::io::Error| ("flush-close", err.raw_os_error().unwrap_or(0));
    let mut writer = BoundedWriter {
        writer: BufWriter::with_capacity(16 * 1024, file),
        size: 0,
    };
    report
        .write_to(&mut writer)
        .map_err(|err| match err.io_error_kind() {
            Some(_) => (
                "flush-close",
                std::io::Error::from(err).raw_os_error().unwrap_or(0),
            ),
            None => ("serialize", 0),
        })?;
    if writer.size > REPORT_MAX {
        return Err(("size-limit", libc::EFBIG));
    }
    writer.flush().map_err(io_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs::{self, OpenOptions};

    #[test]
    fn bounded_report_never_writes_past_limit_and_preserves_time_base() {
        let name = std::env::temp_dir().join(format!("r2o-diag-bound-{}", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&name)
            .unwrap();
        let mut recorder = Recorder::new(name.clone(), name.clone());
        for index in 0..512 {
            recorder.memory_history.push_back(MemoryRow {
                at: 9_000 + 60 * index,
                mono_s: 60 * index,
                rss_kib: Some(8192),
                rollup_status: 4,
                epoch: 1,
                ..Default::default()
            });
        }
        recorder.memory_total = 520;
        let report = Report::new(
            &recorder,
            json!({
                "schema": 1, "other": "x".repeat(REPORT_MAX - 4000),
            }),
        );
        write_bounded(&mut file, &report).unwrap();
        let bytes = fs::read(&name).unwrap();
        assert!(bytes.len() <= REPORT_MAX);
        let report: Value = serde_json::from_slice(&bytes).unwrap();
        let rows = report["memory_history"]["samples"].as_array().unwrap();
        assert!((1..512).contains(&rows.len()));
        assert_eq!(report["memory_history"]["time_base"], json!([9000, 0]));
        assert_eq!(rows[0][0], (512 - rows.len()) * 60);
        assert_eq!(rows.last().unwrap()[1], 511 * 60);
        assert_eq!(report["memory_history_overwritten"], 520 - rows.len());
        assert_eq!(report["other"].as_str().unwrap().len(), REPORT_MAX - 4000);
        drop(file);
        fs::remove_file(name).unwrap();
    }

    // R2O_DIAGNOSTIC_REPLAY задаёт локальный экспорт панели. В CI воспроизводим
    // ту же ситуацию на обезличенных данных. В обоих случаях дополняем кольцо
    // повторами последней точки с новым временем, сохраняя исходные события.
    #[cfg(unix)]
    #[test]
    fn full_sample_ring_keeps_publishing_after_memory_is_trimmed() {
        use super::super::{SAMPLE_CAPACITY, StoredEvent};
        use serde_json::value::to_raw_value;
        use std::io::Seek;
        use std::os::unix::fs::OpenOptionsExt;
        let export = std::env::var_os("R2O_DIAGNOSTIC_REPLAY");
        let mut current: Value = if let Some(path) = &export {
            serde_json::from_reader(File::open(path).unwrap()).unwrap()
        } else {
            let mut fixture = super::super::StoredSample::test_default(1, 0);
            fixture.worker_oldest_type = Box::leak("x".repeat(3000).into_boxed_str());
            let fixture = serde_json::to_value(fixture).unwrap();
            json!({
                "schema": 2,
                "samples": vec![fixture; 114],
                "events": vec![json!({"reason_detail":"я".repeat(630)}); super::super::EVENT_CAPACITY],
                "limit_transitions": [], "anomalies": [],
            })
        };
        // Панель подменяет firewall и добавляет несколько отдельных снимков.
        // Удаляем их даже для нижней оценки размера исходного report.json.
        let obj = current.as_object_mut().unwrap();
        for key in [
            "runtime",
            "controller_reports",
            "ipv6_controller",
            "exported_at_ms",
            "refresh",
            "telegram_sessions",
            "memory_history",
            "samples_overwritten",
            "memory_history_overwritten",
            "report_budget",
        ] {
            obj.remove(key);
        }
        if let Some(pipeline) = obj.get_mut("observation_pipeline") {
            pipeline.as_object_mut().unwrap().remove("firewall");
        }
        let name = std::env::temp_dir().join(format!("r2o-diag-roll-{}", std::process::id()));
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .mode(0o600)
            .create_new(true)
            .open(&name)
            .unwrap();
        fs::remove_file(&name).unwrap();
        let mut recorder = Recorder::new(name.clone(), name);
        recorder.secondary = false;
        recorder.limits = serde_json::from_value(obj.remove("limit_transitions").unwrap()).unwrap();
        recorder.anomalies = serde_json::from_value(obj.remove("anomalies").unwrap()).unwrap();
        let events = obj.remove("events").unwrap();
        for event in events.as_array().unwrap() {
            recorder.events.push_back(StoredEvent {
                raw: to_raw_value(event).unwrap(),
                terminal: true,
            });
        }
        let samples = obj.remove("samples").unwrap();
        let source = samples.as_array().unwrap();
        let mut latest = source.last().unwrap().clone();
        let mut too_large = 0;
        let mut published = 0;
        let end = SAMPLE_CAPACITY + if export.is_some() { 120 } else { 3 };
        for n in 1..=end {
            if n > source.len() {
                latest["at"] = json!(latest["at"].as_u64().unwrap() + 60);
                latest["mono_ms"] = json!(latest["mono_ms"].as_u64().unwrap() + 60_000);
            }
            let point = source.get(n - 1).unwrap_or(&latest);
            recorder.r2o_push_sample(super::super::StoredSample::from_test_value(
                point, n as u64, 0,
            ));
            recorder.memory_history.push_back(MemoryRow {
                at: point["at"].as_u64().unwrap(),
                mono_s: point["mono_ms"].as_u64().unwrap() / 1000,
                ..Default::default()
            });
            if n < source.len() {
                continue;
            }
            current["captured_at"] = point["at"].clone();
            recorder.sample_total = n as u64;
            recorder.memory_total = n as u64;
            let report = Report::new(&recorder, current);
            // Даже удалив ВСЕ строки памяти, старая схема обязана была
            // сериализовать каждый подробный снимок и журнал целиком.
            let mut floor = report.view(0, n, false);
            floor.report_budget = None;
            let old_bytes = serialized_size(&floor).unwrap();
            if old_bytes > REPORT_MAX {
                too_large += 1;
            }
            file.rewind().unwrap();
            file.set_len(0).unwrap();
            write_bounded(&mut file, &report).unwrap();
            let size = file.metadata().unwrap().len() as usize;
            assert!(size <= REPORT_MAX);
            file.rewind().unwrap();
            let saved: Value = serde_json::from_reader(&file).unwrap();
            let kept = saved["samples"].as_array().unwrap();
            let rows = saved["memory_history"]["samples"].as_array().unwrap();
            assert_eq!(saved["captured_at"], point["at"]);
            assert!(kept.last() == Some(point));
            assert!(saved["events"] == events);
            assert_eq!(saved["samples_overwritten"], n - kept.len());
            assert_eq!(saved["memory_history_overwritten"], n - rows.len());
            assert_eq!(
                saved["report_budget"]["omitted_samples"],
                recorder.samples.len() - kept.len()
            );
            assert_eq!(
                rows.last().unwrap()[0],
                point["at"].as_u64().unwrap() - recorder.memory_history.front().unwrap().at
            );
            if n == SAMPLE_CAPACITY || n == end || (too_large == 1 && old_bytes > REPORT_MAX) {
                eprintln!(
                    "points={n} old_min_bytes={old_bytes} size={size} samples={} memory={}",
                    kept.len(),
                    rows.len()
                );
            }
            current = report.current;
            published += 1;
        }
        eprintln!("published={published} old_over_limit={too_large}");
        assert!(too_large > 0);
    }

    #[test]
    fn oversized_header_omits_only_runtime_duplicates() {
        let mut recorder = Recorder::new(Default::default(), Default::default());
        recorder.secondary = false;
        recorder.sample_total = 1;
        recorder.r2o_push_sample(super::super::StoredSample::test_default(99, 0));
        recorder.memory_total = 1;
        recorder.memory_history.push_back(MemoryRow::default());
        for _ in 0..super::super::EVENT_CAPACITY {
            recorder.events.push_back(super::super::StoredEvent {
                raw: serde_json::value::to_raw_value(&json!({"reason_detail":"x".repeat(1200)}))
                    .unwrap(),
                terminal: true,
            });
        }
        recorder.limits = vec![json!({"data":"x".repeat(1150)}); 32].into();
        let mut current = json!({
            "runtime_evidence":{"meta_verification":"x".repeat(48*1024)},
            "observation_pipeline":{
                "families": ["x".repeat(95*1024), "y".repeat(95*1024)],
                "firewall": "z".repeat(95*1024),
                "kernel_nfqueue": [{"depth":1}],
                "voice_admission_rejections":{"total":3}
            }
        });
        for compact in [true, false] {
            let report = Report::new(&recorder, current);
            let mut bytes = Vec::new();
            report.write_to(&mut bytes).unwrap();
            assert!(bytes.len() <= REPORT_MAX);
            let saved: Value = serde_json::from_slice(&bytes).unwrap();
            let pipe = &saved["observation_pipeline"];
            assert_eq!(pipe["voice_admission_rejections"]["total"], 3);
            assert_eq!(pipe["kernel_nfqueue"][0]["depth"], 1);
            assert_eq!(
                saved["events"].as_array().unwrap().len(),
                super::super::EVENT_CAPACITY
            );
            assert_eq!(saved["samples"][0]["at"], 99);
            assert_eq!(
                saved["memory_history"]["samples"].as_array().unwrap().len(),
                1
            );
            assert_eq!(
                saved["report_budget"]["omitted_sections"].is_array(),
                compact
            );
            assert_eq!(pipe.get("families").is_none(), compact);
            assert_eq!(pipe.get("firewall").is_none(), compact);
            current = report.current;
            current["observation_pipeline"]["firewall"] = json!({"active_marker":true});
        }
    }
}
