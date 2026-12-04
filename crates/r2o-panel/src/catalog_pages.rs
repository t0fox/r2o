use crate::live_status::{check_json_value, write_object};
use crate::server::{BOXES_PREFIX, GROUPS_KEY, scan_json_value};
use r2o_core::live_index::LiveIndex;
use serde_json::ser::CompactFormatter;
use serde_json::{Map, Value};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;

const SIGNALS_PREFIX: &[u8] = b",\"signals\":[";
const PAGE_BYTES: u64 = 64 * 1024;
const HEADER_BYTES: u64 = 1024;
const PAGE_ROWS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Header,
    Signals,
    Plans,
    Bindings,
    Groups,
}

impl Section {
    fn code(self) -> u8 {
        match self {
            Self::Header => 0,
            Self::Signals => 1,
            Self::Plans => 2,
            Self::Bindings => 3,
            Self::Groups => 4,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cursor {
    section: Section,
    at: u64,
    box_at: u64,
    scan: u16,
}

impl Cursor {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.');
        let section = match parts.next()? {
            "0" => Section::Header,
            "1" => Section::Signals,
            "2" => Section::Plans,
            "3" => Section::Bindings,
            "4" => Section::Groups,
            _ => return None,
        };
        let at = u64::from_str_radix(parts.next()?, 16).ok()?;
        let box_at = u64::from_str_radix(parts.next()?, 16).ok()?;
        let scan = parts
            .next()
            .map(|state| u16::from_str_radix(state, 16))
            .transpose()
            .ok()?
            .unwrap_or(0);
        (parts.next().is_none()
            && scan & 0x00ff <= 128
            && scan & !0x03ff == 0
            && (scan & 0x0200 == 0 || scan & 0x0100 != 0)
            && (scan == 0 || (scan & 0x00ff != 0 && section != Section::Header)))
            .then_some(Self {
                section,
                at,
                box_at,
                scan,
            })
    }

    fn encode(self) -> String {
        format!(
            "{}.{:x}.{:x}.{:x}",
            self.section.code(),
            self.at,
            self.box_at,
            self.scan
        )
    }
}

#[derive(Clone, Copy)]
pub(crate) enum PageError {
    Cursor,
    Snapshot,
}

struct BoxPage<'a> {
    header: Map<String, Value>,
    signals: Vec<&'a [u8]>,
    plans: Vec<&'a [u8]>,
    bindings: Vec<&'a [u8]>,
}

pub(crate) fn read(
    file: &mut File,
    index: LiveIndex,
    cursor: Option<Cursor>,
    groups_len: Option<usize>,
) -> Result<Vec<u8>, PageError> {
    let groups = groups_len.is_some();
    let (origin, range) = offsets(index, groups_len);
    let begin = range.start;
    let end = range.end;
    let section = if groups {
        Section::Groups
    } else {
        Section::Header
    };
    let current = cursor.unwrap_or(Cursor {
        section,
        at: begin,
        box_at: 0,
        scan: 0,
    });
    if !range.contains(&current.at)
        || (current.section == Section::Groups) != groups
        || match current.section {
            Section::Header | Section::Groups => current.box_at != 0,
            _ => !(begin..current.at).contains(&current.box_at),
        }
    {
        return Err(PageError::Cursor);
    }

    let mut boxes = Vec::new();
    let mut families = Vec::new();
    let mut offset = 0;
    let mut section = current.section;
    let mut box_at = current.box_at;
    if box_at != 0 {
        let head = window(file, origin + box_at, origin + end, HEADER_BYTES)?;
        let (header, end) = box_header(&head).ok_or(PageError::Cursor)?;
        if box_at + end as u64 > current.at {
            return Err(PageError::Cursor);
        }
        boxes.push(header);
    }
    let raw = window(file, origin + current.at, origin + end, PAGE_BYTES)?;
    let mut rows = 0;
    let mut payload_bytes = 0;
    let mut finished = false;
    let mut scan = current.scan;
    let mut raw_cursor = None;
    if scan != 0 {
        raw_cursor = Some(format!("{:x}", current.at));
        (offset, scan) = skip_row(&raw, scan)?;
    }
    while scan == 0 {
        match (section, raw.get(offset)) {
            (_, None) => break,
            (_, Some(b',')) => {
                offset += 1;
            }
            (Section::Header | Section::Groups, Some(b']')) => {
                finished = true;
                break;
            }
            (Section::Header, Some(b'{')) => {
                if rows == PAGE_ROWS {
                    break;
                }
                let Some((header, bytes)) = box_header(&raw[offset..]) else {
                    if rows == 0 {
                        return Err(PageError::Snapshot);
                    }
                    break;
                };
                box_at = current.at + offset as u64;
                boxes.push(header);
                offset += bytes;
                section = Section::Signals;
                rows += 1;
            }
            (Section::Signals | Section::Plans | Section::Bindings, Some(b']')) => {
                let (delimiter, next): (&[u8], Section) = match section {
                    Section::Signals => (b"],\"plans\":[", Section::Plans),
                    Section::Plans => (b"],\"bindings\":[", Section::Bindings),
                    _ => (b"]}", Section::Header),
                };
                if raw.len() - offset < delimiter.len() {
                    break;
                }
                if !raw[offset..].starts_with(delimiter) {
                    return Err(PageError::Snapshot);
                }
                offset += delimiter.len();
                section = next;
                if section == Section::Header {
                    box_at = 0;
                }
            }
            (_, Some(b'{')) => {
                if rows == PAGE_ROWS {
                    break;
                }
                let Some(end) = scan_json_value(&raw, offset) else {
                    if offset == 0 && raw.len() as u64 == PAGE_BYTES {
                        raw_cursor = Some(format!("{:x}", current.at));
                        (offset, scan) = skip_row(&raw, 0)?;
                    }
                    break;
                };
                let row = &raw[offset..end];
                // Проверяем только полную запись. Её байты идут в ответ напрямую.
                check_json_value(row).ok_or(PageError::Snapshot)?;
                payload_bytes += row.len();
                if groups {
                    families.push(row);
                } else {
                    let header = boxes.last_mut().ok_or(PageError::Cursor)?;
                    match section {
                        Section::Signals => header.signals.push(row),
                        Section::Plans => header.plans.push(row),
                        Section::Bindings => header.bindings.push(row),
                        _ => return Err(PageError::Snapshot),
                    }
                }
                offset = end;
                rows += 1;
            }
            _ => return Err(PageError::Snapshot),
        }
    }
    if !finished && (offset == 0 || current.at + offset as u64 >= end) {
        return Err(PageError::Snapshot);
    }

    let next = (!finished).then(|| {
        Cursor {
            section,
            at: current.at + offset as u64,
            box_at,
            scan,
        }
        .encode()
    });
    encode_page(&boxes, &families, next, raw_cursor, payload_bytes)
}

fn encode_page(
    boxes: &[BoxPage<'_>],
    families: &[&[u8]],
    next: Option<String>,
    raw_cursor: Option<String>,
    payload_bytes: usize,
) -> Result<Vec<u8>, PageError> {
    let mut body = Vec::with_capacity(payload_bytes + HEADER_BYTES as usize + 64);
    body.extend_from_slice(b"{\"boxes\":[");
    for (index, record) in boxes.iter().enumerate() {
        if index != 0 {
            body.push(b',');
        }
        write_object(
            &mut body,
            &record.header,
            &mut CompactFormatter,
            |body, key, value, _| {
                let rows = match key {
                    "signals" => &record.signals,
                    "plans" => &record.plans,
                    "bindings" => &record.bindings,
                    _ => return serde_json::to_writer(body, value).map_err(Into::into),
                };
                write_rows(body, rows);
                Ok(())
            },
        )
        .map_err(|_| PageError::Snapshot)?;
    }
    body.extend_from_slice(b"],\"groups\":");
    write_rows(&mut body, families);
    body.extend_from_slice(b",\"next\":");
    serde_json::to_writer(&mut body, &next).map_err(|_| PageError::Snapshot)?;
    body.extend_from_slice(b",\"raw_cursor\":");
    serde_json::to_writer(&mut body, &raw_cursor).map_err(|_| PageError::Snapshot)?;
    body.push(b'}');
    Ok(body)
}

fn write_rows(body: &mut Vec<u8>, rows: &[&[u8]]) {
    body.push(b'[');
    for (index, row) in rows.iter().enumerate() {
        if index != 0 {
            body.push(b',');
        }
        body.extend_from_slice(row);
    }
    body.push(b']');
}

pub(crate) fn read_raw(
    file: &mut File,
    index: LiveIndex,
    start: u64,
    groups_len: Option<usize>,
) -> Result<(Vec<u8>, Option<u64>), PageError> {
    let (origin, range) = offsets(index, groups_len);
    if !range.contains(&start) {
        return Err(PageError::Cursor);
    }
    let bytes = window(file, origin + start, origin + range.end, PAGE_BYTES)?;
    let next = start + bytes.len() as u64;
    Ok((bytes, (next < range.end).then_some(next)))
}

fn offsets(index: LiveIndex, groups_len: Option<usize>) -> (u64, Range<u64>) {
    // Курсор задаёт смещение от начала секции в текущем снимке.
    // Ноль остаётся признаком отсутствия коробки в курсоре.
    if let Some(len) = groups_len {
        let begin = GROUPS_KEY.len() as u64 + 1;
        (index.tail_start, begin..begin + len as u64 - 1)
    } else {
        (
            index.head_end,
            BOXES_PREFIX.len() as u64..index.tail_start - index.head_end,
        )
    }
}

fn skip_row(raw: &[u8], mut state: u16) -> Result<(usize, u16), PageError> {
    const STRING: u16 = 0x0100;
    const ESCAPE: u16 = 0x0200;
    const DEPTH: u16 = 0x00ff;
    // У слишком длинной записи сохраняем только состояние разбора между фрагментами.
    for (offset, byte) in raw.iter().copied().enumerate() {
        if state & ESCAPE != 0 {
            state &= !ESCAPE;
        } else if state & STRING != 0 {
            match byte {
                b'"' => state &= !STRING,
                b'\\' => state |= ESCAPE,
                _ => {}
            }
        } else {
            match byte {
                b'"' => state |= STRING,
                b'[' | b'{' if state & DEPTH < 128 => state += 1,
                b']' | b'}' if state & DEPTH > 0 => {
                    state -= 1;
                    if state == 0 {
                        return Ok((offset + 1, 0));
                    }
                }
                b'[' | b'{' | b']' | b'}' => return Err(PageError::Snapshot),
                _ => {}
            }
        }
    }
    Ok((raw.len(), state))
}

fn window(file: &mut File, start: u64, end: u64, cap: u64) -> Result<Vec<u8>, PageError> {
    let len = end.checked_sub(start).ok_or(PageError::Cursor)?.min(cap);
    let mut bytes = vec![0; len as usize];
    file.seek(SeekFrom::Start(start))
        .map_err(|_| PageError::Snapshot)?;
    file.read_exact(&mut bytes)
        .map_err(|_| PageError::Snapshot)?;
    Ok(bytes)
}

fn box_header<'a>(raw: &[u8]) -> Option<(BoxPage<'a>, usize)> {
    if raw.first() != Some(&b'{') {
        return None;
    }
    let prefix = raw.get(..raw.len().min(HEADER_BYTES as usize))?;
    let end = memchr::memmem::find(prefix, SIGNALS_PREFIX)?;
    let mut json = prefix[..end].to_vec();
    json.push(b'}');
    let mut header: Map<String, Value> = serde_json::from_slice(&json).ok()?;
    header.get("id")?.as_str()?;
    for key in ["signals", "plans", "bindings"] {
        header.insert(key.to_owned(), Value::Null);
    }
    Some((
        BoxPage {
            header,
            signals: Vec::new(),
            plans: Vec::new(),
            bindings: Vec::new(),
        },
        end + SIGNALS_PREFIX.len(),
    ))
}
