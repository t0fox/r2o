// Индекс относится к тому же файлу, что и JSON, и публикуется вместе с ним.
pub const KEY: &str = "_r2o_live_v1";
const PREFIX: &[u8] = b",\"_r2o_live_v1\":\"";
pub const END_BYTES: usize = PREFIX.len() + 3 * 16 + 2;
pub const LEGACY_STATUS_MAX: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveIndex {
    pub head_end: u64,
    pub tail_start: u64,
    pub boxes_revision: u64,
}

impl LiveIndex {
    pub fn write_end(self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        write!(
            out,
            ",\"{KEY}\":\"{:016x}{:016x}{:016x}\"}}",
            self.head_end, self.tail_start, self.boxes_revision
        )
    }

    pub fn from_end(end: &[u8], file_length: u64) -> Option<Self> {
        let payload = end.strip_prefix(PREFIX)?.strip_suffix(b"\"}")?;
        if payload.len() != 48 {
            return None;
        }
        let field = |start| {
            let value = std::str::from_utf8(&payload[start..start + 16]).ok()?;
            value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
                .then_some(())?;
            u64::from_str_radix(value, 16).ok()
        };
        let index = Self {
            head_end: field(0)?,
            tail_start: field(16)?,
            boxes_revision: field(32)?,
        };
        let end_start = file_length.checked_sub(END_BYTES as u64)?;
        (index.head_end > 1 && index.head_end < index.tail_start && index.tail_start < end_start)
            .then_some(index)
    }
}
