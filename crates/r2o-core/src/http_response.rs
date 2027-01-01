/// C `head[8192]`: максимум сохранённого заголовка — 8191 байт (плюс NUL).
pub const MAX_HTTP_RESPONSE_HEADER_BYTES: usize = 8191;
const LINE_CAPACITY: usize = 512; // C `char line[512]`.
/// Шаг промежуточных отпечатков тела: ровно один КиБ.
pub const HTTP_BODY_FINGERPRINT_STEP: usize = 1024;
/// Предел хеширования тела: не более 36 КиБ.
pub const HTTP_BODY_FINGERPRINT_LIMIT: usize = 36 * 1024;
/// Число промежуточных отпечатков на границах 1..=36 КиБ.
pub const HTTP_BODY_FINGERPRINT_SLOTS: usize =
    HTTP_BODY_FINGERPRINT_LIMIT / HTTP_BODY_FINGERPRINT_STEP;

fn non_zero_hash(hash: u64) -> u64 {
    if hash == 0 { 1 } else { hash }
}

/// Добровольный приёмник отпечатков тела для потокового разбора. Общий
/// `HttpResponseParser` и datapath его не используют и не хешируют тело.
/// Используется существующая зависимость рабочего пространства XXH3-64:
/// пакетное обновление срезами без накопления тела и без новой зависимости.
#[derive(Clone)]
pub struct HttpResponseBodyFingerprint {
    hasher: xxhash_rust::xxh3::Xxh3,
    prefixes: [u64; HTTP_BODY_FINGERPRINT_SLOTS],
    hashed_bytes: usize,
    enabled: bool,
}

impl Default for HttpResponseBodyFingerprint {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpResponseBodyFingerprint {
    pub fn new() -> Self {
        Self {
            hasher: xxhash_rust::xxh3::Xxh3::new(),
            prefixes: [0; HTTP_BODY_FINGERPRINT_SLOTS],
            hashed_bytes: 0,
            enabled: true,
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn update(&mut self, bytes: &[u8]) {
        if !self.enabled || self.hashed_bytes >= HTTP_BODY_FINGERPRINT_LIMIT {
            return;
        }
        let remaining = HTTP_BODY_FINGERPRINT_LIMIT - self.hashed_bytes;
        let take = bytes.len().min(remaining);
        let mut rest = &bytes[..take];
        while !rest.is_empty() {
            let next_boundary =
                (self.hashed_bytes / HTTP_BODY_FINGERPRINT_STEP + 1) * HTTP_BODY_FINGERPRINT_STEP;
            let chunk_len = rest.len().min(next_boundary - self.hashed_bytes);
            self.hasher.update(&rest[..chunk_len]);
            self.hashed_bytes += chunk_len;
            if self.hashed_bytes.is_multiple_of(HTTP_BODY_FINGERPRINT_STEP) {
                let slot = self.hashed_bytes / HTTP_BODY_FINGERPRINT_STEP - 1;
                self.prefixes[slot] = non_zero_hash(self.hasher.digest());
            }
            rest = &rest[chunk_len..];
        }
    }

    pub fn hashed_bytes(&self) -> usize {
        self.hashed_bytes
    }

    /// Ненулевой отпечаток полученного тела до 36 КиБ; 0 — отпечаток не
    /// считался или тело пустое.
    pub fn digest(&self) -> u64 {
        if !self.enabled || self.hashed_bytes == 0 {
            0
        } else {
            non_zero_hash(self.hasher.digest())
        }
    }

    /// Промежуточные отпечатки после 1, 2, … КиБ. Нулевой слот — граница ещё
    /// не достигнута или отпечатки отключены.
    pub fn prefixes(&self) -> [u64; HTTP_BODY_FINGERPRINT_SLOTS] {
        if self.enabled {
            self.prefixes
        } else {
            [0; HTTP_BODY_FINGERPRINT_SLOTS]
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Header,
    FixedBody,
    ChunkSize,
    ChunkBody,
    ChunkCr,
    ChunkLf,
    Trailers,
    CloseBody,
}

#[derive(Clone, Debug)]
pub struct HttpResponseParser {
    header: Vec<u8>,
    line: [u8; LINE_CAPACITY],
    header_len: usize,
    line_len: usize,
    remaining: u64,
    body_bytes: u64,
    status: u16,
    state: State,
    status_line_complete: bool,
    head_only: bool,
    headers_complete: bool,
    complete: bool,
    invalid: bool,
    line_overflow: bool,
    body_error: Option<&'static str>,
    interim: bool,
    /// Режим `verify.c`/`fetch.rs`: заголовки и chunked-строки без строгой
    /// валидации полей, chunk-строка 127 байт, trailers игнорируются.
    verify: bool,
    /// Разбор остановлен без `invalid` (C `local_limit`/`body_say` в verify).
    halted: bool,
}

impl HttpResponseParser {
    pub fn new(head_only: bool) -> Self {
        Self::with_header_capacity(head_only, MAX_HTTP_RESPONSE_HEADER_BYTES)
    }

    /// Парсер с увеличенным пределом заголовка. C `read_status_rd`
    /// (`core/verify.c:699-728`) выделяет `R2O_VERIFY_HEADER_LIMIT + 1`
    /// (65537) на кучу: заголовки Meta/YouTube не влезают в 8 КиБ.
    pub fn with_header_capacity(head_only: bool, header_capacity: usize) -> Self {
        Self::with_mode(head_only, header_capacity, false)
    }

    /// C `verify.c:read_status_buf`/`read_http_body` (fetch-путь): заголовки
    /// без валидации полей, chunk-строка 127 байт, trailers не проверяются.
    pub fn with_verify_header_capacity(head_only: bool, header_capacity: usize) -> Self {
        Self::with_mode(head_only, header_capacity, true)
    }

    fn with_mode(head_only: bool, header_capacity: usize, verify: bool) -> Self {
        Self {
            header: vec![0; header_capacity.saturating_add(1)],
            line: [0; LINE_CAPACITY],
            header_len: 0,
            line_len: 0,
            remaining: 0,
            body_bytes: 0,
            status: 0,
            state: State::Header,
            status_line_complete: false,
            head_only,
            headers_complete: false,
            complete: false,
            invalid: false,
            line_overflow: false,
            body_error: None,
            interim: false,
            verify,
            halted: false,
        }
    }

    pub fn feed(&mut self, bytes: &[u8], fin: bool) {
        self.feed_inner(bytes, fin, None);
    }

    /// Потоковый разбор с добровольным отпечатком тела. Общий `feed` тело не
    /// хеширует; приёмник отключается, если в ответе есть ETag/Last-Modified.
    pub fn feed_with_body_fingerprint(
        &mut self,
        bytes: &[u8],
        fin: bool,
        fingerprint: &mut HttpResponseBodyFingerprint,
    ) {
        self.feed_inner(bytes, fin, Some(fingerprint));
    }

    fn feed_inner(
        &mut self,
        bytes: &[u8],
        fin: bool,
        mut fingerprint: Option<&mut HttpResponseBodyFingerprint>,
    ) {
        if self.invalid {
            return;
        }
        // Байты после `complete` — не pipeline,
        // а неопределённый framing; ответ становится invalid.
        if self.complete && !bytes.is_empty() {
            self.invalid = true;
            self.complete = false;
            return;
        }
        let mut cursor = 0;
        while cursor < bytes.len() {
            if self.halted {
                break;
            }
            if self.complete {
                self.invalid = true;
                self.complete = false;
                break;
            }
            match self.state {
                State::Header => {
                    let byte = bytes[cursor];
                    cursor += 1;
                    if self.verify {
                        self.feed_header_byte_verify(byte, fingerprint.as_deref_mut());
                    } else {
                        self.feed_header_byte(byte, fingerprint.as_deref_mut());
                    }
                }
                State::FixedBody | State::ChunkBody | State::CloseBody => {
                    let available = bytes.len() - cursor;
                    let take = if self.state == State::CloseBody {
                        available
                    } else {
                        usize::try_from(self.remaining)
                            .unwrap_or(usize::MAX)
                            .min(available)
                    };
                    if take == 0 {
                        if self.state == State::CloseBody {
                            break;
                        }
                        self.invalid = true;
                        break;
                    }
                    let Some(next_body_bytes) = self.body_bytes.checked_add(take as u64) else {
                        self.invalid = true;
                        break;
                    };
                    let body = &bytes[cursor..cursor + take];
                    if let Some(fingerprint) = fingerprint.as_deref_mut() {
                        fingerprint.update(body);
                    }
                    self.body_bytes = next_body_bytes;
                    cursor += take;
                    if self.state != State::CloseBody {
                        self.remaining -= take as u64;
                        if self.remaining == 0 {
                            if self.state == State::FixedBody {
                                self.complete = true;
                            } else {
                                self.state = State::ChunkCr;
                            }
                        }
                    }
                }
                State::ChunkCr => {
                    let byte = bytes[cursor];
                    cursor += 1;
                    if byte != b'\r' {
                        self.invalid = true;
                        break;
                    }
                    self.state = State::ChunkLf;
                }
                State::ChunkLf => {
                    let byte = bytes[cursor];
                    cursor += 1;
                    if byte != b'\n' {
                        self.invalid = true;
                        break;
                    }
                    self.state = State::ChunkSize;
                }
                State::ChunkSize | State::Trailers => {
                    let byte = bytes[cursor];
                    cursor += 1;
                    if self.verify {
                        self.feed_line_byte_verify(byte);
                    } else {
                        self.feed_line_byte(byte);
                    }
                    if self.invalid || self.halted {
                        break;
                    }
                    if byte == b'\n' && !self.finish_line() && !self.halted {
                        self.invalid = true;
                        break;
                    }
                }
            }
            if self.invalid {
                break;
            }
        }

        if fin && !self.invalid && !self.halted {
            if self.state == State::CloseBody && self.headers_complete {
                self.complete = true;
            } else if !self.complete && !self.verify {
                self.invalid = true;
            }
        }
        if self.invalid {
            self.complete = false;
        }
    }

    pub const fn headers_complete(&self) -> bool {
        self.headers_complete
    }

    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    pub const fn is_invalid(&self) -> bool {
        self.invalid
    }

    /// Разбор остановлен без `invalid`: C verify `local_limit`/`body_say`.
    pub const fn is_halted(&self) -> bool {
        self.halted
    }

    /// C `body_line`: переполнение строки, а не иной сбой обрамления.
    pub const fn line_overflow(&self) -> bool {
        self.line_overflow
    }

    /// C `body_say`: текст ошибки chunked-строки.
    pub const fn body_error(&self) -> Option<&'static str> {
        self.body_error
    }

    pub const fn status(&self) -> u16 {
        self.status
    }

    pub const fn body_bytes(&self) -> u64 {
        self.body_bytes
    }

    /// Совместимый доступ: общий парсер без явного приёмника отпечатков тело
    /// не хеширует и возвращает 0.
    pub const fn body_fingerprint(&self) -> u64 {
        0
    }

    /// Совместимый доступ: см. [`Self::body_fingerprint`].
    pub const fn body_digest(&self) -> u64 {
        0
    }

    pub const fn saw_interim_response(&self) -> bool {
        self.interim
    }

    pub fn headers(&self) -> &[u8] {
        &self.header[..self.header_len]
    }

    pub fn fixed_body_remaining(&self) -> Option<u64> {
        if self.state == State::FixedBody && self.headers_complete && !self.invalid {
            Some(self.remaining)
        } else {
            None
        }
    }

    fn feed_header_byte(
        &mut self,
        byte: u8,
        fingerprint: Option<&mut HttpResponseBodyFingerprint>,
    ) {
        // NUL/control, одиночные CR/LF и
        // переполнение отвергаются в любом месте заголовка, не только в
        // строке статуса.
        if invalid_header_byte(byte)
            || self.header_len + 1 >= self.header.len()
            || byte == b'\n' && (self.header_len == 0 || self.header[self.header_len - 1] != b'\r')
            || self.header_len != 0 && self.header[self.header_len - 1] == b'\r' && byte != b'\n'
        {
            self.invalid = true;
            return;
        }
        self.header[self.header_len] = byte;
        self.header_len += 1;
        if !self.status_line_complete
            && self.header_len >= 2
            && self.header[self.header_len - 2..self.header_len] == *b"\r\n"
        {
            self.status_line_complete = true;
        }
        if self.header_len >= 4 && self.header[self.header_len - 4..self.header_len] == *b"\r\n\r\n"
        {
            self.finish_headers(fingerprint);
        }
    }

    fn finish_headers(&mut self, fingerprint: Option<&mut HttpResponseBodyFingerprint>) {
        self.status =
            parse_status_line(&self.header[..self.header_len]).map_or(0, |(_, status)| status);
        let Some((status, content_length, chunked)) =
            parse_headers(&self.header[..self.header_len])
        else {
            self.invalid = true;
            return;
        };
        self.status = status;
        if status < 200 {
            if status == 101 || content_length.is_some() || chunked {
                self.invalid = true;
                return;
            }
            self.interim = true;
            self.header_len = 0;
            self.header[0] = 0;
            self.status_line_complete = false;
            return;
        }
        if let Some(fingerprint) = fingerprint {
            fingerprint.set_enabled(self.body_fingerprint_allowed());
        }

        self.headers_complete = true;
        if self.head_only || matches!(status, 204 | 304) {
            self.complete = true;
        } else if chunked {
            self.state = State::ChunkSize;
        } else if let Some(length) = content_length {
            self.state = State::FixedBody;
            self.remaining = length;
            self.complete = length == 0;
        } else {
            self.state = State::CloseBody;
        }
    }

    fn body_fingerprint_allowed(&self) -> bool {
        !http_response_header_has_validator(&self.header[..self.header_len])
    }

    fn feed_header_byte_verify(
        &mut self,
        byte: u8,
        fingerprint: Option<&mut HttpResponseBodyFingerprint>,
    ) {
        if byte == 0 || self.header_len + 1 >= self.header.len() {
            self.halted = true;
            return;
        }
        self.header[self.header_len] = byte;
        self.header_len += 1;
        if self.header_len >= 4 && self.header[self.header_len - 4..self.header_len] == *b"\r\n\r\n"
        {
            self.finish_headers_verify(fingerprint);
        }
    }

    fn finish_headers_verify(&mut self, fingerprint: Option<&mut HttpResponseBodyFingerprint>) {
        let Some((status_end, status)) = parse_status_line(&self.header[..self.header_len]) else {
            self.halted = true;
            return;
        };
        // C `read_status_buf`: управляющие байты в строке статуса (кроме TAB)
        // отвергаются; в значениях полей — нет.
        if self.header[13..status_end]
            .iter()
            .any(|byte| (*byte < 32 && *byte != b'\t') || *byte == 127)
        {
            self.halted = true;
            return;
        }
        let mut content_length = None;
        let mut transfer_encoding = false;
        let mut framing_invalid = false;
        let header_end = self.header_len - 2;
        let mut cursor = status_end + 2;
        while cursor < header_end {
            let Some(relative_end) = find_crlf(&self.header[cursor..header_end]) else {
                self.halted = true;
                return;
            };
            let line_end = cursor + relative_end;
            let line = &self.header[cursor..line_end];
            if let Some(colon) = memchr::memchr(b':', line) {
                let name = &line[..colon];
                let value = trim_ascii_whitespace(&line[colon + 1..]);
                if span_eq_ascii_ci(name, b"content-length") {
                    let Some(value) = parse_decimal(value) else {
                        self.halted = true;
                        return;
                    };
                    if content_length.is_some_and(|old| old != value) {
                        self.halted = true;
                        return;
                    }
                    content_length = Some(value);
                } else if span_eq_ascii_ci(name, b"transfer-encoding") {
                    if transfer_encoding || !span_eq_ascii_ci(value, b"chunked") {
                        framing_invalid = true;
                    }
                    transfer_encoding = true;
                }
            }
            cursor = line_end + 2;
        }
        self.status = status;
        if status < 200 {
            if status == 101 || content_length.is_some() || transfer_encoding {
                self.halted = true;
                return;
            }
            self.interim = true;
            self.header_len = 0;
            self.header[0] = 0;
            self.status_line_complete = false;
            return;
        }
        if let Some(fingerprint) = fingerprint {
            fingerprint.set_enabled(self.body_fingerprint_allowed());
        }
        self.headers_complete = true;
        if framing_invalid || content_length.is_some() && transfer_encoding {
            self.halted = true;
            return;
        }
        if self.head_only || matches!(status, 204 | 304) {
            self.complete = true;
        } else if transfer_encoding {
            self.state = State::ChunkSize;
        } else if let Some(length) = content_length {
            self.state = State::FixedBody;
            self.remaining = length;
            self.complete = length == 0;
        } else {
            self.state = State::CloseBody;
        }
    }

    fn feed_line_byte(&mut self, byte: u8) {
        if invalid_line_byte(byte) {
            self.invalid = true;
            return;
        }
        // `line_len+1 >= sizeof line` (512).
        if self.line_len + 1 >= self.line.len() {
            self.invalid = true;
            self.line_overflow = true;
            self.body_error = Some("chunked: строка длиннее 510 байт (предел C)");
            return;
        }
        if byte == b'\n' && (self.line_len == 0 || self.line[self.line_len - 1] != b'\r') {
            self.invalid = true;
            self.body_error = Some("chunked: строка оканчивается LF без CR");
            return;
        }
        if self.line_len != 0 && self.line[self.line_len - 1] == b'\r' && byte != b'\n' {
            self.invalid = true;
            self.body_error = Some("chunked: после CR нет LF");
            return;
        }
        self.line[self.line_len] = byte;
        self.line_len += 1;
    }

    fn feed_line_byte_verify(&mut self, byte: u8) {
        // C `body_line`: буфер `char line[128]`, но CR/LF в него не пишутся;
        // предел — 127 содержательных байт.
        let content_len = if self.line_len > 0 && self.line[self.line_len - 1] == b'\r' {
            self.line_len - 1
        } else {
            self.line_len
        };
        if !matches!(byte, b'\r' | b'\n') && content_len >= 127 {
            self.line_overflow = true;
            self.body_error = Some("chunked: строка длиннее 127 байт (предел C)");
            self.halted = true;
            return;
        }
        if byte == b'\n' && (self.line_len == 0 || self.line[self.line_len - 1] != b'\r') {
            self.body_error = Some("chunked: строка оканчивается LF без CR");
            self.halted = true;
            return;
        }
        if self.line_len != 0 && self.line[self.line_len - 1] == b'\r' && byte != b'\n' {
            self.body_error = Some("chunked: после CR нет LF");
            self.halted = true;
            return;
        }
        self.line[self.line_len] = byte;
        self.line_len += 1;
    }

    fn finish_line(&mut self) -> bool {
        if self.verify {
            return self.finish_line_verify();
        }
        if self.line_len < 2 || self.line[self.line_len - 2..self.line_len] != *b"\r\n" {
            return false;
        }
        let line_len = self.line_len - 2;
        let line = &self.line[..line_len];
        if self.state == State::Trailers {
            // Пустая строка завершает ответ,
            // непустая обязана быть валидным полем.
            if line.is_empty() {
                self.complete = true;
            } else if !valid_hr_field(line) {
                return false;
            }
        } else {
            let Some(size) = parse_chunk_size(line) else {
                return false;
            };
            self.remaining = size;
            self.state = if size == 0 {
                State::Trailers
            } else {
                State::ChunkBody
            };
        }
        self.line_len = 0;
        true
    }

    fn finish_line_verify(&mut self) -> bool {
        if self.line_len < 2 || self.line[self.line_len - 2..self.line_len] != *b"\r\n" {
            return false;
        }
        let len = self.line_len - 2;
        if self.state == State::Trailers {
            // C `read_http_body`: `do { body_line } while (line[0])` —
            // содержимое trailers не проверяется; NUL первым байтом
            // завершает, как пустая строка.
            if len == 0 || self.line[0] == 0 {
                self.complete = true;
            }
        } else {
            let end = memchr::memchr(b';', &self.line[..len]).unwrap_or(len);
            if end == 0 {
                self.body_error = Some("chunked: пустой размер чанка");
                self.halted = true;
                self.line_len = 0;
                return false;
            }
            let mut value = 0_u64;
            for &byte in &self.line[..end] {
                let digit = match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    b'A'..=b'F' => byte - b'A' + 10,
                    _ => {
                        self.body_error = Some("chunked: размер не шестнадцатеричный");
                        self.halted = true;
                        self.line_len = 0;
                        return false;
                    }
                };
                let Some(next) = value
                    .checked_mul(16)
                    .and_then(|value| value.checked_add(u64::from(digit)))
                else {
                    self.body_error = Some("chunked: размер вне диапазона");
                    self.halted = true;
                    self.line_len = 0;
                    return false;
                };
                value = next;
            }
            self.remaining = value;
            self.state = if value == 0 {
                State::Trailers
            } else {
                State::ChunkBody
            };
        }
        self.line_len = 0;
        true
    }
}

fn invalid_header_byte(byte: u8) -> bool {
    byte == 0 || byte < 32 && !matches!(byte, b'\r' | b'\n' | b'\t') || byte == 127
}

fn invalid_line_byte(byte: u8) -> bool {
    byte == 0 || byte < 32 && !matches!(byte, b'\r' | b'\n' | b'\t') || byte == 127
}

/// C `span_eq_ascii_ci`: длина и посимвольное сравнение без регистра;
/// `lower` — константа в нижнем регистре, как в C.
fn span_eq_ascii_ci(span: &[u8], lower: &[u8]) -> bool {
    span.len() == lower.len()
        && span
            .iter()
            .zip(lower)
            .all(|(value, expected)| value.to_ascii_lowercase() == *expected)
}

/// Допустимый байт имени поля.
fn is_hr_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Двоеточие, непустое token-имя и допустимые байты
/// значения (управляющие отвергаются, TAB разрешён, DEL отвергается).
fn valid_hr_field(line: &[u8]) -> bool {
    let Some(colon) = memchr::memchr(b':', line) else {
        return false;
    };
    if colon == 0 || !line[..colon].iter().all(|byte| is_hr_token(*byte)) {
        return false;
    }
    line[colon + 1..]
        .iter()
        .all(|byte| (*byte >= 32 || *byte == b'\t') && *byte != 127)
}

fn parse_headers(bytes: &[u8]) -> Option<(u16, Option<u64>, bool)> {
    let (status_end, status) = parse_status_line(bytes)?;

    let mut content_length = None;
    let mut transfer_encoding = false;
    let mut cursor = status_end + 2;
    let header_end = bytes.len().checked_sub(2)?;
    while cursor < header_end {
        let relative_end = find_crlf(&bytes[cursor..header_end])?;
        let line_end = cursor + relative_end;
        let line = &bytes[cursor..line_end];
        if !valid_hr_field(line) {
            return None;
        }
        let colon = line.iter().position(|byte| *byte == b':')?;
        let name = &line[..colon];
        let value = trim_ascii_whitespace(&line[colon + 1..]);
        if span_eq_ascii_ci(name, b"content-length") {
            // Второй Content-Length отвергается даже при
            // совпадающем значении (`if (cl++)`).
            if content_length.is_some() {
                return None;
            }
            content_length = Some(parse_decimal(value)?);
        } else if span_eq_ascii_ci(name, b"transfer-encoding") {
            if transfer_encoding || !span_eq_ascii_ci(value, b"chunked") {
                return None;
            }
            transfer_encoding = true;
        }
        cursor = line_end + 2;
    }
    if cursor != header_end || content_length.is_some() && transfer_encoding {
        return None;
    }
    Some((status, content_length, transfer_encoding))
}

fn parse_status_line(bytes: &[u8]) -> Option<(usize, u16)> {
    let status_end = find_crlf(bytes)?;
    let status_line = bytes.get(..status_end)?;
    if status_line.len() < 12
        || !(status_line.starts_with(b"HTTP/1.0 ") || status_line.starts_with(b"HTTP/1.1 "))
        || !(b'1'..=b'5').contains(&status_line[9])
        || status_line[10..12]
            .iter()
            .any(|byte| !byte.is_ascii_digit())
        || status_line.len() > 12 && status_line[12] != b' '
    {
        return None;
    }
    let status = u16::from(status_line[9] - b'0') * 100
        + u16::from(status_line[10] - b'0') * 10
        + u16::from(status_line[11] - b'0');
    Some((status_end, status))
}

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    memchr::memmem::find(bytes, b"\r\n")
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while bytes
        .first()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        bytes = &bytes[1..];
    }
    while bytes
        .last()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

fn parse_decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0_u64, |value, byte| {
        if !byte.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))
    })
}

/// С `r2o_hr_extensions` (`datapath/include/r2o_http_response.h:43-70`):
/// `*(OWS ";" OWS token [OWS "=" OWS (token | quoted-string)])`.
fn valid_hr_extensions(bytes: &[u8]) -> bool {
    let mut index = 0;
    while index < bytes.len() {
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        if index == bytes.len() || bytes[index] != b';' {
            return false;
        }
        index += 1;
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        let start = index;
        while index < bytes.len() && is_hr_token(bytes[index]) {
            index += 1;
        }
        if index == start {
            return false;
        }
        while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        if index < bytes.len() && bytes[index] == b'=' {
            index += 1;
            while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
                index += 1;
            }
            if index < bytes.len() && bytes[index] == b'"' {
                index += 1;
                let mut closed = false;
                while index < bytes.len() {
                    let mut byte = bytes[index];
                    index += 1;
                    if byte == b'"' {
                        closed = true;
                        break;
                    }
                    if byte == b'\\' {
                        if index == bytes.len() {
                            return false;
                        }
                        byte = bytes[index];
                        index += 1;
                    }
                    if (byte < 32 && byte != b'\t') || byte == 127 {
                        return false;
                    }
                }
                if !closed {
                    return false;
                }
            } else {
                let start = index;
                while index < bytes.len() && is_hr_token(bytes[index]) {
                    index += 1;
                }
                if index == start {
                    return false;
                }
            }
        }
    }
    true
}

fn http_response_header_has_validator(header: &[u8]) -> bool {
    header.split(|byte| *byte == b'\n').skip(1).any(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            return false;
        };
        let name = &line[..colon];
        name.eq_ignore_ascii_case(b"etag") || name.eq_ignore_ascii_case(b"last-modified")
    })
}

fn parse_chunk_size(line: &[u8]) -> Option<u64> {
    let digits = memchr::memchr3(b';', b' ', b'\t', line).unwrap_or(line.len());
    if digits == 0 || !valid_hr_extensions(&line[digits..]) {
        return None;
    }
    line[..digits].iter().try_fold(0_u64, |value, byte| {
        let digit = match byte {
            b'0'..=b'9' => u64::from(byte - b'0'),
            b'a'..=b'f' => u64::from(byte - b'a' + 10),
            b'A'..=b'F' => u64::from(byte - b'A' + 10),
            _ => return None,
        };
        value.checked_mul(16)?.checked_add(digit)
    })
}

#[cfg(test)]
mod span_tests {
    use super::span_eq_ascii_ci;

    #[test]
    fn span_eq_ascii_ci_matches_c() {
        assert!(span_eq_ascii_ci(b"Content-Length", b"content-length"));
        assert!(span_eq_ascii_ci(b"CHUNKED", b"chunked"));
        assert!(!span_eq_ascii_ci(b"Content-Lengths", b"content-length"));
        assert!(!span_eq_ascii_ci(b"", b"content-length"));
        assert!(!span_eq_ascii_ci(b"transfer", b"chunked"));
    }
}

#[cfg(test)]
mod header_tests {
    use super::{HttpResponseParser, MAX_HTTP_RESPONSE_HEADER_BYTES, parse_headers};

    #[test]
    fn status_line_without_reason_phrase_is_accepted_like_c() {
        // Ровно 12 байт status-line допустимы.
        assert_eq!(
            parse_headers(b"HTTP/1.1 200\r\n\r\n"),
            Some((200, None, false))
        );
        assert_eq!(
            parse_headers(b"HTTP/1.1 200 OK\r\n\r\n"),
            Some((200, None, false))
        );
        assert_eq!(parse_headers(b"HTTP/1.1 200X\r\n\r\n"), None);
        assert_eq!(parse_headers(b"HTTP/1.1 600 OK\r\n\r\n"), None);
    }

    #[test]
    fn header_fields_are_validated_like_c() {
        // Без двоеточия — отказ (C `r2o_hr_field`).
        assert_eq!(parse_headers(b"HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n"), None);
        // Пробел в имени — не token.
        assert_eq!(
            parse_headers(b"HTTP/1.1 200 OK\r\nBad Header: x\r\n\r\n"),
            None
        );
        // Управляющий байт в значении (кроме TAB) — отказ.
        assert_eq!(parse_headers(b"HTTP/1.1 200 OK\r\nX: a\x01b\r\n\r\n"), None);
        // TAB в значении разрешён.
        assert_eq!(
            parse_headers(b"HTTP/1.1 200 OK\r\nX: a\tb\r\n\r\n"),
            Some((200, None, false))
        );
    }

    #[test]
    fn duplicate_content_length_is_rejected_even_when_equal() {
        assert_eq!(
            parse_headers(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"),
            None
        );
        assert_eq!(
            parse_headers(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"),
            Some((200, Some(5), false))
        );
        assert_eq!(
            parse_headers(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Some((200, None, true))
        );
    }

    #[test]
    fn read_status_buf_branches_match_c() {
        // 204/304 без тела; 101 без запрошенного upgrade — ошибка, как C.
        for (response, status) in [
            (b"HTTP/1.1 204 No Content\r\n\r\n".as_slice(), 204),
            (b"HTTP/1.1 304 Not Modified\r\n\r\n".as_slice(), 304),
        ] {
            let mut parser = HttpResponseParser::new(false);
            parser.feed(response, false);
            assert!(parser.is_complete(), "status {status}");
            assert_eq!(parser.status(), status);
            assert_eq!(parser.body_bytes(), 0);
        }
        let mut parser = HttpResponseParser::new(false);
        parser.feed(b"HTTP/1.1 101 Switching Protocols\r\n\r\n", false);
        assert!(parser.is_invalid());

        // 1xx промежуточный, затем настоящий ответ с Content-Length.
        let mut parser = HttpResponseParser::new(false);
        parser.feed(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
            false,
        );
        assert!(parser.is_complete());
        assert_eq!(parser.status(), 200);
        assert_eq!(parser.body_bytes(), 3);

        // chunked с trailer.
        let mut parser = HttpResponseParser::new(false);
        parser.feed(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX: y\r\n\r\n",
            false,
        );
        assert!(parser.is_complete());
        assert_eq!(parser.body_bytes(), 3);

        // close-delimited тело до EOF.
        let mut parser = HttpResponseParser::new(false);
        parser.feed(b"HTTP/1.1 200 OK\r\n\r\nhello", true);
        assert_eq!(parser.body_bytes(), 5);

        // Границы статуса: 100 и 599 допустимы, 600 — нет.
        for (status, valid) in [(100, true), (599, true), (600, false)] {
            let response = format!("HTTP/1.1 {status} X\r\n\r\n");
            let mut parser = HttpResponseParser::new(false);
            parser.feed(response.as_bytes(), false);
            assert_eq!(!parser.is_invalid(), valid, "status {status}");
        }

        // NUL в заголовке и повторный Content-Length — ошибки.
        for response in [
            b"HTTP/1.1 200 OK\r\nX: \x00\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n".as_slice(),
        ] {
            let mut parser = HttpResponseParser::new(false);
            parser.feed(response, false);
            assert!(parser.is_invalid());
        }
    }

    #[test]
    fn body_fingerprint_is_opt_in_batched_and_content_sensitive() {
        use super::HttpResponseBodyFingerprint;

        let response = |body: &[u8], chunked: bool, validator: bool| {
            let mut response = if chunked {
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec()
            } else {
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes()
            };
            if validator {
                let insertion = b"ETag: \"abc\"\r\n";
                response.splice(17..17, insertion.iter().copied());
            }
            if chunked {
                let chunk = format!("{:x}\r\n", body.len());
                response.extend_from_slice(chunk.as_bytes());
                response.extend_from_slice(body);
                response.extend_from_slice(b"\r\n0\r\n\r\n");
            } else {
                response.extend_from_slice(body);
            }
            response
        };
        let tracked = |body: &[u8], chunked: bool, verify: bool, validator: bool| {
            let response = response(body, chunked, validator);
            let mut parser = if verify {
                HttpResponseParser::with_verify_header_capacity(false, 65_536)
            } else {
                HttpResponseParser::with_header_capacity(false, 65_536)
            };
            let mut fingerprint = HttpResponseBodyFingerprint::new();
            parser.feed_with_body_fingerprint(&response, true, &mut fingerprint);
            assert!(parser.is_complete());
            (fingerprint.digest(), fingerprint.prefixes())
        };

        let a16 = vec![b'a'; 16 * 1024];
        let mut b16 = a16.clone();
        b16[15 * 1024] = b'b';
        let (a_digest, a_prefixes) = tracked(&a16, false, false, false);
        let (b_digest, b_prefixes) = tracked(&b16, false, false, false);
        assert_ne!(a_digest, 0);
        assert_ne!(a_digest, b_digest, "равная длина различает хвост");
        assert_eq!(a_prefixes[7], b_prefixes[7], "общая часть 8 КиБ совпадает");
        assert_eq!(a_prefixes[14], b_prefixes[14], "15 КиБ ещё совпадает");
        assert_ne!(a_prefixes[15], b_prefixes[15], "16 КиБ различается");
        assert_ne!(a_prefixes[15], 0);
        assert_eq!(a_prefixes[16], 0, "граница 17 КиБ не достигнута");
        let a8 = vec![b'a'; 8 * 1024];
        let b8 = vec![b'b'; 8 * 1024];
        let (_, a8_prefixes) = tracked(&a8, false, false, false);
        let (_, b8_prefixes) = tracked(&b8, false, false, false);
        assert_ne!(a8_prefixes[7], b8_prefixes[7]);
        assert_eq!(a8_prefixes[8], 0, "граница 9 КиБ не достигнута");
        // Chunked-обрамление не попадает в отпечаток тела; verify-режим и
        // побайтовая подача дают тот же результат.
        assert_eq!(tracked(&a16, true, false, false), (a_digest, a_prefixes));
        assert_eq!(tracked(&a16, false, true, false), (a_digest, a_prefixes));
        let response = response(&a16, false, false);
        let mut parser = HttpResponseParser::new(false);
        let mut fingerprint = HttpResponseBodyFingerprint::new();
        for chunk in response.chunks(37) {
            parser.feed_with_body_fingerprint(chunk, false, &mut fingerprint);
        }
        parser.feed_with_body_fingerprint(&[], true, &mut fingerprint);
        assert!(parser.is_complete());
        assert_eq!(
            (fingerprint.digest(), fingerprint.prefixes()),
            (a_digest, a_prefixes)
        );
        // При наличии ETag/Last-Modified отпечаток не считается впустую.
        let (validator_digest, validator_prefixes) = tracked(&a16, false, true, true);
        assert_eq!(validator_digest, 0);
        assert_eq!(validator_prefixes, [0; super::HTTP_BODY_FINGERPRINT_SLOTS]);
        // Общий разбор без явного приёмника отпечатков не выделяет и не
        // хранит хеш: структура парсера осталась компактной.
        assert!(std::mem::size_of::<HttpResponseParser>() <= 640);
    }

    #[test]
    fn hr_extensions_regression() {
        let cases: &[&[u8]] = &[
            b"",
            b";ext",
            b" ;ext",
            b"\t;ext=value",
            b";ext = \"quoted value\"",
            b";ext=\"a\\\"b\"",
            b";ext=",
            b";ext=\"unterminated",
            b";ext=\"a\x01\"",
            b";",
            b"; ext ; second=1",
            b"1;ext",
            b" ",
            b";ext=val trailing",
        ];
        let mut out = String::new();
        for (index, line) in cases.iter().enumerate() {
            out.push_str(&format!(
                "ext {index}={}\n",
                u8::from(super::valid_hr_extensions(line))
            ));
        }
        if let Ok(path) = std::env::var("R2O_HTTP_EXT_DIFF_OUTPUT") {
            std::fs::write(path, &out).unwrap();
        }
        assert!(super::valid_hr_extensions(b";ext"));
        assert!(!super::valid_hr_extensions(b";ext="));
        assert!(!super::valid_hr_extensions(b";ext=\"unterminated"));
    }

    #[test]
    fn chunk_size_validates_extensions_like_c() {
        assert_eq!(
            super::parse_chunk_size(b"1;ext=val"),
            Some(1),
            "chunk extension accepted"
        );
        assert_eq!(
            super::parse_chunk_size(b"1 ;ext"),
            Some(1),
            "OWS before extension accepted"
        );
        assert_eq!(super::parse_chunk_size(b"1 "), None, "bare trailing OWS");
        assert_eq!(super::parse_chunk_size(b"1;"), None, "empty extension");
        assert_eq!(
            super::parse_chunk_size(b"1;ext=\"unterminated"),
            None,
            "unclosed quoted extension"
        );
    }

    #[test]
    fn hr_field_regression() {
        let cases: &[&[u8]] = &[
            b"",
            b"Host",
            b": value",
            b"Host: value",
            b"Host : value",
            b"Host:\tvalue",
            b"Host: a\x01",
            b"Host: a\x7f",
            b"Host: a\tb",
            b"Bad@Name: x",
            b"Content-Length: 10",
            b"X-Empty:",
        ];
        let mut out = String::new();
        for (index, line) in cases.iter().enumerate() {
            out.push_str(&format!(
                "field {index}={}\n",
                u8::from(super::valid_hr_field(line))
            ));
        }
        if let Ok(path) = std::env::var("R2O_HTTP_FIELD_DIFF_OUTPUT") {
            std::fs::write(path, &out).unwrap();
        }
        assert!(super::valid_hr_field(b"Host: value"));
        assert!(!super::valid_hr_field(b"Host : value"));
        assert!(!super::valid_hr_field(b"Host: a\x01"));
    }

    #[test]
    fn verify_header_capacity_accepts_large_headers() {
        // С `read_status_rd`: `R2O_VERIFY_HEADER_LIMIT + 1` = 65537.
        let mut parser = super::HttpResponseParser::with_header_capacity(false, 65_536);
        let mut response = Vec::new();
        response.extend_from_slice(b"HTTP/1.1 200 OK\r\nX-YouTube-Response: ");
        response.extend(std::iter::repeat_n(b'a', 12_000));
        response.extend_from_slice(b"\r\nConnection: close\r\n\r\nok");
        parser.feed(&response, true);
        assert!(!parser.is_invalid());
        assert_eq!(parser.status(), 200);
        assert!(parser.headers_complete());
    }

    #[test]
    fn header_capacity_matches_c_head_buffer() {
        // C `head[8192]`: максимум сохранённых байт — 8191.
        assert_eq!(MAX_HTTP_RESPONSE_HEADER_BYTES, 8191);
        let mut parser = super::HttpResponseParser::new(false);
        let mut response = Vec::new();
        response.extend_from_slice(b"HTTP/1.1 200 OK\r\nX: ");
        response.extend(std::iter::repeat_n(b'a', MAX_HTTP_RESPONSE_HEADER_BYTES));
        parser.feed(&response, false);
        assert!(parser.is_invalid());
    }
}
