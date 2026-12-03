const R2O_RESOURCE_KIND_LIMIT: usize = 2;
const R2O_RESOURCE_LIMIT: usize = R2O_RESOURCE_KIND_LIMIT * 2;
const R2O_RESOURCE_BODY_LIMIT: usize = 32_768;
const R2O_RESOURCE_TAG_LIMIT: usize = 2048;
const R2O_RESOURCE_URL_LIMIT: usize = 600;
const R2O_RESOURCE_MEMORY_LIMIT: usize = 8;
const R2O_RESOURCE_MEMORY_TTL: std::time::Duration = std::time::Duration::from_secs(3600);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct R2oResourceHint {
    pub host: String,
    pub path: String,
}

#[derive(Clone, Debug)]
struct R2oResourceMemoryEntry {
    host: String,
    path: String,
    expires: std::time::Instant,
    proven: bool,
}

#[derive(Debug)]
pub struct R2oResourceMemory {
    entries: [Option<R2oResourceMemoryEntry>; R2O_RESOURCE_MEMORY_LIMIT],
    next: usize,
}

impl Default for R2oResourceMemory {
    fn default() -> Self {
        Self {
            entries: std::array::from_fn(|_| None),
            next: 0,
        }
    }
}

impl R2oResourceMemory {
    pub fn remember_hints(&mut self, hints: &[R2oResourceHint], now: std::time::Instant) {
        if hints.len() > R2O_RESOURCE_LIMIT {
            return;
        }
        let stylesheets = hints
            .iter()
            .filter(|hint| r2o_stylesheet_path_ok(&hint.path))
            .count();
        if stylesheets > R2O_RESOURCE_KIND_LIMIT
            || hints.len() - stylesheets > R2O_RESOURCE_KIND_LIMIT
        {
            return;
        }
        for hint in hints {
            if hint.host.is_empty() || !r2o_resource_path_ok(&hint.path) {
                continue;
            }
            let existing = self
                .entries
                .iter()
                .position(|entry| entry.as_ref().is_some_and(|entry| entry.host == hint.host));
            if existing.is_some_and(|slot| {
                self.entries[slot].as_ref().is_some_and(|entry| {
                    entry.expires > now
                        && entry.path != hint.path
                        && (entry.proven
                            || (r2o_stylesheet_path_ok(&entry.path)
                                && !r2o_stylesheet_path_ok(&hint.path)))
                })
            }) {
                continue;
            }
            let slot = existing.unwrap_or_else(|| self.r2o_next_slot());
            self.entries[slot] = Some(R2oResourceMemoryEntry {
                host: hint.host.clone(),
                path: hint.path.clone(),
                expires: now + R2O_RESOURCE_MEMORY_TTL,
                proven: false,
            });
        }
    }

    pub fn remember_proven_path(
        &mut self,
        host: &str,
        path: &str,
        now: std::time::Instant,
    ) -> bool {
        if host.is_empty() || !r2o_resource_path_ok(path) {
            return false;
        }
        let slot = self
            .entries
            .iter()
            .position(|entry| entry.as_ref().is_some_and(|entry| entry.host == host))
            .unwrap_or_else(|| self.r2o_next_slot());
        self.entries[slot] = Some(R2oResourceMemoryEntry {
            host: host.into(),
            path: path.into(),
            expires: now + R2O_RESOURCE_MEMORY_TTL,
            proven: true,
        });
        true
    }

    pub fn paths_for_host(
        &self,
        host: &str,
        now: std::time::Instant,
    ) -> (Option<String>, Option<String>) {
        let mut proven = None;
        let mut hint = None;
        for entry in self.entries.iter().flatten().filter(|entry| {
            entry.expires > now && entry.host == host && r2o_resource_path_ok(&entry.path)
        }) {
            if entry.proven {
                if proven.is_none() {
                    proven = Some(entry.path.clone());
                }
            } else if hint.is_none() {
                hint = Some(entry.path.clone());
            }
        }
        (proven, hint)
    }

    fn r2o_next_slot(&mut self) -> usize {
        let slot = self.next;
        self.next = (self.next + 1) % R2O_RESOURCE_MEMORY_LIMIT;
        slot
    }
}

#[derive(Clone, Debug)]
pub struct R2oResourceScan {
    tag: Vec<u8>,
    seen: usize,
    active: bool,
    quote: Option<u8>,
    comment: bool,
    raw: u8,
    url: Vec<u8>,
    url_active: bool,
    resources: Vec<R2oResourceHint>,
    document: Option<(String, String)>,
    scan_head: bool,
}

impl Default for R2oResourceScan {
    fn default() -> Self {
        Self {
            tag: Vec::with_capacity(R2O_RESOURCE_TAG_LIMIT),
            seen: 0,
            active: false,
            quote: None,
            comment: false,
            raw: 0,
            url: Vec::with_capacity(R2O_RESOURCE_URL_LIMIT),
            url_active: false,
            resources: Vec::with_capacity(R2O_RESOURCE_LIMIT),
            document: None,
            scan_head: true,
        }
    }
}

impl R2oResourceScan {
    fn set_document(&mut self, host: &str, path: &str) {
        let path = path.split_once('?').map_or(path, |(path, _)| path);
        self.document = path
            .rfind('/')
            .filter(|slash| *slash < 511 && host.len() < 256)
            .map(|slash| (host.to_owned(), path[..=slash].to_owned()));
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if self.seen >= R2O_RESOURCE_BODY_LIMIT || self.resources.len() >= R2O_RESOURCE_LIMIT {
                break;
            }
            self.seen += 1;
            if self.scan_head {
                self.r2o_feed_url(byte);
            }
            if !self.active {
                if byte == b'<' {
                    self.active = true;
                    self.tag.clear();
                    self.quote = None;
                }
                continue;
            }
            if self.tag.len() + 1 >= R2O_RESOURCE_TAG_LIMIT {
                self.active = false;
                continue;
            }
            self.tag.push(byte);
            if self.tag.len() == 3 && self.tag == b"!--" {
                self.comment = true;
            }
            if self.comment {
                if self.tag.ends_with(b"-->") {
                    self.active = false;
                    self.comment = false;
                }
                continue;
            }
            if let Some(quote) = self.quote {
                if byte == quote {
                    self.quote = None;
                }
                continue;
            }
            if matches!(byte, b'\'' | b'"') {
                self.quote = Some(byte);
                continue;
            }
            if byte == b'>' {
                self.tag.pop();
                self.r2o_finish_tag();
                self.active = false;
            }
        }
    }

    pub fn resources(&self) -> &[R2oResourceHint] {
        &self.resources
    }

    fn r2o_feed_url(&mut self, byte: u8) {
        if self.url_active {
            if matches!(byte, b'"' | b'\'' | b'(' | b')' | b';' | b',' | b'<' | b'>')
                || r2o_resource_space(byte)
            {
                self.r2o_add_url();
                self.url_active = false;
                self.url.clear();
            } else if self.url.len() + 1 < R2O_RESOURCE_URL_LIMIT {
                self.url.push(byte);
            } else {
                self.url_active = false;
                self.url.clear();
            }
        } else if byte == b'h' {
            self.url_active = true;
            self.url.clear();
            self.url.push(byte);
        }
    }

    fn r2o_finish_tag(&mut self) {
        let tag = std::mem::take(&mut self.tag);
        self.r2o_parse_resource_tag(&tag);
        self.tag = tag;
    }

    fn r2o_parse_resource_tag(&mut self, tag: &[u8]) {
        let tag = tag.split(|byte| *byte == 0).next().unwrap_or_default();
        let name_start = usize::from(tag.starts_with(b"/"));
        let name_len = tag[name_start..]
            .iter()
            .position(|byte| r2o_resource_space(*byte) || matches!(*byte, b'/' | b'>'))
            .map(|length| length + name_start)
            .unwrap_or(tag.len());
        let name = &tag[..name_len];
        if self.raw != 0 {
            if self.raw == 1 && r2o_resource_word(name, b"/script")
                || self.raw == 2 && r2o_resource_word(name, b"/style")
            {
                self.raw = 0;
            }
            return;
        }
        let takes_src = [b"script".as_slice(), b"img", b"video", b"audio", b"source"]
            .iter()
            .any(|element| r2o_resource_word(name, element));
        if takes_src && let Some(src) = r2o_tag_resource_attr(tag, name_len, b"src", false) {
            self.r2o_add_resource_ref(src, true);
        }
        if r2o_resource_word(name, b"script") {
            self.raw = 1;
            return;
        }
        if r2o_resource_word(name, b"style") {
            self.raw = 2;
            return;
        }
        if r2o_resource_word(name, b"body") {
            self.scan_head = false;
            return;
        }
        if r2o_resource_word(name, b"base") {
            // Относительные ссылки после <base> могут указывать на другую цель.
            self.document = None;
            return;
        }
        if self.scan_head
            && r2o_resource_word(name, b"link")
            && let Some(href) = r2o_tag_resource_attr(tag, name_len, b"href", true)
        {
            self.r2o_add_resource_ref(href, false);
        }
    }

    fn r2o_add_resource_ref(&mut self, href: &[u8], asset: bool) {
        if href.starts_with(b"https://") || href.starts_with(b"//") {
            self.r2o_add_url_bytes(href, asset);
        } else if let Some((host, directory)) = &self.document {
            let path = if href.starts_with(b"/") {
                std::borrow::Cow::Borrowed(href)
            } else {
                std::borrow::Cow::Owned([directory.as_bytes(), href].concat())
            };
            if self.r2o_resource_kind_allowed(&path, asset) {
                Self::r2o_add_resource(&mut self.resources, host.as_bytes(), &path);
            }
        }
    }

    fn r2o_add_url(&mut self) {
        self.r2o_add_url_bytes(&self.url.clone(), false);
    }

    fn r2o_add_url_bytes(&mut self, url: &[u8], asset: bool) {
        let host_start = if let Some(host) = url.strip_prefix(b"https://") {
            host
        } else if let Some(host) = url.strip_prefix(b"//") {
            host
        } else {
            return;
        };
        let Some(path_start) = host_start.iter().position(|byte| *byte == b'/') else {
            return;
        };
        let (host, path) = host_start.split_at(path_start);
        if self.r2o_resource_kind_allowed(path, asset) {
            Self::r2o_add_resource(&mut self.resources, host, path);
        }
    }

    fn r2o_resource_kind_allowed(&self, path: &[u8], asset: bool) -> bool {
        if r2o_stylesheet_path(path) {
            self.scan_head
        } else {
            asset
        }
    }

    fn r2o_add_resource(resources: &mut Vec<R2oResourceHint>, host: &[u8], path: &[u8]) {
        if host.is_empty()
            || host.len() >= 256
            || host[0] == b'.'
            || host.last() == Some(&b'.')
            || !r2o_resource_path_bytes_ok(path)
        {
            return;
        }
        let mut normalized_host = Vec::with_capacity(host.len());
        for &byte in host {
            if !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.')) {
                return;
            }
            normalized_host.push(byte.to_ascii_lowercase());
        }
        let stylesheet = r2o_stylesheet_path(path);
        // Ссылки на медиа не вытесняют таблицы стилей из ограниченного списка.
        let stylesheets = resources
            .iter()
            .take_while(|resource| r2o_stylesheet_path_ok(&resource.path))
            .count();
        let kind_count = if stylesheet {
            stylesheets
        } else {
            resources.len() - stylesheets
        };
        if kind_count >= R2O_RESOURCE_KIND_LIMIT {
            return;
        }
        let existing = resources
            .iter()
            .position(|resource| resource.host.as_bytes() == normalized_host.as_slice());
        if let Some(index) = existing {
            if !stylesheet || index < stylesheets {
                return;
            }
            resources.remove(index);
        }
        if let (Ok(host), Ok(path)) = (
            String::from_utf8(normalized_host),
            String::from_utf8(path.to_vec()),
        ) {
            let index = if stylesheet {
                stylesheets
            } else {
                resources.len()
            };
            resources.insert(index, R2oResourceHint { host, path });
        }
    }
}

pub fn r2o_resource_path_ok(path: &str) -> bool {
    r2o_resource_path_bytes_ok(path.as_bytes())
}

pub(crate) fn r2o_stylesheet_path_ok(path: &str) -> bool {
    r2o_resource_path_ok(path) && r2o_stylesheet_path(path.as_bytes())
}

fn r2o_stylesheet_path(path: &[u8]) -> bool {
    let path = path.split(|byte| *byte == b'?').next().unwrap_or(path);
    path.len() >= 4 && path[path.len() - 4..].eq_ignore_ascii_case(b".css")
}

fn r2o_resource_path_bytes_ok(path: &[u8]) -> bool {
    if path.len() >= 512 {
        return false;
    }
    let (path, query) = path
        .iter()
        .position(|byte| *byte == b'?')
        .map_or((path, None), |index| {
            (&path[..index], Some(&path[index + 1..]))
        });
    if !path.starts_with(b"/")
        || path.starts_with(b"//")
        || path.windows(4).any(|part| part == b"/../")
        || path.windows(3).any(|part| part == b"/./")
    {
        return false;
    }
    if !path
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'/' | b'.' | b'-' | b'_'))
    {
        return false;
    }
    if r2o_stylesheet_path(path) {
        return query.is_none_or(|query| {
            let Some(index) = query.iter().position(|byte| *byte == b'=') else {
                return false;
            };
            let (key, version) = (&query[..index], &query[index + 1..]);
            matches!(key, b"v" | b"ver" | b"version")
                && version.len() <= 32
                && version.iter().any(u8::is_ascii_digit)
                && version
                    .iter()
                    .all(|byte| byte.is_ascii_digit() || matches!(*byte, b'.' | b'-'))
        });
    }
    query.is_none()
        && !path.windows(2).any(|part| part == b"//")
        && path
            .rsplit(|byte| *byte == b'/')
            .next()
            .is_some_and(|segment| !segment.is_empty() && segment[0] != b'.')
}

fn r2o_tag_resource_attr<'a>(
    tag: &'a [u8],
    name_len: usize,
    attr: &[u8],
    require_stylesheet: bool,
) -> Option<&'a [u8]> {
    let mut cursor = name_len;
    let mut found = None;
    let mut rel_seen = false;
    let mut stylesheet = false;
    while cursor < tag.len() {
        while cursor < tag.len() && r2o_resource_space(tag[cursor]) {
            cursor += 1;
        }
        if cursor == tag.len() || matches!(tag[cursor], b'/' | b'>') {
            break;
        }
        let key_start = cursor;
        while cursor < tag.len()
            && !r2o_resource_space(tag[cursor])
            && !matches!(tag[cursor], b'=' | b'>')
        {
            cursor += 1;
        }
        let key_end = cursor;
        let key = &tag[key_start..key_end];
        while cursor < tag.len() && r2o_resource_space(tag[cursor]) {
            cursor += 1;
        }
        if cursor == tag.len() || tag[cursor] != b'=' {
            if r2o_resource_word(key, attr)
                || (require_stylesheet && r2o_resource_word(key, b"rel"))
            {
                return None;
            }
            if key_start == cursor {
                cursor += 1;
            }
            continue;
        }
        cursor += 1;
        while cursor < tag.len() && r2o_resource_space(tag[cursor]) {
            cursor += 1;
        }
        let quote = tag
            .get(cursor)
            .copied()
            .filter(|byte| matches!(byte, b'\'' | b'"'));
        if quote.is_some() {
            cursor += 1;
        }
        let value_start = cursor;
        while cursor < tag.len()
            && match quote {
                Some(quote) => tag[cursor] != quote,
                None => !r2o_resource_space(tag[cursor]) && tag[cursor] != b'>',
            }
        {
            cursor += 1;
        }
        if quote.is_some() && (cursor == tag.len() || Some(tag[cursor]) != quote) {
            return None;
        }
        let value = &tag[value_start..cursor];
        if quote.is_some() {
            cursor += 1;
        }
        if r2o_resource_word(key, attr) {
            if found.is_some() || value.is_empty() || value.len() >= 1024 {
                return None;
            }
            found = Some(value);
        } else if require_stylesheet && r2o_resource_word(key, b"rel") {
            if rel_seen {
                return None;
            }
            rel_seen = true;
            stylesheet = r2o_resource_word(value, b"stylesheet");
        }
    }
    if !require_stylesheet || stylesheet {
        found
    } else {
        None
    }
}

fn r2o_resource_word(value: &[u8], word: &[u8]) -> bool {
    value.len() == word.len()
        && value
            .iter()
            .zip(word)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
}

fn r2o_resource_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b'\x0c')
}

enum R2oResourceChunkState {
    Size(Vec<u8>),
    Data(usize),
    DataCr,
    DataLf,
    Trailers(Vec<u8>),
    Done,
    Invalid,
}

pub struct R2oResourceBodyTap {
    chunked: bool,
    state: R2oResourceChunkState,
    scanner: R2oResourceScan,
    prefix: Vec<u8>,
    scan_resources: bool,
}

impl R2oResourceBodyTap {
    pub fn new(chunked: bool) -> Self {
        Self::with_resource_scan(chunked, true)
    }

    pub fn new_body_only(chunked: bool) -> Self {
        Self::with_resource_scan(chunked, false)
    }

    pub(crate) fn for_document(chunked: bool, host: &str, path: &str) -> Self {
        let mut tap = Self::new(chunked);
        tap.scanner.set_document(host, path);
        tap
    }

    fn with_resource_scan(chunked: bool, scan_resources: bool) -> Self {
        Self {
            chunked,
            state: if chunked {
                R2oResourceChunkState::Size(Vec::new())
            } else {
                R2oResourceChunkState::Done
            },
            scanner: R2oResourceScan::default(),
            prefix: Vec::with_capacity(4096),
            scan_resources,
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        if !self.chunked {
            self.feed_entity(bytes);
            return;
        }
        let mut cursor = 0;
        while cursor < bytes.len() {
            let state = std::mem::replace(&mut self.state, R2oResourceChunkState::Done);
            match state {
                R2oResourceChunkState::Size(mut line) => {
                    let byte = bytes[cursor];
                    cursor += 1;
                    if byte == b'\n' {
                        if line.pop() != Some(b'\r') {
                            self.state = R2oResourceChunkState::Invalid;
                            break;
                        }
                        self.state = match r2o_parse_chunk_size(&line) {
                            Some(0) => R2oResourceChunkState::Trailers(Vec::new()),
                            Some(size) => R2oResourceChunkState::Data(size),
                            None => R2oResourceChunkState::Invalid,
                        };
                    } else if line.len() < 128 {
                        line.push(byte);
                        self.state = R2oResourceChunkState::Size(line);
                    } else {
                        self.state = R2oResourceChunkState::Invalid;
                    }
                }
                R2oResourceChunkState::Data(remaining) => {
                    let length = remaining.min(bytes.len() - cursor);
                    self.feed_entity(&bytes[cursor..cursor + length]);
                    cursor += length;
                    self.state = if length == remaining {
                        R2oResourceChunkState::DataCr
                    } else {
                        R2oResourceChunkState::Data(remaining - length)
                    };
                }
                R2oResourceChunkState::DataCr => {
                    if bytes[cursor] != b'\r' {
                        self.state = R2oResourceChunkState::Invalid;
                        break;
                    }
                    cursor += 1;
                    self.state = R2oResourceChunkState::DataLf;
                }
                R2oResourceChunkState::DataLf => {
                    if bytes[cursor] != b'\n' {
                        self.state = R2oResourceChunkState::Invalid;
                        break;
                    }
                    cursor += 1;
                    self.state = R2oResourceChunkState::Size(Vec::new());
                }
                R2oResourceChunkState::Trailers(mut line) => {
                    let byte = bytes[cursor];
                    cursor += 1;
                    if byte == b'\n' {
                        if line.pop() != Some(b'\r') {
                            self.state = R2oResourceChunkState::Invalid;
                            break;
                        }
                        self.state = if line.is_empty() {
                            R2oResourceChunkState::Done
                        } else {
                            R2oResourceChunkState::Trailers(Vec::new())
                        };
                    } else if line.len() < 8192 {
                        line.push(byte);
                        self.state = R2oResourceChunkState::Trailers(line);
                    } else {
                        self.state = R2oResourceChunkState::Invalid;
                    }
                }
                R2oResourceChunkState::Done | R2oResourceChunkState::Invalid => {
                    self.state = R2oResourceChunkState::Done;
                    break;
                }
            }
        }
    }

    pub fn resources(&self) -> &[R2oResourceHint] {
        self.scanner.resources()
    }

    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }

    fn feed_entity(&mut self, bytes: &[u8]) {
        let remaining = 4096_usize.saturating_sub(self.prefix.len());
        self.prefix
            .extend_from_slice(&bytes[..bytes.len().min(remaining)]);
        if self.scan_resources {
            self.scanner.feed(bytes);
        }
    }
}

fn r2o_parse_chunk_size(line: &[u8]) -> Option<usize> {
    let digits = &line[..line
        .iter()
        .position(|byte| *byte == b';')
        .unwrap_or(line.len())];
    if digits.is_empty() {
        return None;
    }
    let mut size = 0_usize;
    for &byte in digits {
        let digit = match byte {
            b'0'..=b'9' => usize::from(byte - b'0'),
            b'a'..=b'f' => usize::from(byte - b'a' + 10),
            b'A'..=b'F' => usize::from(byte - b'A' + 10),
            _ => return None,
        };
        size = size.checked_mul(16)?.checked_add(digit)?;
    }
    Some(size)
}

#[cfg(test)]
mod tests {
    use super::{R2oResourceBodyTap, R2oResourceHint, R2oResourceMemory, r2o_resource_path_ok};
    use std::time::{Duration, Instant};

    fn hint(host: &str, path: &str) -> R2oResourceHint {
        R2oResourceHint {
            host: host.into(),
            path: path.into(),
        }
    }

    #[test]
    fn css_ссылки_используют_адрес_документа_и_параметр_версии() {
        for (href, expected) in [
            ("/assets/site.css?v=3.4", "/assets/site.css?v=3.4"),
            ("views/site.css?ver=18", "/news/views/site.css?ver=18"),
        ] {
            let mut tap =
                R2oResourceBodyTap::for_document(false, "Example.test", "/news/index?q=1");
            let html = format!(
                "<script>let text = '<link rel=stylesheet href=/ignore.css>';</SCRIPT><link rel=stylesheet href='{href}'>"
            );
            for chunk in html.as_bytes().chunks(7) {
                tap.feed(chunk);
            }
            assert_eq!(tap.resources(), [hint("example.test", expected)]);
        }
    }

    #[test]
    fn css_ссылки_не_угадывают_адрес_после_base_и_отклоняют_чужие_параметры() {
        let mut tap = R2oResourceBodyTap::for_document(false, "example.test", "/index");
        tap.feed(b"<base href='https://other.test/'><link rel=stylesheet href='/site.css?v=3'>");
        assert!(tap.resources().is_empty());

        for invalid in [
            "/site.css?token=12",
            "/site.css?v=secret",
            "/site.css?v=1&other=2",
            "/site.css?v=1#fragment",
            "/site.css?v=1%0d%0a",
            "/../site.css?v=1",
            "//other.test/site.css?v=1",
        ] {
            assert!(!r2o_resource_path_ok(invalid), "{invalid}");
        }
    }

    #[test]
    fn публичные_ресурсы_без_query_не_вытесняют_css() {
        let mut tap = R2oResourceBodyTap::for_document(false, "example.test", "/index");
        tap.feed(
            b"<script src='https://styles.example.net/earlier.js'></script>\
              <link rel=stylesheet href='https://styles.example.net/site.css?v=3'>\
              <body><a href='https://nav.example.net/article'>read</a>\
              https://text.example.net/unloaded.js\
              <!-- <img src='https://comment.example.net/unloaded.png'> -->\
              <video src='https://media.example.net/clip.mp4'></video>\
              <script src='https://code.example.net/public/player'></script>\
              <img src='https://extra.example.net/extra.png'>",
        );
        assert_eq!(
            tap.resources(),
            [
                hint("styles.example.net", "/site.css?v=3"),
                hint("media.example.net", "/clip.mp4"),
                hint("code.example.net", "/public/player"),
            ]
        );
        let now = Instant::now();
        let mut memory = R2oResourceMemory::default();
        memory.remember_hints(tap.resources(), now);
        assert_eq!(
            memory.paths_for_host("media.example.net", now),
            (None, Some("/clip.mp4".into()))
        );
        for invalid in [
            "/clip.mp4?v=3",
            "/private//clip.mp4",
            "/private/..",
            "/private/./clip.mp4",
            "/private/",
            "/",
        ] {
            assert!(!r2o_resource_path_ok(invalid), "{invalid}");
        }
    }

    #[test]
    fn кэш_упоминаний_истекает_через_час() {
        let now = Instant::now();
        let mut memory = R2oResourceMemory::default();
        memory.remember_hints(&[hint("media.example.net", "/css/site.css")], now);

        assert_eq!(
            memory.paths_for_host("media.example.net", now),
            (None, Some("/css/site.css".into()))
        );
        assert_eq!(
            memory.paths_for_host("media.example.net", now + Duration::from_secs(3600)),
            (None, None)
        );
    }

    #[test]
    fn доказанный_путь_защищён_от_другого_упоминания_и_равный_путь_понижает_доказательство() {
        let now = Instant::now();
        let mut memory = R2oResourceMemory::default();
        memory.remember_hints(&[hint("media.example.net", "/css/site.css")], now);
        assert!(memory.remember_proven_path(
            "media.example.net",
            "/css/site.css",
            now + Duration::from_secs(1)
        ));

        memory.remember_hints(
            &[hint("media.example.net", "/css/other.css")],
            now + Duration::from_secs(2),
        );
        assert_eq!(
            memory.paths_for_host("media.example.net", now + Duration::from_secs(2)),
            (Some("/css/site.css".into()), None)
        );

        memory.remember_hints(
            &[hint("media.example.net", "/css/site.css")],
            now + Duration::from_secs(3),
        );
        memory.remember_hints(
            &[hint("media.example.net", "/css/other.css")],
            now + Duration::from_secs(4),
        );
        assert_eq!(
            memory.paths_for_host("media.example.net", now + Duration::from_secs(4)),
            (None, Some("/css/other.css".into()))
        );
    }

    #[test]
    fn кэш_отвергает_пачку_больше_двух_упоминаний() {
        let now = Instant::now();
        let mut memory = R2oResourceMemory::default();
        memory.remember_hints(
            &[
                hint("a.example.net", "/a.css"),
                hint("b.example.net", "/b.css"),
                hint("c.example.net", "/c.css"),
            ],
            now,
        );

        assert_eq!(memory.paths_for_host("a.example.net", now), (None, None));
        assert_eq!(memory.paths_for_host("b.example.net", now), (None, None));
        assert_eq!(memory.paths_for_host("c.example.net", now), (None, None));
    }

    #[test]
    fn кэш_упоминаний_вытесняет_по_кольцу_из_восьми_слотов() {
        let now = Instant::now();
        let mut memory = R2oResourceMemory::default();
        for index in 0..9 {
            let host = format!("{index}.example.net");
            let path = format!("/{index}.css");
            memory.remember_hints(&[hint(&host, &path)], now);
        }

        assert_eq!(memory.paths_for_host("0.example.net", now), (None, None));
        assert_eq!(
            memory.paths_for_host("8.example.net", now),
            (None, Some("/8.css".into()))
        );
    }

    #[test]
    fn resource_space_matches_c() {
        // C `d2k_resource_space`: space, TAB, CR, LF, FF; VT не входит.
        for byte in [b' ', b'\t', b'\r', b'\n', b'\x0c'] {
            assert!(super::r2o_resource_space(byte), "{byte:#x}");
        }
        for byte in [b'\x0b', b'\0', b'a', b'/', b'\x1f'] {
            assert!(!super::r2o_resource_space(byte), "{byte:#x}");
        }
    }
}
