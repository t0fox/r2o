use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use crate::outbound::OutboundConnector;

const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;

/// Создать `ClientConfig` для `rustls` со встроенным хранилищем корней WebPKI.
fn build_tls_config() -> rustls::ClientConfig {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(crate::ring_provider()))
        .with_safe_default_protocol_versions()
        .expect("rustls: поддерживаемые версии TLS")
        .with_root_certificates(root_store)
        .with_no_client_auth()
}

/// TLS-конфиг DoH: при заданном `ca_bundle` доверять только ему, как C
/// `tg_tls_client_context` (`SSL_CTX_load_verify_locations`). Флаг `http2`
/// включает ALPN `h2`; иначе ALPN не предлагается, как C h1-путь.
pub(crate) fn build_doh_tls_config(
    ca_bundle: Option<&std::path::Path>,
    http2: bool,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let root_store = if let Some(path) = ca_bundle {
        let file = std::fs::File::open(path)
            .map_err(|error| format!("не удалось открыть CA bundle {}: {error}", path.display()))?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut std::io::BufReader::new(file)) {
            roots
                .add(cert.map_err(|error| format!("некорректный CA cert: {error}"))?)
                .map_err(|error| format!("не удалось добавить CA cert: {error}"))?;
        }
        if roots.is_empty() {
            return Err(format!(
                "CA bundle {} не содержит сертификатов",
                path.display()
            ));
        }
        roots
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        roots
    };
    let mut config =
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(crate::ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("rustls: поддерживаемые версии TLS")
            .with_root_certificates(root_store)
            .with_no_client_auth();
    if http2 {
        config.alpn_protocols = vec![b"h2".to_vec()];
    }
    Ok(Arc::new(config))
}

/// Выполнить HTTPS GET и вернуть тело ответа в виде `String`.
pub(super) async fn https_get(
    host: &str,
    path: &str,
    outbound: &OutboundConnector,
) -> Result<String, String> {
    https_get_to_ip(host, host, path, &[], outbound).await
}

pub(crate) async fn https_get_to_ip(
    connect_ip: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    outbound: &OutboundConnector,
) -> Result<String, String> {
    https_get_with_tls_config(
        connect_ip,
        host,
        path,
        headers,
        outbound,
        Arc::new(build_tls_config()),
    )
    .await
}

async fn https_get_with_tls_config(
    connect_ip: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    outbound: &OutboundConnector,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<String, String> {
    let body = https_request_with_tls_config(
        connect_ip,
        host,
        "GET",
        path,
        headers,
        None,
        &[],
        outbound,
        tls_config,
        FETCH_TIMEOUT,
    )
    .await?;
    String::from_utf8(body).map_err(|_| "response body is not valid UTF-8".to_string())
}

/// C `tg_route_dns_https_request`: POST HTTP/1.1 с deadline на весь запрос.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn https_post_with_tls_config_timeout(
    connect_ip: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    content_type: &str,
    body: &[u8],
    outbound: &OutboundConnector,
    tls_config: Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    https_request_with_tls_config(
        connect_ip,
        host,
        "POST",
        path,
        headers,
        Some(content_type),
        body,
        outbound,
        tls_config,
        timeout,
    )
    .await
}

/// Аналог C `tg_route_dns_https2_request`: HTTP/2 POST `application/dns-message`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn https_post_h2_with_tls_config(
    connect_ip: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    content_type: &str,
    body: &[u8],
    outbound: &OutboundConnector,
    tls_config: Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let connector = TlsConnector::from(tls_config);
    let tcp = outbound
        .connect(connect_ip, 443, timeout)
        .await
        .map_err(|e| e.reason)?;
    let _ = tcp.set_nodelay(true);
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("недопустимое имя сервера: {e}"))?;
    let tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "истёк тайм-аут рукопожатия TLS".to_string())?
        .map_err(|e| format!("TLS handshake: {e}"))?;
    // C требует выбранный ALPN ровно `h2`; иначе endpoint считается сбойным.
    if tls.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
        return Err("TLS не выбрал ALPN h2".to_string());
    }

    let (mut sender, connection) = tokio::time::timeout(timeout, h2::client::handshake(tls))
        .await
        .map_err(|_| "истёк тайм-аут HTTP/2 handshake".to_string())?
        .map_err(|e| format!("HTTP/2 handshake: {e}"))?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });

    let mut builder = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://{host}{path}"))
        .header(http::header::HOST, host)
        .header(http::header::CONTENT_TYPE, content_type)
        .header(http::header::ACCEPT, "application/dns-message");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(())
        .map_err(|e| format!("HTTP/2 request: {e}"))?;
    let (response, mut send_stream) = sender
        .send_request(request, false)
        .map_err(|e| format!("HTTP/2 send_request: {e}"))?;
    send_stream
        .send_data(bytes::Bytes::copy_from_slice(body), true)
        .map_err(|e| format!("HTTP/2 send_data: {e}"))?;

    let response = tokio::time::timeout(timeout, response)
        .await
        .map_err(|_| "истёк тайм-аут HTTP/2 response".to_string())?
        .map_err(|e| format!("HTTP/2 response: {e}"))?;
    if response.status() != http::StatusCode::OK {
        connection_task.abort();
        return Err(format!("HTTP/2 status {}", response.status()));
    }
    let mut response_body = response.into_body();
    let mut output = Vec::new();
    loop {
        let chunk = tokio::time::timeout(timeout, response_body.data())
            .await
            .map_err(|_| "истёк тайм-аут HTTP/2 body".to_string())?;
        let Some(chunk) = chunk else {
            break;
        };
        let chunk = chunk.map_err(|e| format!("HTTP/2 body: {e}"))?;
        if output.len() + chunk.len() > MAX_BODY_BYTES {
            connection_task.abort();
            return Err("HTTP/2 response body exceeds limit".to_string());
        }
        let len = chunk.len();
        output.extend_from_slice(&chunk);
        let _ = response_body.flow_control().release_capacity(len);
    }
    connection_task.abort();
    Ok(output)
}

#[allow(clippy::too_many_arguments)]
async fn https_request_with_tls_config(
    connect_ip: &str,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    content_type: Option<&str>,
    body: &[u8],
    outbound: &OutboundConnector,
    tls_config: Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let connector = TlsConnector::from(tls_config);

    let tcp = outbound
        .connect(connect_ip, 443, timeout)
        .await
        .map_err(|e| e.reason)?;
    let _ = tcp.set_nodelay(true);

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("недопустимое имя сервера: {e}"))?;
    let mut tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "истёк тайм-аут рукопожатия TLS".to_string())?
        .map_err(|e| format!("TLS handshake: {e}"))?;

    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: tg-ws-proxy\r\n"
    );
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    if let Some(content_type) = content_type {
        request.push_str("Content-Type: ");
        request.push_str(content_type);
        request.push_str("\r\n");
    }
    if method == "POST" {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    tls.write_all(request.as_bytes())
        .await
        .map_err(|e| format!("write: {e}"))?;
    if !body.is_empty() {
        tls.write_all(body)
            .await
            .map_err(|e| format!("write body: {e}"))?;
    }

    tokio::time::timeout(timeout, read_http_response_bytes(&mut tls))
        .await
        .map_err(|_| "истёк тайм-аут чтения".to_string())?
}

async fn read_http_response_bytes<R>(reader: &mut R) -> Result<Vec<u8>, String>
where
    R: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let header_len = read_until_headers(reader, &mut buf).await?;

    let (chunked, declared_len) = {
        let header_count = http_header_count(&buf[..header_len]);
        let mut headers = vec![httparse::EMPTY_HEADER; header_count];
        let mut response = httparse::Response::new(&mut headers);
        match response
            .parse(&buf[..header_len])
            .map_err(|e| format!("ошибка разбора HTTP: {e}"))?
        {
            httparse::Status::Complete(_) => {}
            httparse::Status::Partial => {
                return Err("incomplete HTTP response headers".to_string());
            }
        }

        let code = response
            .code
            .ok_or_else(|| "response status line has no status code".to_string())?;
        if code != 200 {
            return Err(format!("HTTP status {code}"));
        }
        (
            is_chunked(response.headers),
            content_length(response.headers)?,
        )
    };
    buf.drain(..header_len);
    let body = if chunked {
        read_chunked_body(reader, buf).await?
    } else if let Some(len) = declared_len {
        read_content_length_body(reader, buf, len).await?
    } else {
        read_until_eof_limited(reader, buf).await?
    };

    Ok(body)
}

async fn read_until_headers<R>(reader: &mut R, buf: &mut Vec<u8>) -> Result<usize, String>
where
    R: AsyncRead + Unpin,
{
    loop {
        if let Some(pos) = header_end(buf) {
            return Ok(pos);
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("HTTP response headers exceed limit".to_string());
        }
        read_more(reader, buf, MAX_HEADER_BYTES).await?;
    }
}

fn header_end(buf: &[u8]) -> Option<usize> {
    memchr::memmem::find(buf, b"\r\n\r\n").map(|pos| pos + 4)
}

fn http_header_count(headers: &[u8]) -> usize {
    memchr::memmem::find_iter(headers, b"\r\n").count()
}

fn is_chunked(headers: &[httparse::Header<'_>]) -> bool {
    headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("transfer-encoding"))
        .filter_map(|header| std::str::from_utf8(header.value).ok())
        .any(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
        })
}

fn content_length(headers: &[httparse::Header<'_>]) -> Result<Option<usize>, String> {
    let mut length = None;
    for header in headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-length"))
    {
        let value = std::str::from_utf8(header.value)
            .map_err(|_| "Content-Length is not valid UTF-8".to_string())?
            .trim()
            .parse::<usize>()
            .map_err(|_| "некорректный Content-Length".to_string())?;
        if let Some(previous) = length
            && previous != value
        {
            return Err("conflicting Content-Length headers".to_string());
        }
        length = Some(value);
    }
    Ok(length)
}

async fn read_content_length_body<R>(
    reader: &mut R,
    mut body: Vec<u8>,
    len: usize,
) -> Result<Vec<u8>, String>
where
    R: AsyncRead + Unpin,
{
    if len > MAX_BODY_BYTES {
        return Err("HTTP response body exceeds limit".to_string());
    }
    while body.len() < len {
        read_more(reader, &mut body, len).await?;
    }
    body.truncate(len);
    Ok(body)
}

async fn read_chunked_body<R>(reader: &mut R, mut body: Vec<u8>) -> Result<Vec<u8>, String>
where
    R: AsyncRead + Unpin,
{
    let mut decoded = Vec::new();
    let mut pos = 0;

    loop {
        let line_end = loop {
            if let Some(rel) = memchr::memmem::find(&body[pos..], b"\r\n") {
                break pos + rel;
            }
            read_more(reader, &mut body, MAX_BODY_BYTES).await?;
        };

        let size_line = std::str::from_utf8(&body[pos..line_end])
            .map_err(|_| "chunk size is not valid UTF-8".to_string())?;
        let size_hex = size_line
            .split_once(';')
            .map_or(size_line, |(size, _)| size)
            .trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "некорректный размер HTTP-фрагмента".to_string())?;
        pos = line_end + 2;

        if size == 0 {
            read_chunk_trailers(reader, &mut body, pos).await?;
            return Ok(decoded);
        }
        if decoded.len().saturating_add(size) > MAX_BODY_BYTES {
            return Err("HTTP response body exceeds limit".to_string());
        }
        while body.len() < pos + size + 2 {
            read_more(reader, &mut body, MAX_BODY_BYTES).await?;
        }
        decoded.extend_from_slice(&body[pos..pos + size]);
        if &body[pos + size..pos + size + 2] != b"\r\n" {
            return Err("chunk is missing trailing CRLF".to_string());
        }
        pos += size + 2;
    }
}

async fn read_chunk_trailers<R>(
    reader: &mut R,
    body: &mut Vec<u8>,
    mut pos: usize,
) -> Result<(), String>
where
    R: AsyncRead + Unpin,
{
    let trailer_start = pos;
    loop {
        let line_end = loop {
            if let Some(rel) = memchr::memmem::find(&body[pos..], b"\r\n") {
                break pos + rel;
            }
            if body.len().saturating_sub(trailer_start) >= MAX_HEADER_BYTES {
                return Err("chunk trailers exceed limit".to_string());
            }
            read_more(reader, body, MAX_BODY_BYTES).await?;
        };

        if line_end == pos {
            return Ok(());
        }
        pos = line_end + 2;
    }
}

async fn read_until_eof_limited<R>(reader: &mut R, mut body: Vec<u8>) -> Result<Vec<u8>, String>
where
    R: AsyncRead + Unpin,
{
    loop {
        if body.len() > MAX_BODY_BYTES {
            return Err("HTTP response body exceeds limit".to_string());
        }
        let remaining = MAX_BODY_BYTES.saturating_sub(body.len());
        let mut chunk = vec![0; remaining.clamp(1, 8192)];
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Ok(body);
        }
        if body.len().saturating_add(n) > MAX_BODY_BYTES {
            return Err("HTTP response body exceeds limit".to_string());
        }
        body.extend_from_slice(&chunk[..n]);
    }
}

async fn read_more<R>(reader: &mut R, buf: &mut Vec<u8>, limit: usize) -> Result<(), String>
where
    R: AsyncRead + Unpin,
{
    if buf.len() >= limit {
        return Err("HTTP response exceeds limit".to_string());
    }
    let mut chunk = vec![0; (limit - buf.len()).min(8192)];
    let n = reader
        .read(&mut chunk)
        .await
        .map_err(|e| format!("read: {e}"))?;
    if n == 0 {
        return Err("unexpected EOF while reading HTTP response".to_string());
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(())
}

#[cfg(test)]
mod tests;
