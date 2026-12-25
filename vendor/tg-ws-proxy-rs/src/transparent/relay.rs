use std::future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info};

use crate::inbound::{ClientReader, ClientWriter};
use crate::outbound::OutboundError;
use crate::router::TcpObserver;
use crate::runtime::Runtime;

const REPLAY_LIMIT: usize = 4096;
const FIRST_REPLY: Duration = Duration::from_secs(2);

pub(crate) enum FirstReplyError {
    ClientClosed,
    Upstream(io::Error),
}

impl From<io::Error> for FirstReplyError {
    fn from(error: io::Error) -> Self {
        Self::Upstream(error)
    }
}

pub(crate) async fn connect(
    destination: SocketAddr,
    runtime: &Runtime,
    timeout: Duration,
) -> Result<TcpStream, OutboundError> {
    let remote = runtime
        .outbound()
        .connect(&destination.ip().to_string(), destination.port(), timeout)
        .await?;
    let _ = remote.set_nodelay(true);
    Ok(remote)
}

/// Вернуть уже отправленные байты и любой первый ответ. В случае сбоя вызывающая сторона сохраняет
/// исходные байты и воспроизводит в лестнице WS только полезную нагрузку.
pub(crate) async fn first_reply(
    remote: &mut TcpStream,
    client: &mut ClientReader,
    saved: &mut Vec<u8>,
) -> Result<(usize, Option<u8>), FirstReplyError> {
    let (mut reader, mut writer) = remote.split();
    let mut reply = [0];
    let mut sent = 0;
    let mut buf = [0; 512];

    // DC обычно отвечает только после пакета MTProto, а не после его заголовка. Установите крайний
    // срок ответа, как только клиент начнет предоставлять этот пакет.
    let first_payload = async {
        while sent < saved.len() {
            let n = writer.write(&saved[sent..]).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero).into());
            }
            sent += n;
        }
        let n = client
            .read(&mut buf)
            .await
            .map_err(|_| FirstReplyError::ClientClosed)?;
        if n == 0 {
            return Err(FirstReplyError::ClientClosed);
        }
        saved.extend_from_slice(&buf[..n]);
        Ok(())
    };
    tokio::select! {
        biased;
        result = first_payload => result?,
        result = reader.read_exact(&mut reply) => {
            result?;
            return Ok((sent, Some(reply[0])));
        }
    }
    let send = async {
        let mut client_open = true;
        loop {
            // Ответ может прийти, пока ожидается запись. Дорожка записывается индивидуально,
            // поэтому при фиксации TCP отправляется только неотправленный суффикс.
            while sent < saved.len() {
                let n = writer.write(&saved[sent..]).await?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                }
                sent += n;
            }
            if saved.len() == REPLAY_LIMIT {
                return Ok(None);
            }
            if !client_open {
                writer.shutdown().await?;
                return future::pending().await;
            }
            let capacity = buf.len().min(REPLAY_LIMIT - saved.len());
            let n = client
                .read(&mut buf[..capacity])
                .await
                .map_err(|_| FirstReplyError::ClientClosed)?;
            saved.extend_from_slice(&buf[..n]);
            client_open = n != 0;
        }
    };
    let reply = tokio::time::timeout(FIRST_REPLY, async {
        tokio::select! {
            biased;
            result = reader.read_exact(&mut reply) => {
                result?;
                Ok::<_, FirstReplyError>(Some(reply[0]))
            }
            result = send => result,
        }
    })
    .await
    .map_err(io::Error::from)??;
    Ok((sent, reply))
}

pub(crate) async fn dial_and_relay(
    label: SocketAddr,
    destination: SocketAddr,
    reader: ClientReader,
    writer: ClientWriter,
    runtime: Arc<Runtime>,
    timeout: Duration,
    observer: Option<Arc<dyn TcpObserver>>,
) {
    let remote = tokio::select! {
        result = connect(destination, &runtime, timeout) => match result {
            Ok(remote) => remote,
            Err(error) => {
                if let Some(observer) = &observer {
                    observer.failed(error.timed_out);
                }
                debug!(%label, %destination, %error, "transparent TCP connect failed");
                return;
            }
        },
        _ = reader.wait_for_disconnect(timeout, false) => return,
    };
    if let Some(observer) = &observer {
        observer.connected();
    }
    relay(
        label,
        destination,
        reader,
        writer,
        remote,
        (0, None),
        observer,
    )
    .await;
}

pub(crate) async fn relay(
    label: SocketAddr,
    destination: SocketAddr,
    mut reader: ClientReader,
    mut writer: ClientWriter,
    remote: TcpStream,
    (already_sent, first): (usize, Option<u8>),
    observer: Option<Arc<dyn TcpObserver>>,
) {
    if let Some(first) = first
        && writer.write_all(&[first]).await.is_err()
    {
        return;
    }

    let (mut remote_rx, mut remote_tx) = remote.into_split();
    let upload = async {
        let mut buf = vec![0; REPLAY_LIMIT];
        let mut sent = already_sent;
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                remote_tx.shutdown().await?;
                return Ok::<_, io::Error>(sent);
            }
            remote_tx.write_all(&buf[..n]).await?;
            if let Some(observer) = &observer {
                observer.upload(n);
            }
            sent += n;
        }
    };
    let download = async {
        let mut buf = vec![0; REPLAY_LIMIT];
        let mut received = usize::from(first.is_some());
        loop {
            let n = remote_rx.read(&mut buf).await?;
            if n == 0 {
                writer.shutdown().await?;
                return Ok(received);
            }
            writer.write_all(&buf[..n]).await?;
            if let Some(observer) = &observer {
                observer.download(n);
            }
            received += n;
        }
    };
    match tokio::try_join!(upload, download) {
        Ok((sent, received)) => {
            info!(%label, %destination, sent, received, "transparent TCP closed")
        }
        Err(error) => debug!(%label, %destination, %error, "transparent TCP closed"),
    }
}
