use bytes::Bytes;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

type Transport = TlsStream<TcpStream>;

pub struct ClientConnection(h2::client::Connection<Transport, Bytes>);

impl From<h2::client::Connection<Transport, Bytes>> for ClientConnection {
    fn from(connection: h2::client::Connection<Transport, Bytes>) -> Self {
        Self(connection)
    }
}

impl Future for ClientConnection {
    type Output = Result<(), h2::Error>;

    // Собираем цикл HTTP/2 один раз для всех клиентов на TLS-потоке Tokio.
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.get_mut().0).poll(context)
    }
}
