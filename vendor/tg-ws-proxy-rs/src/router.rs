//! Embedding hooks for a router that owns its REDIRECT rules and DC map.

use std::fmt::Debug;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::crypto::{AesCtr256, ProtoTag};
use crate::ws_client::TgWsStream;

pub enum InterceptedRoute {
    Direct(Arc<dyn TcpObserver>),
    Tunnel { dc_idx: i16, proto: ProtoTag },
}

pub struct RouteRequest {
    pub peer: SocketAddr,
    pub destination: SocketAddr,
    pub dc: u32,
    pub media: bool,
    pub intercepted: bool,
}

pub enum RouterUpstream {
    Ws {
        stream: TgWsStream,
        packet_framing: bool,
        observer: Arc<dyn WsObserver>,
    },
    Media(Box<dyn MediaBridge>),
    Tcp {
        observer: Arc<dyn TcpObserver>,
    },
}

pub trait TcpObserver: Send + Sync {
    fn connected(&self);
    fn failed(&self, timed_out: bool);
    fn upload(&self, bytes: usize);
    fn download(&self, bytes: usize);
}

pub trait WsObserver: Send + Sync {
    fn start(&self, init: &[u8; 64], proto: ProtoTag);
    fn upload(&self, bytes: usize);
    fn download(&self, encrypted_payload: &[u8]);
    fn upstream_closed(&self);
    fn wait_for_stall(&self) -> BoxFuture<'_, ()>;
}

pub struct MediaClient {
    pub reader: Box<dyn AsyncRead + Unpin + Send>,
    pub writer: Box<dyn AsyncWrite + Unpin + Send>,
    pub decrypt: AesCtr256,
    pub encrypt: AesCtr256,
    pub proto: ProtoTag,
}

pub trait MediaBridge: Send {
    fn relay(self: Box<Self>, client: MediaClient) -> BoxFuture<'static, ()>;
}

pub trait RouterPolicy: Debug + Send + Sync {
    fn interception_ip(&self) -> Option<IpAddr>;
    fn original_destination(&self, stream: &TcpStream) -> Option<SocketAddr>;
    fn intercepted_route(
        &self,
        destination: SocketAddr,
        header: &[u8; 64],
    ) -> Option<InterceptedRoute>;
    fn dc_destination(&self, dc: u32, media: bool) -> Option<SocketAddr>;
    fn select_upstream(&self, request: RouteRequest) -> BoxFuture<'_, Option<RouterUpstream>>;
}
