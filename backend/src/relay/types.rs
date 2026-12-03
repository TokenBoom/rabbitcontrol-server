use std::io;
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use socket2::{SockRef, TcpKeepalive};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::server::TlsStream;
use tracing::debug;

pub const RELAY_MAGIC: &[u8; 4] = b"RCR1";
pub const ROLE_HOST: u8 = 1;
pub const ROLE_CLIENT: u8 = 2;
pub const REPLY_OK: u8 = 0x00;
pub const REPLY_ERR: u8 = 0x01;
pub const MAX_TOKEN_LEN: usize = 128;

pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_PAIR_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_HALFCLOSE_GRACE: Duration = Duration::from_secs(30);
pub const DEFAULT_MAX_PENDING: usize = 4096;
pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;
pub(super) const MAX_PENDING_PREFETCH_BYTES: usize = 4096;

#[cfg(not(target_os = "linux"))]
const SOCKET_BUF_SIZE: usize = 512 * 1024;
const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(30);
#[cfg(any(target_os = "linux", target_os = "macos"))]
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
#[cfg(any(target_os = "linux", target_os = "macos"))]
const TCP_KEEPALIVE_RETRIES: u32 = 3;

#[derive(Debug, Error)]
pub enum RelayError {
    #[error("invalid relay role: {0} (expected 1=host or 2=client)")]
    InvalidRole(u8),
    #[error("invalid relay token length: {0} (expected 1..={MAX_TOKEN_LEN})")]
    InvalidTokenLength(usize),
    #[error("invalid relay magic")]
    InvalidMagic,
    #[error("relay token is not valid UTF-8")]
    InvalidTokenUtf8,
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Lock-free, race-free cancellation handle shared across both relay directions and admin kick API.
#[derive(Clone)]
pub struct CancellationFlag {
    cancelled: Arc<AtomicBool>,
    tx: Arc<watch::Sender<bool>>,
}

impl Default for CancellationFlag {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationFlag {
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            tx: Arc::new(tx),
        }
    }

    pub fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            let _ = self.tx.send(true);
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        if *rx.borrow_and_update() || self.is_cancelled() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow_and_update() || self.is_cancelled() {
                return;
            }
        }
    }
}

/// Build an `RCR1` binary relay handshake frame:
/// `[b"RCR1" (4B)][role: 1B (1=host, 2=client)][token_len: 1B (1..=128)][token]`
pub fn encode_relay_handshake(role: u8, token: &str) -> Result<Vec<u8>, RelayError> {
    if role != ROLE_HOST && role != ROLE_CLIENT {
        return Err(RelayError::InvalidRole(role));
    }
    let token_bytes = token.as_bytes();
    if token_bytes.is_empty() || token_bytes.len() > MAX_TOKEN_LEN {
        return Err(RelayError::InvalidTokenLength(token_bytes.len()));
    }
    let mut buf = Vec::with_capacity(6 + token_bytes.len());
    buf.extend_from_slice(RELAY_MAGIC);
    buf.push(role);
    buf.push(token_bytes.len() as u8);
    buf.extend_from_slice(token_bytes);
    Ok(buf)
}

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub handshake_timeout: Duration,
    pub pair_timeout: Duration,
    pub halfclose_grace: Duration,
    pub max_pending: usize,
    pub max_connections: usize,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            pair_timeout: DEFAULT_PAIR_TIMEOUT,
            halfclose_grace: DEFAULT_HALFCLOSE_GRACE,
            max_pending: DEFAULT_MAX_PENDING,
            max_connections: DEFAULT_MAX_CONNECTIONS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelaySessionInfo {
    pub session_id: String,
    pub host_id: String,
    pub client_id: String,
    pub started_at: DateTime<Utc>,
    pub duration_sec: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub engine: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayStats {
    pub active_sessions: usize,
    pub total_sessions: u64,
    pub total_bytes_up: u64,
    pub total_bytes_down: u64,
    pub total_relay_bytes: u64,
    pub pending_handshakes: usize,
    pub engine: String,
}

pub(super) enum RelayStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for RelayStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RelayStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Tls(s) => Pin::new(&mut **s).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_write_vectored(),
            Self::Tls(s) => s.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

pub(super) async fn wait_external_shutdown(rx: &mut Option<watch::Receiver<bool>>) {
    match rx {
        Some(rx) => {
            if *rx.borrow_and_update() {
                return;
            }
            while rx.changed().await.is_ok() {
                if *rx.borrow_and_update() {
                    return;
                }
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// Non-blocking check whether a non-blocking TCP peer has already sent FIN (`Ok(0)`) or
/// encountered a hard socket error, without consuming any pipelined payload bytes.
pub(super) fn is_stream_disconnected(stream: &TcpStream) -> bool {
    let sock = SockRef::from(stream);
    let mut buf = [MaybeUninit::<u8>::uninit(); 1];
    loop {
        match sock.peek(&mut buf) {
            Ok(0) => return true,
            Ok(_) => return false,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return false,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return true,
        }
    }
}

/// Non-blocking disconnect check for a `RelayStream` (both plain TCP and mTLS).
///
/// For `RelayStream::Tls`, raw TCP `peek` cannot distinguish a TLS `close_notify` alert
/// record from pipelined application ciphertext and cannot observe a `close_notify` already
/// buffered inside `rustls`. Whenever `pending_rx_buf` has remaining capacity, this performs
/// a single non-blocking TLS-layer `poll_read` (returning `false` immediately on `Pending`)
/// to detect `close_notify` (`Ok(0)`) immediately while preserving any decrypted pipelined
/// application bytes in `pending_rx_buf`. Only when `pending_rx_buf` is full does it fall
/// back to raw TCP `peek`.
pub(super) async fn is_relay_stream_disconnected(
    stream: &mut RelayStream,
    pending_rx_buf: &mut Vec<u8>,
) -> bool {
    match stream {
        RelayStream::Plain(tcp) => is_stream_disconnected(tcp),
        RelayStream::Tls(tls) => {
            let remaining = MAX_PENDING_PREFETCH_BYTES.saturating_sub(pending_rx_buf.len());
            if remaining == 0 {
                return is_stream_disconnected(tls.get_ref().0);
            }
            let mut scratch = [0u8; 1024];
            let read_len = remaining.min(scratch.len());
            std::future::poll_fn(|cx| {
                let mut read_buf = ReadBuf::new(&mut scratch[..read_len]);
                match Pin::new(&mut **tls).poll_read(cx, &mut read_buf) {
                    Poll::Pending => Poll::Ready(false),
                    Poll::Ready(Ok(())) => {
                        let filled = read_buf.filled();
                        if filled.is_empty() {
                            Poll::Ready(true)
                        } else {
                            pending_rx_buf.extend_from_slice(filled);
                            Poll::Ready(false)
                        }
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(true),
                }
            })
            .await
        }
    }
}

pub(super) fn tune_socket(stream: &TcpStream, peer_addr: SocketAddr) {
    let sock = SockRef::from(stream);
    if let Err(err) = sock.set_tcp_nodelay(true) {
        debug!(%peer_addr, error = %err, "failed to set TCP_NODELAY on relay socket");
    }
    if let Err(err) = sock.set_keepalive(true) {
        debug!(%peer_addr, error = %err, "failed to set SO_KEEPALIVE on relay socket");
    }
    let keepalive = TcpKeepalive::new().with_time(TCP_KEEPALIVE_TIME);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let keepalive = keepalive
        .with_interval(TCP_KEEPALIVE_INTERVAL)
        .with_retries(TCP_KEEPALIVE_RETRIES);
    if let Err(err) = sock.set_tcp_keepalive(&keepalive) {
        debug!(%peer_addr, error = %err, "failed to configure TCP keepalive parameters");
    }
    // On Linux, skip fixed SO_RCVBUF/SO_SNDBUF so kernel TCP autotuning stays enabled, and set
    // TCP_NOTSENT_LOWAT=256KiB so mandatory mTLS userspace copy does not accumulate multi-MiB
    // unsent video queues inside the kernel socket buffer.
    #[cfg(target_os = "linux")]
    {
        if let Err(err) =
            super::splice::set_tcp_notsent_lowat(stream, super::splice::MTLS_NOTSENT_LOWAT)
        {
            debug!(
                %peer_addr,
                lowat = super::splice::MTLS_NOTSENT_LOWAT,
                error = %err,
                "failed to set TCP_NOTSENT_LOWAT on relay socket"
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if let Err(err) = sock.set_recv_buffer_size(SOCKET_BUF_SIZE) {
            debug!(%peer_addr, error = %err, "failed to set SO_RCVBUF on relay socket");
        }
        if let Err(err) = sock.set_send_buffer_size(SOCKET_BUF_SIZE) {
            debug!(%peer_addr, error = %err, "failed to set SO_SNDBUF on relay socket");
        }
    }
}

pub(super) async fn read_handshake<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u8, String), RelayError> {
    let mut header = [0u8; 6];
    stream.read_exact(&mut header).await?;
    if &header[0..4] != RELAY_MAGIC {
        return Err(RelayError::InvalidMagic);
    }
    let role = header[4];
    if role != ROLE_HOST && role != ROLE_CLIENT {
        return Err(RelayError::InvalidRole(role));
    }
    let token_len = header[5] as usize;
    if token_len == 0 || token_len > MAX_TOKEN_LEN {
        return Err(RelayError::InvalidTokenLength(token_len));
    }
    let mut token_buf = vec![0u8; token_len];
    stream.read_exact(&mut token_buf).await?;
    let token = String::from_utf8(token_buf).map_err(|_| RelayError::InvalidTokenUtf8)?;
    Ok((role, token))
}

pub(super) async fn write_reply<S: AsyncWrite + Unpin>(stream: &mut S, code: u8) -> io::Result<()> {
    stream.write_all(&[code]).await?;
    stream.flush().await
}

pub(super) async fn send_reply_best_effort<S: AsyncWrite + Unpin>(stream: &mut S, code: u8) {
    let _ = write_reply(stream, code).await;
    let _ = stream.shutdown().await;
}
