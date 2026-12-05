mod copy_and_tls;
mod lifecycle_and_kick;
mod pairing_and_pending;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use crate::ephemeral::{EphemeralStore, MemoryEphemeralStore, RelayTokenRecord};

pub(super) async fn loopback_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (c.unwrap(), s.unwrap().0)
}

pub(super) struct SlowEphemeralStore {
    pub(super) inner: MemoryEphemeralStore,
    pub(super) entered: Arc<Notify>,
    pub(super) release: Arc<Notify>,
}

#[async_trait::async_trait]
impl EphemeralStore for SlowEphemeralStore {
    async fn set_online(
        &self,
        device_id: &str,
        ttl: Duration,
    ) -> Result<(), crate::ephemeral::EphemeralError> {
        self.inner.set_online(device_id, ttl).await
    }
    async fn remove_online(&self, device_id: &str) -> Result<(), crate::ephemeral::EphemeralError> {
        self.inner.remove_online(device_id).await
    }
    async fn is_online(&self, device_id: &str) -> Result<bool, crate::ephemeral::EphemeralError> {
        self.inner.is_online(device_id).await
    }
    async fn online_ids(&self) -> Result<Vec<String>, crate::ephemeral::EphemeralError> {
        self.inner.online_ids().await
    }
    async fn set_public_udp(
        &self,
        device_id: &str,
        addr: SocketAddr,
        ttl: Duration,
    ) -> Result<(), crate::ephemeral::EphemeralError> {
        self.inner.set_public_udp(device_id, addr, ttl).await
    }
    async fn get_public_udp(
        &self,
        device_id: &str,
    ) -> Result<Option<SocketAddr>, crate::ephemeral::EphemeralError> {
        self.inner.get_public_udp(device_id).await
    }
    async fn get_public_udp_all(
        &self,
        device_id: &str,
    ) -> Result<Vec<SocketAddr>, crate::ephemeral::EphemeralError> {
        self.inner.get_public_udp_all(device_id).await
    }
    async fn add_extra_public_udp(
        &self,
        device_id: &str,
        addr: SocketAddr,
        ttl: Duration,
    ) -> Result<(), crate::ephemeral::EphemeralError> {
        self.inner.add_extra_public_udp(device_id, addr, ttl).await
    }
    async fn clear_extra_public_udp(
        &self,
        device_id: &str,
    ) -> Result<(), crate::ephemeral::EphemeralError> {
        self.inner.clear_extra_public_udp(device_id).await
    }
    async fn put_relay_token(
        &self,
        token: &str,
        record: RelayTokenRecord,
        ttl: Duration,
    ) -> Result<(), crate::ephemeral::EphemeralError> {
        self.inner.put_relay_token(token, record, ttl).await
    }
    async fn take_relay_token(
        &self,
        token: &str,
    ) -> Result<Option<RelayTokenRecord>, crate::ephemeral::EphemeralError> {
        self.entered.notify_waiters();
        self.release.notified().await;
        self.inner.take_relay_token(token).await
    }
    fn backend_name(&self) -> &'static str {
        "slow-memory"
    }
    async fn health_check(&self) -> Result<(), crate::ephemeral::EphemeralError> {
        Ok(())
    }
}

pub(super) async fn write_vectored_all<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut slices: Vec<&[u8]>,
) -> io::Result<()> {
    let mut offset = 0usize;
    let mut idx = 0usize;
    while idx < slices.len() {
        let mut io_slices = Vec::with_capacity(slices.len() - idx);
        io_slices.push(io::IoSlice::new(&slices[idx][offset..]));
        for s in &slices[idx + 1..] {
            io_slices.push(io::IoSlice::new(s));
        }
        let n = writer.write_vectored(&io_slices).await?;
        assert!(n > 0);
        let mut rem = n;
        while idx < slices.len() && rem > 0 {
            let avail = slices[idx].len() - offset;
            if rem >= avail {
                rem -= avail;
                idx += 1;
                offset = 0;
            } else {
                offset += rem;
                rem = 0;
            }
        }
    }
    let _ = &mut slices;
    writer.flush().await
}

pub(super) fn make_pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)))
        .collect()
}
