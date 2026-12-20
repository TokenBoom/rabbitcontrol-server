#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
mod splice;

mod copy;
mod guards;
mod pairing;
mod server;
mod types;

#[cfg(test)]
mod tests;

pub use copy::{
    copy_bidirectional_userspace, shrink_idle_copy_pool, shrink_idle_copy_pool_with_activity,
};
pub use server::RelayServer;
pub use types::{
    encode_relay_handshake, CancellationFlag, RelayConfig, RelayError, RelaySessionInfo,
    RelayStats, DEFAULT_HALFCLOSE_GRACE, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_PENDING, DEFAULT_PAIR_TIMEOUT, MAX_TOKEN_LEN, RELAY_MAGIC, REPLY_ERR, REPLY_OK,
    ROLE_CLIENT, ROLE_HOST,
};
