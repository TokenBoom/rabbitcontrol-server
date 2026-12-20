#![deny(unsafe_code)]

pub mod api;
pub mod auth;
pub mod ephemeral;
pub mod generated {
    pub mod error_codes;
}
pub mod mem;
pub mod net;
pub mod pki;
pub mod relay;
pub mod signal;
pub mod store;

pub use net::{
    bind_tcp_listener, bind_tcp_listener_with_fallback, bind_udp_socket,
    bind_udp_socket_with_fallback, DEFAULT_TCP_LISTEN_BACKLOG,
};

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
