mod auth;
mod delivery;
mod relay_cancel;
mod request;
mod tcp_punch;

pub(super) struct ConnectRequestParams {
    pub(super) target_id: String,
    pub(super) session_id: Option<String>,
    pub(super) lan_addrs: Vec<String>,
    pub(super) nonce: Option<String>,
    pub(super) nat_type: Option<String>,
    pub(super) nat_port_delta: Option<i16>,
    pub(super) nat_port_range: Option<[u16; 2]>,
    pub(super) nat_filtering: Option<String>,
    pub(super) takeover: bool,
    pub(super) connection_mode: Option<String>,
}

pub(super) struct RelayAllocParams {
    pub(super) target_id: String,
    pub(super) session_id: Option<String>,
    pub(super) takeover: bool,
}

pub(super) struct TcpPunchOfferParams {
    pub(super) target_id: String,
    pub(super) session_id: String,
    pub(super) nonce: Option<String>,
    pub(super) public_tcp_addrs: Vec<String>,
    pub(super) lan_tcp_addrs: Vec<String>,
}
