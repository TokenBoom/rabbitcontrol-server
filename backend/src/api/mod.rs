#![deny(unsafe_code)]

mod dto;
mod handlers_admin_devices;
mod handlers_admin_users;
mod handlers_auth;
mod handlers_auth_session;
mod handlers_devices;
mod middleware;
mod router;
mod state;

#[cfg(test)]
mod tests;

pub use dto::{
    AdminSettingsResponse, AdminUserMutationResponse, AdminUserView, AdminUsersQuery,
    AdminUsersResponse, AuthConfigResponse, AuthLoginRequest, AuthLogoutRequest,
    AuthRefreshRequest, AuthRegisterRequest, AuthTokenResponse, BindDeviceRequest,
    ChangePasswordRequest, CreateAdminUserRequest, DeviceBindingResponse, DeviceView, DevicesQuery,
    DevicesResponse, DisableDeviceResponse, HealthResponse, IssueCertRequest, IssueCertResponse,
    KickSessionResponse, MyDeviceView, MyDevicesResponse, PkiCaResponse, PublicUserView,
    RefreshTokenResponse, RegisterResponse, SessionsResponse, StatsResponse,
    UpdateAdminSettingsRequest, UpdateAdminUserRequest, UpdateMyDeviceRequest,
};
pub use router::{router, router_with_mode, serve_https, RouterMode};
pub use state::{
    build_cors_layer, constant_time_eq, AdvertisedEndpoints, ApiJson, AppState, AuthRateLimiter,
    ErrorBody, MAX_AUTH_BODY_BYTES, MAX_PASSWORD_LEN, MAX_REGISTER_BODY_BYTES, MIN_PASSWORD_LEN,
};
