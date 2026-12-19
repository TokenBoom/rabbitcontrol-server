use tracing::warn;

use crate::auth::{OwnerGrantTicket, OWNER_GRANT_DEFAULT_TTL};
use crate::generated::error_codes::wire as err_code;
use crate::store::normalize_device_id;

use super::super::hub::SignalHub;

impl SignalHub {
    pub(super) async fn authorize_peer_connection(
        &self,
        caller_device_id: &str,
        target_device_id: &str,
        session_id: &str,
    ) -> Result<(Option<OwnerGrantTicket>, bool), (&'static str, String)> {
        let caller_peer = self
            .peers
            .get(caller_device_id)
            .map(|p| (p.owner_user_id, p.device_pubkey.clone()));
        let caller_in_peers = caller_peer.is_some();
        let (peer_owner_uid, peer_pubkey) = caller_peer.unwrap_or((None, String::new()));

        let (caller_uid, caller_pubkey) = match self.device_store.get_by_id(caller_device_id).await
        {
            Ok(Some(rec)) => {
                if rec.disabled {
                    return Err((err_code::PEER_DISABLED, "当前设备已被禁用".to_string()));
                }
                if caller_in_peers && peer_owner_uid != rec.owner_user_id {
                    return Err((
                        err_code::UNAUTHORIZED,
                        "设备归属已变更，请重新登录认证".to_string(),
                    ));
                }
                let pk = if !rec.device_pubkey.trim().is_empty() {
                    rec.device_pubkey
                } else {
                    peer_pubkey
                };
                (rec.owner_user_id, pk)
            }
            Ok(None)
                if caller_in_peers && !self.config.require_auth && peer_owner_uid.is_none() =>
            {
                (None, peer_pubkey)
            }
            Ok(None) => return Err((err_code::UNAUTHORIZED, "当前设备未注册或已失效".to_string())),
            Err(err) => {
                warn!(caller = %caller_device_id, error = %err, "failed to load caller device for authorization");
                return Err((err_code::INTERNAL_ERROR, "校验当前设备状态失败".to_string()));
            }
        };
        let target_peer_rc = self
            .peers
            .get(target_device_id)
            .map(|p| p.allow_remote_control);
        let (target_uid, target_allow_assist, target_allow_remote_control) = match self
            .device_store
            .get_by_id(target_device_id)
            .await
        {
            Ok(Some(rec)) => {
                if rec.disabled {
                    return Err((err_code::PEER_DISABLED, "目标设备已被禁用".to_string()));
                }
                (
                    rec.owner_user_id,
                    rec.allow_remote_assist,
                    rec.allow_remote_control,
                )
            }
            Ok(None)
                if target_peer_rc.is_some()
                    && !self.config.require_auth
                    && caller_uid.is_none() =>
            {
                (None, false, target_peer_rc.unwrap_or(true))
            }
            Ok(None) => return Err((err_code::PEER_NOT_FOUND, "目标设备不存在".to_string())),
            Err(err) => {
                warn!(target = %target_device_id, error = %err, "failed to load target device for authorization");
                return Err((err_code::INTERNAL_ERROR, "校验目标设备状态失败".to_string()));
            }
        };

        if !target_allow_remote_control {
            return Err((
                err_code::REMOTE_CONTROL_DISABLED,
                "对方未开启允许远程控制".to_string(),
            ));
        }

        if let (Some(c_uid), Some(t_uid)) = (caller_uid, target_uid) {
            if c_uid == t_uid {
                let mut owner_grant = None;
                if let Some(ref auth_authority) = self.auth_authority {
                    let trimmed = caller_pubkey.trim();
                    let pk_hex = trimmed.strip_prefix("ed25519:").unwrap_or(trimmed);
                    if pk_hex.len() == 64 && pk_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        match auth_authority.issue_owner_grant(
                            c_uid,
                            caller_device_id,
                            pk_hex,
                            target_device_id,
                            session_id,
                            OWNER_GRANT_DEFAULT_TTL,
                        ) {
                            Ok(ticket) => owner_grant = Some(ticket),
                            Err(err) => {
                                warn!(
                                    caller = %caller_device_id,
                                    target = %target_device_id,
                                    error = %err,
                                    "failed to issue owner_grant ticket"
                                );
                            }
                        }
                    }
                }
                return Ok((owner_grant, true));
            }
        }

        if (self.config.require_auth || caller_uid.is_some() || target_uid.is_some())
            && !target_allow_assist
        {
            return Err((
                err_code::ASSIST_DISABLED,
                "对方未开启允许他人远程协助".to_string(),
            ));
        }

        Ok((None, false))
    }

    pub(super) fn check_target_in_session_and_takeover(
        &self,
        caller_device_id: &str,
        target_device_id: &str,
        is_owner_connection: bool,
        requested_takeover: bool,
    ) -> Result<bool, (&'static str, String)> {
        let effective_takeover = is_owner_connection && requested_takeover;
        let active_controllers = self.peer_active_controllers(target_device_id);
        if active_controllers.is_empty() {
            return Ok(effective_takeover);
        }
        let is_same_controller = active_controllers.iter().any(|c| {
            !c.controller_device_id.is_empty()
                && normalize_device_id(&c.controller_device_id) == caller_device_id
        });
        if is_same_controller {
            return Ok(effective_takeover);
        }
        if !requested_takeover {
            return Err((
                err_code::TARGET_IN_SESSION,
                "目标设备正在被其他控制端远控中".to_string(),
            ));
        }
        if !is_owner_connection {
            return Err((
                err_code::TARGET_IN_SESSION,
                "目标设备正在被其他控制端远控中，非同账号访客不允许接管".to_string(),
            ));
        }
        Ok(true)
    }
}
