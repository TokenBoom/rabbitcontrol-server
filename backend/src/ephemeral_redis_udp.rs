use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use redis::AsyncCommands;
use tracing::warn;

use super::{
    EphemeralError, RedisEphemeralStore, DRIFT_OLD_PRIMARY_TTL_CAP, MAX_EXTRA_PUBLIC_V4,
    REDIS_UDP4_EXTRA_PREFIX, REDIS_UDP4_PREFIX, REDIS_UDP6_PREFIX, REDIS_UDP_PREFIX,
};

pub(super) const REDIS_DELETE_UDP_FAMILY_SCRIPT: &str = r#"
    redis.call('DEL', KEYS[2])
    if ARGV[1] == 'v4' then
        redis.call('DEL', KEYS[3])
    end
    local cur = redis.call('GET', KEYS[1])
    if cur then
        local cur_is_v6 = (string.sub(cur, 1, 1) == '[') and (string.find(string.lower(cur), '^%[::ffff:') == nil)
        local del_is_v6 = (ARGV[1] == 'v6')
        if cur_is_v6 == del_is_v6 then
            redis.call('DEL', KEYS[1])
        end
    end
    return 1
"#;

pub(super) const REDIS_SET_PRIMARY_UDP4_SCRIPT: &str = r#"
    local function extract_ipv4(addr)
        if type(addr) ~= 'string' then return nil end
        return string.match(addr, '^(%d+%.%d+%.%d+%.%d+):%d+$')
    end

    local new_addr = ARGV[1]
    local now_ms = math.floor(tonumber(ARGV[3]))
    local drift_cap_ms = math.floor(tonumber(ARGV[4]))
    local max_extra = math.floor(tonumber(ARGV[5]))
    local max_safe_int = 9007199254740991
    local new_ip = extract_ipv4(new_addr)

    local old_v4 = redis.call('GET', KEYS[2])
    local old_pttl = redis.call('PTTL', KEYS[2])

    local entries = {}
    local raw_extra = redis.call('GET', KEYS[3])
    if raw_extra then
        local ok, parsed = pcall(cjson.decode, raw_extra)
        if ok and type(parsed) == 'table' then
            for _, item in ipairs(parsed) do
                if type(item) == 'table' and type(item[1]) == 'string' and type(item[2]) == 'number' then
                    local raw_exp = item[2]
                    if raw_exp == raw_exp and raw_exp < math.huge and raw_exp <= max_safe_int then
                        local item_ip = extract_ipv4(item[1])
                        local item_exp = math.floor(raw_exp)
                        if item_ip and item_exp > now_ms and item_ip ~= new_ip then
                            local replaced = false
                            for idx, cur in ipairs(entries) do
                                if extract_ipv4(cur[1]) == item_ip then
                                    entries[idx] = { item[1], item_exp }
                                    replaced = true
                                    break
                                end
                            end
                            if not replaced then
                                table.insert(entries, { item[1], item_exp })
                            end
                        end
                    end
                end
            end
        end
    end

    if old_v4 then
        local old_ip = extract_ipv4(old_v4)
        if old_ip and old_ip ~= new_ip and (old_pttl > 0 or old_pttl == -1) then
            local capped_ms = (old_pttl == -1) and drift_cap_ms or math.min(old_pttl, drift_cap_ms)
            if capped_ms > 0 then
                local demoted_exp = math.min(now_ms + capped_ms, max_safe_int)
                local replaced = false
                for idx, cur in ipairs(entries) do
                    if extract_ipv4(cur[1]) == old_ip then
                        entries[idx] = { old_v4, demoted_exp }
                        replaced = true
                        break
                    end
                end
                if not replaced then
                    table.insert(entries, { old_v4, demoted_exp })
                end
            end
        end
    end

    while #entries > max_extra do
        local min_idx = 1
        for i = 2, #entries do
            if entries[i][2] < entries[min_idx][2] then
                min_idx = i
            end
        end
        table.remove(entries, min_idx)
    end

    redis.call('SET', KEYS[1], new_addr, 'PX', ARGV[2])
    redis.call('SET', KEYS[2], new_addr, 'PX', ARGV[2])

    if #entries > 0 then
        local max_exp = entries[1][2]
        for i = 2, #entries do
            if entries[i][2] > max_exp then
                max_exp = entries[i][2]
            end
        end
        local extra_ttl_ms = math.min(max_exp - now_ms, max_safe_int)
        if extra_ttl_ms > 0 then
            local enc_ok, encoded = pcall(cjson.encode, entries)
            if enc_ok and type(encoded) == 'string' then
                redis.call('SET', KEYS[3], encoded, 'PX', string.format('%.0f', extra_ttl_ms))
            else
                redis.call('DEL', KEYS[3])
            end
        else
            redis.call('DEL', KEYS[3])
        end
    else
        redis.call('DEL', KEYS[3])
    end
    return 1
"#;

pub(super) const REDIS_ADD_EXTRA_UDP4_SCRIPT: &str = r#"
    local function extract_ipv4(addr)
        if type(addr) ~= 'string' then return nil end
        return string.match(addr, '^(%d+%.%d+%.%d+%.%d+):%d+$')
    end

    local extra_addr = ARGV[1]
    local ttl_ms = math.floor(tonumber(ARGV[2]))
    local now_ms = math.floor(tonumber(ARGV[3]))
    local max_extra = math.floor(tonumber(ARGV[4]))
    local max_safe_int = 9007199254740991
    local extra_ip = extract_ipv4(extra_addr)
    if not extra_ip then
        return 0
    end

    if ttl_ms > 0 then
        local primary_v4 = redis.call('GET', KEYS[1])
        if primary_v4 and extract_ipv4(primary_v4) == extra_ip then
            return 0
        end
    end

    local entries = {}
    local raw_extra = redis.call('GET', KEYS[2])
    if raw_extra then
        local ok, parsed = pcall(cjson.decode, raw_extra)
        if ok and type(parsed) == 'table' then
            for _, item in ipairs(parsed) do
                if type(item) == 'table' and type(item[1]) == 'string' and type(item[2]) == 'number' then
                    local raw_exp = item[2]
                    if raw_exp == raw_exp and raw_exp < math.huge and raw_exp <= max_safe_int then
                        local item_ip = extract_ipv4(item[1])
                        local item_exp = math.floor(raw_exp)
                        if item_ip and item_exp > now_ms then
                            if ttl_ms == 0 and item_ip == extra_ip then
                                -- removed by zero TTL
                            else
                                local replaced = false
                                for idx, cur in ipairs(entries) do
                                    if extract_ipv4(cur[1]) == item_ip then
                                        entries[idx] = { item[1], item_exp }
                                        replaced = true
                                        break
                                    end
                                end
                                if not replaced then
                                    table.insert(entries, { item[1], item_exp })
                                end
                            end
                        end
                    end
                end
            end
        end
    end

    if ttl_ms > 0 then
        local extra_exp = math.min(now_ms + ttl_ms, max_safe_int)
        local replaced = false
        for idx, cur in ipairs(entries) do
            if extract_ipv4(cur[1]) == extra_ip then
                entries[idx] = { extra_addr, extra_exp }
                replaced = true
                break
            end
        end
        if not replaced then
            table.insert(entries, { extra_addr, extra_exp })
        end
    end

    while #entries > max_extra do
        local min_idx = 1
        for i = 2, #entries do
            if entries[i][2] < entries[min_idx][2] then
                min_idx = i
            end
        end
        table.remove(entries, min_idx)
    end

    if #entries > 0 then
        local max_exp = entries[1][2]
        for i = 2, #entries do
            if entries[i][2] > max_exp then
                max_exp = entries[i][2]
            end
        end
        local extra_ttl_ms = math.min(max_exp - now_ms, max_safe_int)
        if extra_ttl_ms > 0 then
            local enc_ok, encoded = pcall(cjson.encode, entries)
            if enc_ok and type(encoded) == 'string' then
                redis.call('SET', KEYS[2], encoded, 'PX', string.format('%.0f', extra_ttl_ms))
            else
                redis.call('DEL', KEYS[2])
            end
        else
            redis.call('DEL', KEYS[2])
        end
    else
        redis.call('DEL', KEYS[2])
    end
    return 1
"#;

fn parse_exp_ms(val: &serde_json::Value) -> Option<u64> {
    val.as_u64().or_else(|| {
        val.as_f64()
            .filter(|f| f.is_finite() && *f >= 0.0 && *f <= u64::MAX as f64)
            .map(|f| f as u64)
    })
}

/// Fault-tolerant parser for `rc:udp4_extra:{device_id}` JSON payloads.
///
/// Corrupted JSON or invalid individual entries are logged via `warn!` and skipped
/// so they never break or fail primary IPv4/IPv6 endpoint reads.
pub(super) fn parse_redis_extra_v4(
    device_id: &str,
    raw: Option<&str>,
    now_ms: u64,
    primary_v4_ip: Option<IpAddr>,
) -> Vec<SocketAddr> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let parsed: Vec<serde_json::Value> = match serde_json::from_str(raw) {
        Ok(items) => items,
        Err(err) => {
            warn!(
                %device_id,
                error = %err,
                "ignoring malformed redis extra public UDPv4 JSON payload"
            );
            return Vec::new();
        }
    };

    let mut out = Vec::with_capacity(MAX_EXTRA_PUBLIC_V4);
    for item in parsed {
        let Some(pair) = item.as_array().filter(|arr| arr.len() == 2) else {
            warn!(%device_id, "ignoring malformed redis extra public UDPv4 entry");
            continue;
        };
        let Some(raw_addr) = pair[0].as_str() else {
            warn!(%device_id, "ignoring non-string redis extra public UDPv4 address");
            continue;
        };
        let Some(exp_ms) = parse_exp_ms(&pair[1]) else {
            warn!(%device_id, raw_addr, "ignoring invalid expiry in redis extra public UDPv4 entry");
            continue;
        };
        if exp_ms <= now_ms {
            continue;
        }
        let parsed_addr = match raw_addr.parse::<SocketAddr>() {
            Ok(addr) => addr,
            Err(_) => {
                warn!(%device_id, raw_addr, "ignoring unparseable redis extra public UDPv4 address");
                continue;
            }
        };
        let canon = SocketAddr::new(parsed_addr.ip().to_canonical(), parsed_addr.port());
        if !canon.is_ipv4() {
            warn!(%device_id, %canon, "ignoring non-IPv4 address in redis extra public UDPv4 list");
            continue;
        }
        if primary_v4_ip == Some(canon.ip())
            || out.iter().any(|a: &SocketAddr| a.ip() == canon.ip())
        {
            continue;
        }
        out.push(canon);
        if out.len() >= MAX_EXTRA_PUBLIC_V4 {
            break;
        }
    }
    out
}

/// Merge a 4-key Redis `MGET [key6, key4, key_compat, key4_extra]` response into
/// `[v6?, primary_v4?, extra_v4...]`.
pub(super) fn merge_redis_public_udp_mget(
    device_id: &str,
    vals: Vec<Option<String>>,
    now_ms: u64,
) -> Result<Vec<SocketAddr>, EphemeralError> {
    let mut iter = vals.into_iter();
    let primary_raws = [
        iter.next().flatten(),
        iter.next().flatten(),
        iter.next().flatten(),
    ];
    let extra_raw = iter.next().flatten();

    let mut v6_opt: Option<SocketAddr> = None;
    let mut v4_opt: Option<SocketAddr> = None;
    for raw in primary_raws.into_iter().flatten() {
        let parsed = raw
            .parse::<SocketAddr>()
            .map_err(|_| EphemeralError::InvalidAddress(raw))?;
        let canon = SocketAddr::new(parsed.ip().to_canonical(), parsed.port());
        if canon.is_ipv6() {
            if v6_opt.is_none() {
                v6_opt = Some(canon);
            }
        } else if v4_opt.is_none() {
            v4_opt = Some(canon);
        }
    }

    let extra_v4 = parse_redis_extra_v4(
        device_id,
        extra_raw.as_deref(),
        now_ms,
        v4_opt.map(|a| a.ip()),
    );

    let mut addrs = Vec::with_capacity(2 + extra_v4.len());
    if let Some(v6) = v6_opt {
        addrs.push(v6);
    }
    if let Some(v4) = v4_opt {
        addrs.push(v4);
    }
    addrs.extend(extra_v4);
    Ok(addrs)
}

impl RedisEphemeralStore {
    pub(super) async fn set_public_udp_impl(
        &self,
        device_id: &str,
        addr: SocketAddr,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        let mut conn = self.conn.clone();
        let key = format!("{REDIS_UDP_PREFIX}{device_id}");
        let key4_extra = format!("{REDIS_UDP4_EXTRA_PREFIX}{device_id}");
        let family_key = if addr.is_ipv4() {
            format!("{REDIS_UDP4_PREFIX}{device_id}")
        } else {
            format!("{REDIS_UDP6_PREFIX}{device_id}")
        };
        let Some(ttl_ms) = Self::ttl_millis(ttl)? else {
            let family_tag = if addr.is_ipv4() { "v4" } else { "v6" };
            let _: i32 = redis::Script::new(REDIS_DELETE_UDP_FAMILY_SCRIPT)
                .key(&key)
                .key(&family_key)
                .key(&key4_extra)
                .arg(family_tag)
                .invoke_async(&mut conn)
                .await?;
            return Ok(());
        };
        let addr_str = addr.to_string();
        if addr.is_ipv4() {
            let now_ms = Self::now_unix_ms_u64();
            let drift_cap_ms =
                u64::try_from(DRIFT_OLD_PRIMARY_TTL_CAP.as_millis()).unwrap_or(60_000);
            let _: i32 = redis::Script::new(REDIS_SET_PRIMARY_UDP4_SCRIPT)
                .key(&key)
                .key(&family_key)
                .key(&key4_extra)
                .arg(&addr_str)
                .arg(ttl_ms)
                .arg(now_ms)
                .arg(drift_cap_ms)
                .arg(MAX_EXTRA_PUBLIC_V4)
                .invoke_async(&mut conn)
                .await?;
        } else {
            let mut pipe = redis::pipe();
            pipe.atomic()
                .cmd("SET")
                .arg(&key)
                .arg(&addr_str)
                .arg("PX")
                .arg(ttl_ms)
                .ignore()
                .cmd("SET")
                .arg(&family_key)
                .arg(&addr_str)
                .arg("PX")
                .arg(ttl_ms)
                .ignore();
            let _: () = pipe.query_async(&mut conn).await?;
        }
        Ok(())
    }

    pub(super) async fn add_extra_public_udp_impl(
        &self,
        device_id: &str,
        addr: SocketAddr,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        if !addr.is_ipv4() {
            return Ok(());
        }
        let ttl_ms = Self::ttl_millis(ttl)?.unwrap_or(0);
        let mut conn = self.conn.clone();
        let key4 = format!("{REDIS_UDP4_PREFIX}{device_id}");
        let key4_extra = format!("{REDIS_UDP4_EXTRA_PREFIX}{device_id}");
        let now_ms = Self::now_unix_ms_u64();
        let _: i32 = redis::Script::new(REDIS_ADD_EXTRA_UDP4_SCRIPT)
            .key(&key4)
            .key(&key4_extra)
            .arg(addr.to_string())
            .arg(ttl_ms)
            .arg(now_ms)
            .arg(MAX_EXTRA_PUBLIC_V4)
            .invoke_async(&mut conn)
            .await?;
        Ok(())
    }

    pub(super) async fn clear_extra_public_udp_impl(
        &self,
        device_id: &str,
    ) -> Result<(), EphemeralError> {
        let mut conn = self.conn.clone();
        let key4_extra = format!("{REDIS_UDP4_EXTRA_PREFIX}{device_id}");
        let _: () = conn.del(&key4_extra).await?;
        Ok(())
    }

    pub(super) async fn get_public_udp_impl(
        &self,
        device_id: &str,
    ) -> Result<Option<SocketAddr>, EphemeralError> {
        let mut conn = self.conn.clone();
        let key_compat = format!("{REDIS_UDP_PREFIX}{device_id}");
        let key4 = format!("{REDIS_UDP4_PREFIX}{device_id}");
        let key6 = format!("{REDIS_UDP6_PREFIX}{device_id}");
        let vals: Vec<Option<String>> = redis::cmd("MGET")
            .arg(&key_compat)
            .arg(&key4)
            .arg(&key6)
            .query_async(&mut conn)
            .await?;
        if let Some(raw) = vals.into_iter().flatten().next() {
            let addr = raw
                .parse::<SocketAddr>()
                .map_err(|_| EphemeralError::InvalidAddress(raw))?;
            return Ok(Some(SocketAddr::new(addr.ip().to_canonical(), addr.port())));
        }
        Ok(None)
    }

    pub(super) async fn get_public_udp_all_impl(
        &self,
        device_id: &str,
    ) -> Result<Vec<SocketAddr>, EphemeralError> {
        let mut conn = self.conn.clone();
        let key6 = format!("{REDIS_UDP6_PREFIX}{device_id}");
        let key4 = format!("{REDIS_UDP4_PREFIX}{device_id}");
        let key_compat = format!("{REDIS_UDP_PREFIX}{device_id}");
        let key4_extra = format!("{REDIS_UDP4_EXTRA_PREFIX}{device_id}");
        let vals: Vec<Option<String>> = redis::cmd("MGET")
            .arg(&key6)
            .arg(&key4)
            .arg(&key_compat)
            .arg(&key4_extra)
            .query_async(&mut conn)
            .await?;
        merge_redis_public_udp_mget(device_id, vals, Self::now_unix_ms_u64())
    }
}
