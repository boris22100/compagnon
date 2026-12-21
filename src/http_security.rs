use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{
        header::{
            AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, COOKIE, HOST, ORIGIN, REFERER,
            REFERRER_POLICY, RETRY_AFTER, SET_COOKIE, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
            X_FRAME_OPTIONS,
        },
        HeaderMap, HeaderName, HeaderValue, Method, StatusCode,
    },
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::db::Db;

type HmacSha256 = Hmac<Sha256>;

const CSP_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
const PERMISSIONS_POLICY_VALUE: &str = "camera=(), microphone=(), geolocation=()";
const SESSION_COOKIE_PLAIN: &str = "compagnon_session";
const SESSION_COOKIE_HOST: &str = "__Host-compagnon_session";
const SESSION_SHORT_TTL_SECS: i64 = 12 * 3600;
const SESSION_REMEMBER_TTL_SECS: i64 = 30 * 24 * 3600;
const MAX_FAILED_ATTEMPTS: u32 = 5;
const LOCKOUT_WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_ATTEMPT_ENTRIES: usize = 1000;
const MAX_RATE_ENTRIES: usize = 1000;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_CRED_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedProxy {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl TrustedProxy {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some((ip_part, prefix_part)) = s.split_once('/') {
            let prefix: u32 = prefix_part.trim().parse().ok()?;
            match ip_part.trim().parse::<IpAddr>().ok()? {
                IpAddr::V4(v4) if prefix <= 32 => {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    Some(Self::V4 {
                        net: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) if prefix <= 128 => {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    Some(Self::V6 {
                        net: u128::from(v6) & mask,
                        mask,
                    })
                }
                _ => None,
            }
        } else {
            match s.parse::<IpAddr>().ok()? {
                IpAddr::V4(v4) => Some(Self::V4 {
                    net: u32::from(v4),
                    mask: u32::MAX,
                }),
                IpAddr::V6(v6) => Some(Self::V6 {
                    net: u128::from(v6),
                    mask: u128::MAX,
                }),
            }
        }
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (Self::V4 { net, mask }, IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| (u32::from(v4) & *mask) == *net),
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            (Self::V6 { net, mask }, IpAddr::V4(v4)) => {
                let mapped: Ipv6Addr = v4.to_ipv6_mapped();
                (u128::from(mapped) & *mask) == *net
            }
        }
    }
}

#[derive(Debug, Clone)]
struct AttemptRecord {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

#[derive(Debug, Clone)]
struct RateBucket {
    count: u32,
    window_start: Instant,
}

#[derive(Clone)]
pub struct HttpSecurityConfig {
    db: Db,
    app_user: String,
    app_password: Option<String>,
    metrics_token: Option<String>,
    session_hmac_key: [u8; 32],
    cred_hash: Option<String>,
    trusted_proxies: Vec<TrustedProxy>,
    force_secure_cookie: bool,
    rate_limit_rpm: u32,
    heavy_rate_limit_rpm: u32,
    attempts: Arc<Mutex<HashMap<String, AttemptRecord>>>,
    rate_buckets: Arc<Mutex<HashMap<String, RateBucket>>>,
}

#[derive(Debug, Deserialize)]
pub struct LoginPayload {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub remember_me: bool,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

fn derive_session_secrets(user: &str, password: Option<&str>) -> ([u8; 32], Option<String>) {
    let Some(pass) = password else {
        return ([0u8; 32], None);
    };
    let mut key_hasher = Sha256::new();
    key_hasher.update(b"compagnon-session-hmac-v1:");
    key_hasher.update(user.as_bytes());
    key_hasher.update(b":");
    key_hasher.update(pass.as_bytes());
    let key: [u8; 32] = key_hasher.finalize().into();

    let mut fp_hasher = Sha256::new();
    fp_hasher.update(b"compagnon-cred-fp-v1:");
    fp_hasher.update(user.as_bytes());
    fp_hasher.update(b":");
    fp_hasher.update(pass.as_bytes());
    let fp = hex_encode(&fp_hasher.finalize());
    (key, Some(fp))
}

fn parse_trusted_proxies(raw: Option<&str>) -> Vec<TrustedProxy> {
    let Some(list) = raw else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in list.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        match TrustedProxy::parse(trimmed) {
            Some(p) => out.push(p),
            None => warn!("Entrée TRUSTED_PROXIES invalide ignorée : '{}'", trimmed),
        }
    }
    out
}

impl HttpSecurityConfig {
    pub fn from_env(db: Db) -> Self {
        let env_opt = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };

        let app_user = env_opt("APP_AUTH_USER").unwrap_or_else(|| "admin".to_string());
        let app_password = env_opt("APP_AUTH_PASSWORD");
        let metrics_token = env_opt("METRICS_TOKEN");
        let trusted_proxies = parse_trusted_proxies(env_opt("TRUSTED_PROXIES").as_deref());
        let force_secure_cookie = std::env::var("COOKIE_SECURE")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);
        let purge_on_startup = std::env::var("PURGE_SESSIONS_ON_STARTUP")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

        let rate_limit_rpm: u32 = std::env::var("RATE_LIMIT_RPM")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|&v| v >= 10)
            .unwrap_or(120);
        let heavy_rate_limit_rpm = rate_limit_rpm.min(30);

        let (session_hmac_key, cred_hash) =
            derive_session_secrets(&app_user, app_password.as_deref());

        let purged = db.purge_sessions(cred_hash.as_deref(), now_unix_secs(), purge_on_startup);
        if purged > 0 {
            info!(
                "Sessions obsolètes/révoquées purgées au démarrage : {}",
                purged
            );
        }

        if !trusted_proxies.is_empty() {
            info!(
                "Proxies de confiance configurés (TRUSTED_PROXIES) : {} règle(s)",
                trusted_proxies.len()
            );
        }

        Self {
            db,
            app_user,
            app_password,
            metrics_token,
            session_hmac_key,
            cred_hash,
            trusted_proxies,
            force_secure_cookie,
            rate_limit_rpm,
            heavy_rate_limit_rpm,
            attempts: Arc::new(Mutex::new(HashMap::new())),
            rate_buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[cfg(test)]
    pub fn new(
        db: Db,
        app_user: impl Into<String>,
        app_password: Option<String>,
        metrics_token: Option<String>,
    ) -> Self {
        let user = app_user.into();
        let (session_hmac_key, cred_hash) = derive_session_secrets(&user, app_password.as_deref());
        Self {
            db,
            app_user: user,
            app_password,
            metrics_token,
            session_hmac_key,
            cred_hash,
            trusted_proxies: Vec::new(),
            force_secure_cookie: false,
            rate_limit_rpm: 120,
            heavy_rate_limit_rpm: 30,
            attempts: Arc::new(Mutex::new(HashMap::new())),
            rate_buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[cfg(test)]
    pub fn with_trusted_proxies(mut self, proxies: Vec<TrustedProxy>) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    #[cfg(test)]
    pub fn with_rate_limits(mut self, rpm: u32, heavy_rpm: u32) -> Self {
        self.rate_limit_rpm = rpm;
        self.heavy_rate_limit_rpm = heavy_rpm;
        self
    }

    pub fn app_auth_enabled(&self) -> bool {
        self.app_password.is_some()
    }

    pub fn metrics_auth_enabled(&self) -> bool {
        self.metrics_token.is_some() || self.app_password.is_some()
    }

    fn is_trusted_proxy(&self, peer_ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|p| p.matches(peer_ip))
    }

    fn client_ip(&self, headers: &HeaderMap, peer: SocketAddr) -> String {
        if self.is_trusted_proxy(peer.ip()) {
            if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
                if let Some(first) = xff.split(',').next().map(str::trim) {
                    if let Ok(parsed) = first.parse::<IpAddr>() {
                        return parsed.to_string();
                    }
                }
            }
            if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
                if let Ok(parsed) = xri.trim().parse::<IpAddr>() {
                    return parsed.to_string();
                }
            }
        }
        peer.ip().to_string()
    }

    fn is_secure_context(&self, headers: &HeaderMap, peer: SocketAddr) -> bool {
        if self.force_secure_cookie {
            return true;
        }
        if self.is_trusted_proxy(peer.ip()) {
            return headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("https"));
        }
        false
    }

    fn expected_host(&self, headers: &HeaderMap, peer: SocketAddr) -> Option<String> {
        if self.is_trusted_proxy(peer.ip()) {
            if let Some(xfh) = headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
            {
                if let Some(first) = xfh.split(',').next().map(str::trim) {
                    if !first.is_empty() {
                        return Some(first.to_ascii_lowercase());
                    }
                }
            }
        }
        headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
    }

    fn hash_session_token(&self, raw_token: &str) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.session_hmac_key)
            .expect("HMAC-SHA256 accepte toute longueur de clé");
        mac.update(raw_token.as_bytes());
        hex_encode(&mac.finalize().into_bytes())
    }

    fn verify_credentials(&self, username: &str, password: &str) -> bool {
        let Some(ref expected_pass) = self.app_password else {
            return true;
        };
        ct_eq(username.as_bytes(), self.app_user.as_bytes())
            && ct_eq(password.as_bytes(), expected_pass.as_bytes())
    }

    fn verify_basic(&self, auth_header: Option<&str>) -> bool {
        if self.app_password.is_none() {
            return true;
        }
        let Some(header) = auth_header else {
            return false;
        };
        let Some(encoded) = header.strip_prefix("Basic ") else {
            return false;
        };
        let Ok(decoded) = BASE64_STD.decode(encoded.trim().as_bytes()) else {
            return false;
        };
        let Ok(creds) = std::str::from_utf8(&decoded) else {
            return false;
        };
        let Some((user, pass)) = creds.split_once(':') else {
            return false;
        };
        self.verify_credentials(user, pass)
    }

    fn verify_bearer(&self, auth_header: Option<&str>) -> bool {
        let Some(ref expected_token) = self.metrics_token else {
            return true;
        };
        let Some(header) = auth_header else {
            return false;
        };
        let Some(token) = header.strip_prefix("Bearer ") else {
            return false;
        };
        ct_eq(token.trim().as_bytes(), expected_token.as_bytes())
    }

    fn verify_session_cookie(&self, headers: &HeaderMap, is_secure: bool) -> Option<String> {
        let cred_hash = self.cred_hash.as_deref()?;
        let raw_token = extract_session_cookie(headers, is_secure)?;
        let token_hash = self.hash_session_token(&raw_token);
        self.db
            .get_session_username(&token_hash, cred_hash, now_unix_secs())
    }

    fn create_session(&self, username: &str, remember_me: bool) -> Result<String, String> {
        let Some(cred_hash) = self.cred_hash.as_deref() else {
            return Err("Authentification désactivée".to_string());
        };
        let raw_token = generate_session_token()?;
        let token_hash = self.hash_session_token(&raw_token);
        let now = now_unix_secs();
        let ttl = if remember_me {
            SESSION_REMEMBER_TTL_SECS
        } else {
            SESSION_SHORT_TTL_SECS
        };
        self.db
            .save_session(&token_hash, username, cred_hash, now + ttl, now);
        Ok(raw_token)
    }

    fn revoke_session(&self, headers: &HeaderMap) {
        for name in [SESSION_COOKIE_HOST, SESSION_COOKIE_PLAIN] {
            if let Some(raw_token) = extract_named_cookie(headers, name) {
                let token_hash = self.hash_session_token(&raw_token);
                self.db.delete_session(&token_hash);
            }
        }
    }

    async fn check_lockout(&self, ip: &str) -> Option<u64> {
        let now = Instant::now();
        let mut attempts = self.attempts.lock().await;
        attempts.retain(|_, rec| {
            rec.locked_until.is_some_and(|t| t > now)
                || now.duration_since(rec.window_start) < LOCKOUT_WINDOW
        });
        if let Some(rec) = attempts.get(ip) {
            if let Some(until) = rec.locked_until {
                if until > now {
                    return Some(until.duration_since(now).as_secs().max(1));
                }
            }
        }
        None
    }

    async fn record_failure(&self, ip: &str) -> Option<u64> {
        let now = Instant::now();
        let mut attempts = self.attempts.lock().await;
        attempts.retain(|_, rec| {
            rec.locked_until.is_some_and(|t| t > now)
                || now.duration_since(rec.window_start) < LOCKOUT_WINDOW
        });
        if attempts.len() >= MAX_ATTEMPT_ENTRIES && !attempts.contains_key(ip) {
            if let Some(oldest_key) = attempts
                .iter()
                .min_by_key(|(_, rec)| rec.window_start)
                .map(|(k, _)| k.clone())
            {
                attempts.remove(&oldest_key);
            }
        }

        let rec = attempts
            .entry(ip.to_string())
            .or_insert_with(|| AttemptRecord {
                failures: 0,
                window_start: now,
                locked_until: None,
            });
        if now.duration_since(rec.window_start) >= LOCKOUT_WINDOW {
            rec.failures = 0;
            rec.window_start = now;
            rec.locked_until = None;
        }
        rec.failures += 1;
        if rec.failures >= MAX_FAILED_ATTEMPTS {
            let until = now + LOCKOUT_WINDOW;
            rec.locked_until = Some(until);
            return Some(LOCKOUT_WINDOW.as_secs());
        }
        None
    }

    async fn clear_failures(&self, ip: &str) {
        let mut attempts = self.attempts.lock().await;
        attempts.remove(ip);
    }

    async fn check_rate_limit(&self, ip: &str, heavy: bool) -> Option<u64> {
        let now = Instant::now();
        let limit = if heavy {
            self.heavy_rate_limit_rpm
        } else {
            self.rate_limit_rpm
        };
        let key = if heavy {
            format!("heavy:{}", ip)
        } else {
            format!("api:{}", ip)
        };

        let mut buckets = self.rate_buckets.lock().await;
        buckets.retain(|_, b| now.duration_since(b.window_start) < RATE_WINDOW);
        if buckets.len() >= MAX_RATE_ENTRIES && !buckets.contains_key(&key) {
            if let Some(oldest_key) = buckets
                .iter()
                .min_by_key(|(_, b)| b.window_start)
                .map(|(k, _)| k.clone())
            {
                buckets.remove(&oldest_key);
            }
        }

        let bucket = buckets.entry(key).or_insert_with(|| RateBucket {
            count: 0,
            window_start: now,
        });
        if now.duration_since(bucket.window_start) >= RATE_WINDOW {
            bucket.count = 0;
            bucket.window_start = now;
        }
        bucket.count += 1;
        if bucket.count > limit {
            let elapsed = now.duration_since(bucket.window_start);
            let rem = RATE_WINDOW.saturating_sub(elapsed).as_secs().max(1);
            return Some(rem);
        }
        None
    }
}

fn generate_session_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    let mut f = File::open("/dev/urandom")
        .map_err(|e| format!("Impossible d'ouvrir /dev/urandom : {}", e))?;
    f.read_exact(&mut bytes)
        .map_err(|e| format!("Échec lecture aléa cryptographique : {}", e))?;
    Ok(hex_encode(&bytes))
}

fn validate_cred_input(val: &str) -> bool {
    !val.is_empty() && val.len() <= MAX_CRED_LEN && !val.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn extract_named_cookie(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    let prefix = format!("{}=", cookie_name);
    for raw_hdr in headers.get_all(COOKIE) {
        let Ok(raw) = raw_hdr.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix(&prefix) {
                if val.len() == 64 && val.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn extract_session_cookie(headers: &HeaderMap, is_secure: bool) -> Option<String> {
    if is_secure {
        extract_named_cookie(headers, SESSION_COOKIE_HOST)
    } else {
        extract_named_cookie(headers, SESSION_COOKIE_PLAIN)
    }
}

fn extract_url_authority(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split('/').next()?.trim();
    if authority.is_empty() {
        return None;
    }
    Some(authority.to_ascii_lowercase())
}

fn verify_same_origin(headers: &HeaderMap, expected_host: Option<&str>) -> bool {
    let Some(expected) = expected_host else {
        return true;
    };
    if let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
        let Some(auth) = extract_url_authority(origin.trim()) else {
            return false;
        };
        return auth == expected;
    }
    if let Some(referer) = headers.get(REFERER).and_then(|v| v.to_str().ok()) {
        let Some(auth) = extract_url_authority(referer.trim()) else {
            return false;
        };
        return auth == expected;
    }
    true
}

fn is_public_frontend_path(path: &str) -> bool {
    path == "/"
        || path == "/index.html"
        || path == "/favicon.svg"
        || path == "/apple-touch-icon.png"
        || path == "/manifest.json"
        || path == "/logo.svg"
        || path.starts_with("/assets/")
}

fn is_heavy_endpoint(path: &str) -> bool {
    path == "/api/audit" || path == "/api/unifi/snapshot" || path == "/api/export"
}

fn is_mutating_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(ba ^ bb);
    }
    diff == 0
}

fn apply_security_headers(resp: &mut Response, no_store: bool) {
    let headers = resp.headers_mut();
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_POLICY),
    );
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(PERMISSIONS_POLICY_VALUE),
    );
    if no_store && !headers.contains_key(CACHE_CONTROL) {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

pub async fn auth_status_handler(
    State(cfg): State<HttpSecurityConfig>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> (StatusCode, Json<serde_json::Value>) {
    if !cfg.app_auth_enabled() {
        return (
            StatusCode::OK,
            Json(json!({
                "auth_enabled": false,
                "authenticated": true,
                "username": null
            })),
        );
    }

    let is_secure = cfg.is_secure_context(&headers, peer);
    if let Some(user) = cfg.verify_session_cookie(&headers, is_secure) {
        return (
            StatusCode::OK,
            Json(json!({
                "auth_enabled": true,
                "authenticated": true,
                "username": user
            })),
        );
    }

    let auth_header = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
    if cfg.verify_basic(auth_header) {
        return (
            StatusCode::OK,
            Json(json!({
                "auth_enabled": true,
                "authenticated": true,
                "username": cfg.app_user
            })),
        );
    }

    (
        StatusCode::OK,
        Json(json!({
            "auth_enabled": true,
            "authenticated": false,
            "username": null
        })),
    )
}

pub async fn login_handler(
    State(cfg): State<HttpSecurityConfig>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(payload): Json<LoginPayload>,
) -> Response {
    if !cfg.app_auth_enabled() {
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "auth_enabled": false })),
        )
            .into_response();
    }

    let ip = cfg.client_ip(&headers, peer);
    if let Some(retry_secs) = cfg.check_lockout(&ip).await {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": format!("Trop de tentatives échouées. Réessaie dans {} s.", retry_secs),
                "retry_after_secs": retry_secs
            })),
        )
            .into_response();
        if let Ok(val) = HeaderValue::from_str(&retry_secs.to_string()) {
            resp.headers_mut().insert(RETRY_AFTER, val);
        }
        return resp;
    }

    let username = payload.username.trim();
    if !validate_cred_input(username) || !validate_cred_input(&payload.password) {
        let _ = cfg.record_failure(&ip).await;
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Identifiants invalides (caractères non autorisés ou trop longs)." })),
        )
            .into_response();
    }

    if !cfg.verify_credentials(username, &payload.password) {
        let locked = cfg.record_failure(&ip).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        warn!("Échec de connexion refusé depuis {}", ip);
        if let Some(retry_secs) = locked {
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "error": format!("Compte temporairement verrouillé (anti brute-force). Réessaie dans {} s.", retry_secs),
                    "retry_after_secs": retry_secs
                })),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&retry_secs.to_string()) {
                resp.headers_mut().insert(RETRY_AFTER, val);
            }
            return resp;
        }
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Identifiant ou mot de passe incorrect." })),
        )
            .into_response();
    }

    cfg.clear_failures(&ip).await;
    let token = match cfg.create_session(username, payload.remember_me) {
        Ok(t) => t,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err })),
            )
                .into_response();
        }
    };

    let is_secure = cfg.is_secure_context(&headers, peer);
    let cookie_name = if is_secure {
        SESSION_COOKIE_HOST
    } else {
        SESSION_COOKIE_PLAIN
    };
    let secure_attr = if is_secure { "; Secure" } else { "" };
    let max_age_attr = if payload.remember_me {
        format!("; Max-Age={}", SESSION_REMEMBER_TTL_SECS)
    } else {
        String::new()
    };
    let cookie = format!(
        "{}={}; HttpOnly; SameSite=Strict; Path=/{}{}",
        cookie_name, token, max_age_attr, secure_attr
    );

    let mut resp = (
        StatusCode::OK,
        Json(json!({ "ok": true, "username": username, "remember_me": payload.remember_me })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(SET_COOKIE, val);
    }
    resp
}

pub async fn logout_handler(
    State(cfg): State<HttpSecurityConfig>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    cfg.revoke_session(&headers);
    let is_secure = cfg.is_secure_context(&headers, peer);
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();

    let plain_clear = format!(
        "{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
        SESSION_COOKIE_PLAIN
    );
    if let Ok(val) = HeaderValue::from_str(&plain_clear) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    if is_secure {
        let host_clear = format!(
            "{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Secure",
            SESSION_COOKIE_HOST
        );
        if let Ok(val) = HeaderValue::from_str(&host_clear) {
            resp.headers_mut().append(SET_COOKIE, val);
        }
    }
    resp
}

pub async fn security_middleware(
    State(cfg): State<HttpSecurityConfig>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let headers = req.headers().clone();
    let auth_header = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let no_store = path == "/metrics" || path.starts_with("/api/");

    // 1. Défense en profondeur CSRF : vérification Origin/Referer sur requêtes mutantes
    if is_mutating_method(&method) {
        let expected_host = cfg.expected_host(&headers, peer);
        if !verify_same_origin(&headers, expected_host.as_deref()) {
            let mut resp = (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "Origine de requête non autorisée" })),
            )
                .into_response();
            apply_security_headers(&mut resp, true);
            return resp;
        }
    }

    // 2. Rate limiting par IP (hors /api/health et assets statiques)
    if path.starts_with("/api/") && path != "/api/health" {
        let ip = cfg.client_ip(&headers, peer);
        let heavy = is_heavy_endpoint(&path);
        let limited = if heavy {
            match cfg.check_rate_limit(&ip, true).await {
                Some(secs) => Some(secs),
                None => cfg.check_rate_limit(&ip, false).await,
            }
        } else {
            cfg.check_rate_limit(&ip, false).await
        };
        if let Some(retry_secs) = limited {
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "error": format!("Trop de requêtes. Réessaie dans {} s.", retry_secs),
                    "retry_after_secs": retry_secs
                })),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&retry_secs.to_string()) {
                resp.headers_mut().insert(RETRY_AFTER, val);
            }
            apply_security_headers(&mut resp, true);
            return resp;
        }
    }

    let is_exempt =
        path == "/api/health" || path.starts_with("/api/auth/") || is_public_frontend_path(&path);

    if !is_exempt {
        let is_secure = cfg.is_secure_context(&headers, peer);
        if path == "/metrics" {
            if cfg.metrics_token.is_some() {
                if !cfg.verify_bearer(auth_header.as_deref()) {
                    let mut resp = (
                        StatusCode::UNAUTHORIZED,
                        [(
                            WWW_AUTHENTICATE,
                            HeaderValue::from_static("Bearer realm=\"Compagnon UniFi Metrics\""),
                        )],
                        "Authentification Bearer requise pour /metrics",
                    )
                        .into_response();
                    apply_security_headers(&mut resp, true);
                    return resp;
                }
            } else if cfg.app_auth_enabled() {
                let has_session = cfg.verify_session_cookie(&headers, is_secure).is_some();
                if !has_session && !cfg.verify_basic(auth_header.as_deref()) {
                    let mut resp = (
                        StatusCode::UNAUTHORIZED,
                        [(
                            WWW_AUTHENTICATE,
                            HeaderValue::from_static("Basic realm=\"Compagnon UniFi\""),
                        )],
                        "Authentification requise",
                    )
                        .into_response();
                    apply_security_headers(&mut resp, true);
                    return resp;
                }
            }
        } else if cfg.app_auth_enabled() {
            let has_session = cfg.verify_session_cookie(&headers, is_secure).is_some();
            if !has_session && !cfg.verify_basic(auth_header.as_deref()) {
                let mut resp = (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "error": "Authentification requise" })),
                )
                    .into_response();
                apply_security_headers(&mut resp, true);
                return resp;
            }
        }
    }

    let mut resp = next.run(req).await;
    apply_security_headers(&mut resp, no_store);
    resp
}

pub fn default_loopback_v4() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        middleware,
        routing::{get, post},
        Router,
    };

    #[test]
    fn validates_inputs_and_trusted_proxies() {
        assert!(validate_cred_input("admin"));
        assert!(!validate_cred_input(""));
        assert!(!validate_cred_input("admin\0root"));
        assert!(!validate_cred_input("admin\r\nSet-Cookie: x=1"));
        assert!(!validate_cred_input(&"a".repeat(MAX_CRED_LEN + 1)));

        let p_cidr = TrustedProxy::parse("172.16.0.0/12").unwrap();
        assert!(p_cidr.matches("172.18.0.2".parse().unwrap()));
        assert!(!p_cidr.matches("192.168.1.1".parse().unwrap()));

        let p_single = TrustedProxy::parse("127.0.0.1").unwrap();
        assert!(p_single.matches("127.0.0.1".parse().unwrap()));
        assert!(!p_single.matches("127.0.0.2".parse().unwrap()));
    }

    #[test]
    fn verifies_base64_rfc4648_vectors_via_basic_auth() {
        let db = Db::open_in_memory();
        let cfg = HttpSecurityConfig::new(db, "admin", Some("secret".to_string()), None);
        assert!(cfg.verify_basic(Some("Basic YWRtaW46c2VjcmV0")));
        assert!(!cfg.verify_basic(Some("Basic YWRtaW46d3Jvbmc=")));
        assert!(!cfg.verify_basic(Some("Basic !!!invalid!!!")));
        assert!(!cfg.verify_basic(None));
    }

    #[test]
    fn checks_origin_and_referer_host_matching() {
        let mut h = HeaderMap::new();
        h.insert(ORIGIN, HeaderValue::from_static("https://compagnon.lan"));
        assert!(verify_same_origin(&h, Some("compagnon.lan")));
        assert!(!verify_same_origin(&h, Some("other.lan")));

        let mut h_null = HeaderMap::new();
        h_null.insert(ORIGIN, HeaderValue::from_static("null"));
        assert!(!verify_same_origin(&h_null, Some("compagnon.lan")));

        let h_empty = HeaderMap::new();
        assert!(verify_same_origin(&h_empty, Some("compagnon.lan")));
    }

    #[tokio::test]
    async fn spoofed_xff_cannot_bypass_lockout_without_trusted_proxy() {
        let db = Db::open_in_memory();
        let cfg = HttpSecurityConfig::new(db, "admin", Some("secret".to_string()), None);

        let app = Router::new()
            .route("/api/auth/login", post(login_handler))
            .with_state(cfg.clone())
            .layer(middleware::from_fn_with_state(cfg, security_middleware));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::new();
        // L'attaquant fait tourner X-Forwarded-For à chaque tentative, mais sans TRUSTED_PROXIES -> lockout sur l'IP peer !
        for i in 1..=5 {
            let resp = client
                .post(format!("http://{}/api/auth/login", addr))
                .header("X-Forwarded-For", format!("203.0.113.{}", i))
                .json(&json!({ "username": "admin", "password": "wrong" }))
                .send()
                .await
                .unwrap();
            if i < 5 {
                assert_eq!(resp.status(), 401);
            } else {
                assert_eq!(resp.status(), 429);
                assert!(resp.headers().contains_key(RETRY_AFTER));
            }
        }
    }

    #[tokio::test]
    async fn hmac_session_revoked_on_password_rotation_and_host_cookie_under_trusted_https() {
        let db = Db::open_in_memory();
        let cfg = HttpSecurityConfig::new(
            db.clone(),
            "admin",
            Some("secret-v1".to_string()),
            Some("prom-secret".to_string()),
        )
        .with_trusted_proxies(vec![TrustedProxy::parse("127.0.0.1").unwrap()]);

        let app = Router::new()
            .route("/api/auth/login", post(login_handler))
            .route("/api/auth/logout", post(logout_handler))
            .route("/api/audit", get(|| async { "audit" }))
            .with_state(cfg.clone())
            .layer(middleware::from_fn_with_state(
                cfg.clone(),
                security_middleware,
            ));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::new();
        let r_login = client
            .post(format!("http://{}/api/auth/login", addr))
            .header("X-Forwarded-Proto", "https")
            .header("X-Forwarded-For", "198.51.100.42")
            .json(&json!({ "username": "admin", "password": "secret-v1", "remember_me": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_login.status(), 200);
        let set_cookie = r_login
            .headers()
            .get(SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.starts_with("__Host-compagnon_session="));
        assert!(set_cookie.contains("Secure"));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        // Le jeton brut ne doit PAS exister en clair dans SQLite
        let raw_token = cookie_pair.split_once('=').unwrap().1;
        assert!(db
            .get_session_username(
                raw_token,
                cfg.cred_hash.as_deref().unwrap(),
                now_unix_secs()
            )
            .is_none());

        // Accès OK avec le même mot de passe
        let r_ok = client
            .get(format!("http://{}/api/audit", addr))
            .header("X-Forwarded-Proto", "https")
            .header(COOKIE, &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), 200);

        // Rotation du mot de passe -> l'ancien cookie est immédiatement invalide
        let cfg_v2 =
            HttpSecurityConfig::new(db.clone(), "admin", Some("secret-v2".to_string()), None);
        let mut hdrs = HeaderMap::new();
        hdrs.insert(COOKIE, HeaderValue::from_str(&cookie_pair).unwrap());
        assert!(cfg_v2.verify_session_cookie(&hdrs, true).is_none());
    }

    #[tokio::test]
    async fn rate_limiter_blocks_burst_and_origin_blocks_cross_site_post() {
        let db = Db::open_in_memory();
        let cfg = HttpSecurityConfig::new(db, "admin", None, None).with_rate_limits(10, 2);

        let app = Router::new()
            .route("/api/audit", get(|| async { "audit" }))
            .route("/api/mutes", post(|| async { "ok" }))
            .with_state(cfg.clone())
            .layer(middleware::from_fn_with_state(cfg, security_middleware));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::new();

        // Cross-origin POST -> 403
        let r_csrf = client
            .post(format!("http://{}/api/mutes", addr))
            .header("Origin", "https://evil.example")
            .send()
            .await
            .unwrap();
        assert_eq!(r_csrf.status(), 403);

        // Burst sur /api/audit (heavy limit = 2/min) -> 3e requête bloquée 429
        assert_eq!(
            client
                .get(format!("http://{}/api/audit", addr))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(format!("http://{}/api/audit", addr))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let r_lim = client
            .get(format!("http://{}/api/audit", addr))
            .send()
            .await
            .unwrap();
        assert_eq!(r_lim.status(), 429);
        assert!(r_lim.headers().contains_key(RETRY_AFTER));
    }
}
