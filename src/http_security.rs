use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{
        header::{
            AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, COOKIE, REFERRER_POLICY,
            RETRY_AFTER, SET_COOKIE, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
        },
        HeaderMap, HeaderName, HeaderValue, StatusCode,
    },
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Mutex;
use tracing::warn;

const CSP_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
const PERMISSIONS_POLICY_VALUE: &str = "camera=(), microphone=(), geolocation=()";
const SESSION_COOKIE_NAME: &str = "compagnon_session";
const SESSION_TTL: Duration = Duration::from_secs(24 * 3600);
const MAX_SESSIONS: usize = 64;
const MAX_FAILED_ATTEMPTS: u32 = 5;
const LOCKOUT_WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_CRED_LEN: usize = 128;

#[derive(Debug, Clone)]
struct SessionEntry {
    username: String,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct AttemptRecord {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

#[derive(Clone, Debug)]
pub struct HttpSecurityConfig {
    app_user: String,
    app_password: Option<String>,
    metrics_token: Option<String>,
    sessions: Arc<Mutex<HashMap<String, SessionEntry>>>,
    attempts: Arc<Mutex<HashMap<String, AttemptRecord>>>,
}

#[derive(Debug, Deserialize)]
pub struct LoginPayload {
    pub username: String,
    pub password: String,
}

impl HttpSecurityConfig {
    pub fn from_env() -> Self {
        let env_opt = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };

        let app_user = env_opt("APP_AUTH_USER").unwrap_or_else(|| "admin".to_string());
        let app_password = env_opt("APP_AUTH_PASSWORD");
        let metrics_token = env_opt("METRICS_TOKEN");

        Self {
            app_user,
            app_password,
            metrics_token,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            attempts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[cfg(test)]
    pub fn new(
        app_user: impl Into<String>,
        app_password: Option<String>,
        metrics_token: Option<String>,
    ) -> Self {
        Self {
            app_user: app_user.into(),
            app_password,
            metrics_token,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            attempts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn app_auth_enabled(&self) -> bool {
        self.app_password.is_some()
    }

    pub fn metrics_auth_enabled(&self) -> bool {
        self.metrics_token.is_some() || self.app_password.is_some()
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
        let Some(decoded) = decode_base64(encoded.trim()) else {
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

    async fn verify_session_cookie(&self, headers: &HeaderMap) -> Option<String> {
        let token = extract_session_cookie(headers)?;
        let now = Instant::now();
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|_, v| v.expires_at > now);
        sessions.get(&token).map(|s| s.username.clone())
    }

    async fn create_session(&self, username: &str) -> Result<String, String> {
        let token = generate_session_token()?;
        let now = Instant::now();
        let mut sessions = self.sessions.lock().await;
        sessions.retain(|_, v| v.expires_at > now);
        if sessions.len() >= MAX_SESSIONS {
            if let Some(oldest_key) = sessions
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                sessions.remove(&oldest_key);
            }
        }
        sessions.insert(
            token.clone(),
            SessionEntry {
                username: username.to_string(),
                expires_at: now + SESSION_TTL,
            },
        );
        Ok(token)
    }

    async fn revoke_session(&self, headers: &HeaderMap) {
        if let Some(token) = extract_session_cookie(headers) {
            let mut sessions = self.sessions.lock().await;
            sessions.remove(&token);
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
}

fn generate_session_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    let mut f = File::open("/dev/urandom")
        .map_err(|e| format!("Impossible d'ouvrir /dev/urandom : {}", e))?;
    f.read_exact(&mut bytes)
        .map_err(|e| format!("Échec lecture aléa cryptographique : {}", e))?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{:02x}", b);
    }
    Ok(hex)
}

fn validate_cred_input(val: &str) -> bool {
    !val.is_empty() && val.len() <= MAX_CRED_LEN && !val.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn extract_client_ip(headers: &HeaderMap, peer: SocketAddr) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next().map(str::trim) {
            if !first.is_empty() && first.len() <= 64 {
                return first.to_string();
            }
        }
    }
    if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let trimmed = xri.trim();
        if !trimmed.is_empty() && trimmed.len() <= 64 {
            return trimmed.to_string();
        }
    }
    peer.ip().to_string()
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{}=", SESSION_COOKIE_NAME)) {
            if val.len() == 64 && val.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn is_https_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("https"))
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

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }

    let num_chunks = bytes.len() / 4;
    let mut out = Vec::with_capacity(num_chunks * 3);

    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == num_chunks;
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return None;
            }
        } else {
            let c = b64_val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] == b'=' {
                if !is_last {
                    return None;
                }
            } else {
                let d = b64_val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }

    Some(out)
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

    if let Some(user) = cfg.verify_session_cookie(&headers).await {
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

    let ip = extract_client_ip(&headers, peer);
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
    let token = match cfg.create_session(username).await {
        Ok(t) => t,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err })),
            )
                .into_response();
        }
    };

    let secure_attr = if is_https_request(&headers) {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{}",
        SESSION_COOKIE_NAME,
        token,
        SESSION_TTL.as_secs(),
        secure_attr
    );

    let mut resp = (
        StatusCode::OK,
        Json(json!({ "ok": true, "username": username })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(SET_COOKIE, val);
    }
    resp
}

pub async fn logout_handler(State(cfg): State<HttpSecurityConfig>, headers: HeaderMap) -> Response {
    cfg.revoke_session(&headers).await;
    let secure_attr = if is_https_request(&headers) {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{}",
        SESSION_COOKIE_NAME, secure_attr
    );
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(SET_COOKIE, val);
    }
    resp
}

pub async fn security_middleware(
    State(cfg): State<HttpSecurityConfig>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();
    let auth_header = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let no_store = path == "/metrics" || path.starts_with("/api/");

    let is_exempt =
        path == "/api/health" || path.starts_with("/api/auth/") || is_public_frontend_path(&path);

    if !is_exempt {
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
                let has_session = cfg.verify_session_cookie(&headers).await.is_some();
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
            let has_session = cfg.verify_session_cookie(&headers).await.is_some();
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        middleware,
        routing::{get, post},
        Router,
    };

    #[test]
    fn validates_inputs_and_rejects_control_chars() {
        assert!(validate_cred_input("admin"));
        assert!(!validate_cred_input(""));
        assert!(!validate_cred_input("admin\0root"));
        assert!(!validate_cred_input("admin\r\nSet-Cookie: x=1"));
        assert!(!validate_cred_input(&"a".repeat(MAX_CRED_LEN + 1)));
    }

    #[tokio::test]
    async fn session_login_bruteforce_and_logout_work() {
        let cfg = HttpSecurityConfig::new(
            "admin",
            Some("secret".to_string()),
            Some("prom-secret".to_string()),
        );

        let app = Router::new()
            .route("/api/health", get(|| async { "ok" }))
            .route("/api/auth/status", get(auth_status_handler))
            .route("/api/auth/login", post(login_handler))
            .route("/api/auth/logout", post(logout_handler))
            .route("/api/audit", get(|| async { "audit" }))
            .route("/metrics", get(|| async { "metrics" }))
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

        // /api/audit bloqué sans session
        let r_unauth = client
            .get(format!("http://{}/api/audit", addr))
            .send()
            .await
            .unwrap();
        assert_eq!(r_unauth.status(), 401);

        // Login valide -> cookie HttpOnly + accès /api/audit
        let r_login = client
            .post(format!("http://{}/api/auth/login", addr))
            .header("X-Forwarded-For", "10.0.0.10")
            .json(&json!({ "username": "admin", "password": "secret" }))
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
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        let r_ok = client
            .get(format!("http://{}/api/audit", addr))
            .header(COOKIE, &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(r_ok.status(), 200);

        // Logout révoque la session
        let r_out = client
            .post(format!("http://{}/api/auth/logout", addr))
            .header(COOKIE, &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(r_out.status(), 200);

        let r_after = client
            .get(format!("http://{}/api/audit", addr))
            .header(COOKIE, &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(r_after.status(), 401);

        // Anti brute-force : 5 échecs sur une IP -> HTTP 429
        for i in 1..=5 {
            let r_bad = client
                .post(format!("http://{}/api/auth/login", addr))
                .header("X-Forwarded-For", "10.0.0.99")
                .json(&json!({ "username": "admin", "password": "wrong" }))
                .send()
                .await
                .unwrap();
            if i < 5 {
                assert_eq!(r_bad.status(), 401);
            } else {
                assert_eq!(r_bad.status(), 429);
                assert!(r_bad.headers().contains_key(RETRY_AFTER));
            }
        }
    }
}
