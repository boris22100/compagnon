use axum::{
    extract::{Request, State},
    http::{
        header::{
            AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, REFERRER_POLICY,
            WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
        },
        HeaderName, HeaderValue, StatusCode,
    },
    middleware::Next,
    response::{IntoResponse, Response},
};

const CSP_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
const PERMISSIONS_POLICY_VALUE: &str = "camera=(), microphone=(), geolocation=()";

#[derive(Clone, Debug)]
pub struct HttpSecurityConfig {
    app_user: String,
    app_password: Option<String>,
    metrics_token: Option<String>,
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
        }
    }

    pub fn app_auth_enabled(&self) -> bool {
        self.app_password.is_some()
    }

    pub fn metrics_auth_enabled(&self) -> bool {
        self.metrics_token.is_some() || self.app_password.is_some()
    }

    fn verify_basic(&self, auth_header: Option<&str>) -> bool {
        let Some(ref expected_pass) = self.app_password else {
            return true;
        };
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
        ct_eq(user.as_bytes(), self.app_user.as_bytes())
            && ct_eq(pass.as_bytes(), expected_pass.as_bytes())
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

pub async fn security_middleware(
    State(cfg): State<HttpSecurityConfig>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let auth_header = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let no_store = path == "/metrics" || path.starts_with("/api/");

    // /api/health reste toujours accessible pour le HEALTHCHECK Docker et la supervision locale
    if path != "/api/health" {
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
            } else if cfg.app_password.is_some() && !cfg.verify_basic(auth_header.as_deref()) {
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
        } else if cfg.app_password.is_some() && !cfg.verify_basic(auth_header.as_deref()) {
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

    let mut resp = next.run(req).await;
    apply_security_headers(&mut resp, no_store);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{middleware, routing::get, Router};

    #[test]
    fn decodes_base64_and_compares_constant_time() {
        assert_eq!(decode_base64("YWRtaW46c2VjcmV0").unwrap(), b"admin:secret");
        assert_eq!(decode_base64("YQ==").unwrap(), b"a");
        assert_eq!(decode_base64("YWI=").unwrap(), b"ab");
        assert!(decode_base64("not-valid!").is_none());
        assert!(decode_base64("Y==A").is_none());

        assert!(ct_eq(b"secret-token", b"secret-token"));
        assert!(!ct_eq(b"secret-token", b"secret-tokeN"));
        assert!(!ct_eq(b"short", b"longer"));
    }

    #[test]
    fn verifies_basic_and_bearer_auth() {
        let cfg = HttpSecurityConfig::new(
            "admin",
            Some("secret".to_string()),
            Some("prom-token-123".to_string()),
        );
        assert!(cfg.verify_basic(Some("Basic YWRtaW46c2VjcmV0")));
        assert!(!cfg.verify_basic(Some("Basic YWRtaW46d3Jvbmc=")));
        assert!(!cfg.verify_basic(None));

        assert!(cfg.verify_bearer(Some("Bearer prom-token-123")));
        assert!(!cfg.verify_bearer(Some("Bearer wrong")));
        assert!(!cfg.verify_bearer(None));
    }

    #[tokio::test]
    async fn middleware_enforces_auth_and_sets_security_headers() {
        let cfg = HttpSecurityConfig::new(
            "admin",
            Some("secret".to_string()),
            Some("prom-secret".to_string()),
        );

        let app = Router::new()
            .route("/api/health", get(|| async { "ok" }))
            .route("/api/audit", get(|| async { "audit" }))
            .route("/metrics", get(|| async { "metrics" }))
            .layer(middleware::from_fn_with_state(cfg, security_middleware));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();

        // /api/health libre + en-têtes sécurité présents
        let r_health = client
            .get(format!("http://{}/api/health", addr))
            .send()
            .await
            .unwrap();
        assert_eq!(r_health.status(), 200);
        assert_eq!(r_health.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            r_health.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert!(r_health.headers().contains_key("content-security-policy"));

        // /api/audit protégé par Basic Auth
        let r_unauth = client
            .get(format!("http://{}/api/audit", addr))
            .send()
            .await
            .unwrap();
        assert_eq!(r_unauth.status(), 401);

        let r_auth = client
            .get(format!("http://{}/api/audit", addr))
            .header("Authorization", "Basic YWRtaW46c2VjcmV0")
            .send()
            .await
            .unwrap();
        assert_eq!(r_auth.status(), 200);
        assert_eq!(r_auth.headers().get("cache-control").unwrap(), "no-store");

        // /metrics protégé par Bearer token
        let r_m_unauth = client
            .get(format!("http://{}/metrics", addr))
            .send()
            .await
            .unwrap();
        assert_eq!(r_m_unauth.status(), 401);

        let r_m_ok = client
            .get(format!("http://{}/metrics", addr))
            .header("Authorization", "Bearer prom-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r_m_ok.status(), 200);
    }
}
