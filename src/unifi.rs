use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use reqwest::header::{HeaderMap, RETRY_AFTER, SET_COOKIE};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::security::{
    parse_port_forwards, parse_upnp_setting, PortForwardInfo, SecurityTelemetry,
};

const MAX_SNAPSHOT_CACHE_ENTRIES: usize = 32;

#[derive(Clone)]
pub struct ClassicSession {
    pub cookie_header: String,
    pub csrf_token: Option<String>,
    pub is_unifi_os: bool,
}

#[derive(Debug, Clone)]
struct ClassicSite {
    name: String,
    desc: String,
}

#[derive(Default)]
struct ClassicAuthState {
    session: Option<ClassicSession>,
    sites_cache: Option<Vec<ClassicSite>>,
    cooldown_until: Option<Instant>,
}

#[derive(Clone)]
pub struct UnifiClient {
    http: reqwest::Client,
    base_url: Option<String>,
    api_key: Option<String>,
    preferred_site_id: Option<String>,
    insecure_tls: bool,
    ca_certs_der: Vec<Vec<u8>>,
    mock_mode: bool,
    classic_user: Option<String>,
    classic_password: Option<String>,
    classic_site_override: Option<String>,
    classic_auth: Arc<Mutex<ClassicAuthState>>,
    snapshot_cache: Arc<Mutex<HashMap<String, (Instant, SiteSnapshot)>>>,
    snapshot_cache_ttl: Duration,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteInfo {
    pub id: String,
    pub internal_ref: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EndpointsStatus {
    pub info: bool,
    pub devices: bool,
    pub clients: bool,
    pub networks: bool,
    pub wifi: bool,
    pub classic_radio: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub model: String,
    pub mac: String,
    pub ip: String,
    pub state: String,
    pub is_ap: bool,
    pub firmware_version: Option<String>,
    pub firmware_updatable: Option<bool>,
    pub cpu_pct: Option<f64>,
    pub memory_pct: Option<f64>,
    pub tx_retries_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkInfo {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub vlan_id: Option<u64>,
    pub is_default: bool,
    pub internet_access_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WifiInfo {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub wifi_type: String,
    pub security_type: String,
    pub client_isolation: Option<bool>,
    pub hide_name: Option<bool>,
    pub frequencies_ghz: Vec<String>,
    pub band_steering: Option<bool>,
    pub bss_transition: Option<bool>,
    pub mlo_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientInfo {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub mac: String,
    pub connection_type: String,
    pub signal_dbm: Option<i32>,
    pub essid: Option<String>,
    pub band: Option<String>,
    pub ap_mac: Option<String>,
    pub satisfaction: Option<u32>,
    pub oui: Option<String>,
    pub network: Option<String>,
}

#[derive(Debug, Clone)]
struct StaRadioMeta {
    signal_dbm: Option<i32>,
    essid: Option<String>,
    band: Option<String>,
    ap_mac: Option<String>,
    satisfaction: Option<u32>,
    oui: Option<String>,
    network: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RadioInfo {
    pub device_name: String,
    pub device_mac: String,
    pub band: String,
    pub channel: Option<u32>,
    pub channel_config: String,
    pub width_mhz: Option<u32>,
    pub tx_power_mode: String,
    pub tx_power_dbm: Option<i32>,
    pub channel_util_pct: Option<f64>,
    pub tx_retries_pct: Option<f64>,
    pub num_clients: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StickyClient {
    pub name: String,
    pub mac: String,
    pub essid: String,
    pub band: String,
    pub channel: Option<u32>,
    pub signal_dbm: i32,
    pub ap_mac: String,
    pub satisfaction: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NeighborAp {
    pub essid: String,
    pub bssid: String,
    pub channel: u32,
    pub band: String,
    pub signal_dbm: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ClassicTelemetry {
    pub enabled: bool,
    pub connected: bool,
    pub error: Option<String>,
    pub radios: Vec<RadioInfo>,
    pub wireless_clients_count: usize,
    pub avg_signal_dbm: Option<f64>,
    pub avg_channel_util_pct: Option<f64>,
    pub sticky_clients: Vec<StickyClient>,
    pub neighbor_aps: Vec<NeighborAp>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteSnapshot {
    pub application_version: Option<String>,
    pub site_id: String,
    pub site_internal_ref: String,
    pub site_name: String,
    pub mock: bool,
    pub endpoints_status: EndpointsStatus,
    pub devices: Vec<DeviceInfo>,
    pub networks: Vec<NetworkInfo>,
    pub wifis: Vec<WifiInfo>,
    pub clients: Vec<ClientInfo>,
    pub classic: ClassicTelemetry,
    pub security: SecurityTelemetry,
}

fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = vec![err.to_string()];
    let mut current = err.source();
    while let Some(cause) = current {
        let msg = cause.to_string();
        if parts.last().map(String::as_str) != Some(msg.as_str()) {
            parts.push(msg);
        }
        current = cause.source();
    }
    parts.join(" | cause: ")
}

pub fn parse_pem_certificates(pem: &str) -> Vec<Vec<u8>> {
    let mut certs = Vec::new();
    let mut in_block = false;
    let mut b64 = String::new();

    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" && in_block {
            in_block = false;
            if let Ok(der) = BASE64_STD.decode(b64.as_bytes()) {
                if !der.is_empty() {
                    certs.push(der);
                }
            }
            b64.clear();
        } else if in_block {
            b64.push_str(trimmed);
        }
    }
    certs
}

impl UnifiClient {
    pub fn from_env() -> Self {
        let env_opt = |key: &str| {
            std::env::var(key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };

        let insecure_tls = std::env::var("UNIFI_INSECURE_TLS")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

        let mock_mode = std::env::var("UNIFI_MOCK")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

        let mut ca_certs_der = Vec::new();
        if let Some(ca_path) = env_opt("UNIFI_CA_CERT") {
            match std::fs::read_to_string(&ca_path) {
                Ok(pem) => {
                    let parsed = parse_pem_certificates(&pem);
                    if parsed.is_empty() {
                        warn!(
                            "UNIFI_CA_CERT='{}' ne contient aucun bloc PEM CERTIFICATE valide",
                            ca_path
                        );
                    } else {
                        info!(
                            "CA locale UniFi chargée depuis '{}' ({} certificat(s))",
                            ca_path,
                            parsed.len()
                        );
                        ca_certs_der = parsed;
                    }
                }
                Err(err) => {
                    warn!("Impossible de lire UNIFI_CA_CERT='{}' : {}", ca_path, err);
                }
            }
        }

        if insecure_tls {
            warn!(
                "SÉCURITÉ : UNIFI_INSECURE_TLS=true désactive la vérification des certificats TLS UniFi (CWE-295). Préfère UNIFI_CA_CERT avec une CA locale."
            );
        }

        let mut builder = reqwest::Client::builder()
            .danger_accept_invalid_certs(insecure_tls)
            .timeout(Duration::from_secs(12));

        for der in &ca_certs_der {
            match reqwest::Certificate::from_der(der) {
                Ok(cert) => builder = builder.add_root_certificate(cert),
                Err(err) => warn!("Certificat DER ignoré dans UNIFI_CA_CERT : {}", err),
            }
        }

        let http = builder
            .build()
            .expect("Échec d'initialisation du client HTTP");

        let base_url = env_opt("UNIFI_URL").map(|s| s.trim_end_matches('/').to_string());
        let api_key = env_opt("UNIFI_API_KEY");
        let preferred_site_id = env_opt("UNIFI_SITE_ID");
        let classic_user = env_opt("UNIFI_CLASSIC_USER");
        let classic_password = env_opt("UNIFI_CLASSIC_PASSWORD");
        let classic_site_override = env_opt("UNIFI_CLASSIC_SITE");

        let cache_secs: u64 = std::env::var("SNAPSHOT_CACHE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .map(|v: u64| v.min(300))
            .unwrap_or(15);

        Self {
            http,
            base_url,
            api_key,
            preferred_site_id,
            insecure_tls,
            ca_certs_der,
            mock_mode,
            classic_user,
            classic_password,
            classic_site_override,
            classic_auth: Arc::new(Mutex::new(ClassicAuthState::default())),
            snapshot_cache: Arc::new(Mutex::new(HashMap::new())),
            snapshot_cache_ttl: Duration::from_secs(cache_secs),
        }
    }

    pub fn is_mock(&self) -> bool {
        self.mock_mode
    }

    pub fn is_configured(&self) -> bool {
        self.mock_mode || (self.base_url.is_some() && self.api_key.is_some())
    }

    pub fn is_classic_configured(&self) -> bool {
        self.mock_mode
            || (self.base_url.is_some()
                && self.classic_user.is_some()
                && self.classic_password.is_some())
    }

    pub fn base_url(&self) -> Option<&str> {
        self.base_url.as_deref()
    }

    pub fn insecure_tls(&self) -> bool {
        self.insecure_tls
    }

    pub fn ca_certs_der(&self) -> &[Vec<u8>] {
        &self.ca_certs_der
    }

    async fn get_v1(&self, path: &str) -> Result<(u16, Value), String> {
        let (Some(url), Some(api_key)) = (&self.base_url, &self.api_key) else {
            return Err("UNIFI_URL ou UNIFI_API_KEY non configuré".to_string());
        };

        let endpoint = format!("{}/proxy/network/integration/v1/{}", url, path);
        let resp = self
            .http
            .get(&endpoint)
            .header("X-API-KEY", api_key)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| format_error_chain(&e))?;

        let status = resp.status().as_u16();
        let body: Value = resp
            .json()
            .await
            .unwrap_or_else(|_| json!({ "raw": "Réponse non-JSON" }));

        Ok((status, body))
    }

    pub async fn test_sites(&self) -> Result<(u16, Value), String> {
        if self.mock_mode {
            let sites = mock_sites();
            let data: Vec<Value> = sites
                .iter()
                .map(|s| {
                    json!({
                        "id": s.id,
                        "internalReference": s.internal_ref,
                        "name": s.name
                    })
                })
                .collect();
            return Ok((
                200,
                json!({
                    "count": data.len(),
                    "totalCount": data.len(),
                    "data": data,
                    "mock": true
                }),
            ));
        }
        self.get_v1("sites").await
    }

    pub async fn list_sites(&self) -> Result<Vec<SiteInfo>, String> {
        if self.mock_mode {
            return Ok(mock_sites());
        }
        let (status, body) = self.get_v1("sites").await?;
        if !(200..300).contains(&status) {
            return Err(format!("Échec lecture /sites (HTTP {})", status));
        }
        let sites = body
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| "Format /sites inattendu".to_string())?;

        Ok(sites
            .iter()
            .filter_map(|s| {
                let id = s.get("id").and_then(Value::as_str)?.to_string();
                let internal_ref = s
                    .get("internalReference")
                    .and_then(Value::as_str)
                    .unwrap_or("default")
                    .to_string();
                let name = s
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("Default")
                    .to_string();
                Some(SiteInfo {
                    id,
                    internal_ref,
                    name,
                })
            })
            .collect())
    }

    async fn fetch_list(&self, path: &str) -> (bool, Vec<Value>) {
        match self.get_v1(path).await {
            Ok((status, body)) if (200..300).contains(&status) => {
                let items = body
                    .get("data")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                (true, items)
            }
            Ok((status, _)) => {
                warn!("Endpoint UniFi '{}' a répondu HTTP {}", path, status);
                (false, Vec::new())
            }
            Err(err) => {
                warn!("Erreur endpoint UniFi '{}': {}", path, err);
                (false, Vec::new())
            }
        }
    }

    async fn classic_login(&self) -> Result<ClassicSession, (String, Option<u64>)> {
        let (Some(url), Some(user), Some(pass)) =
            (&self.base_url, &self.classic_user, &self.classic_password)
        else {
            return Err(("Identifiants Classic API non configurés".to_string(), None));
        };

        let payload = json!({
            "username": user,
            "password": pass,
            "rememberMe": false
        });

        let unifi_os_url = format!("{}/api/auth/login", url);
        let resp = self
            .http
            .post(&unifi_os_url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| {
                (
                    format!("Échec connexion Classic API : {}", format_error_chain(&e)),
                    None,
                )
            })?;

        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            let cookie = extract_cookie_header(resp.headers()).ok_or_else(|| {
                (
                    "Cookie de session absent de /api/auth/login".to_string(),
                    None,
                )
            })?;
            let csrf_token = extract_csrf_token(resp.headers());
            info!("Session Classic API (UniFi OS, lecture seule) établie");
            return Ok(ClassicSession {
                cookie_header: cookie,
                csrf_token,
                is_unifi_os: true,
            });
        }

        if status == 429 {
            let wait = parse_retry_after(resp.headers());
            return Err((
                format!(
                    "Authentification Classic API refusée (HTTP 429, pause {}s)",
                    wait
                ),
                Some(wait),
            ));
        }

        if status == 404 {
            let legacy_url = format!("{}/api/login", url);
            let resp2 = self
                .http
                .post(&legacy_url)
                .json(&payload)
                .send()
                .await
                .map_err(|e| {
                    (
                        format!(
                            "Échec connexion Classic API legacy : {}",
                            format_error_chain(&e)
                        ),
                        None,
                    )
                })?;
            let status2 = resp2.status().as_u16();
            if (200..300).contains(&status2) {
                let cookie = extract_cookie_header(resp2.headers())
                    .ok_or_else(|| ("Cookie de session absent de /api/login".to_string(), None))?;
                let csrf_token = extract_csrf_token(resp2.headers());
                info!("Session Classic API (standalone, lecture seule) établie");
                return Ok(ClassicSession {
                    cookie_header: cookie,
                    csrf_token,
                    is_unifi_os: false,
                });
            }
            if status2 == 429 {
                let wait = parse_retry_after(resp2.headers());
                return Err((
                    format!(
                        "Authentification Classic API legacy refusée (HTTP 429, pause {}s)",
                        wait
                    ),
                    Some(wait),
                ));
            }
            return Err((
                format!("Authentification Classic API refusée (HTTP {})", status2),
                None,
            ));
        }

        Err((
            format!("Authentification Classic API refusée (HTTP {})", status),
            None,
        ))
    }

    pub async fn get_classic_session(
        &self,
        failed_cookie: Option<&str>,
    ) -> Result<ClassicSession, String> {
        let mut state = self.classic_auth.lock().await;
        let now = Instant::now();
        if let Some(until) = state.cooldown_until {
            if until > now {
                let rem = until.duration_since(now).as_secs().max(1);
                return Err(format!(
                    "Classic API en pause après HTTP 429 ({}s restantes)",
                    rem
                ));
            }
            state.cooldown_until = None;
        }

        if let Some(ref existing) = state.session {
            match failed_cookie {
                None => return Ok(existing.clone()),
                Some(bad) if existing.cookie_header != bad => return Ok(existing.clone()),
                Some(_) => {}
            }
        }

        match self.classic_login().await {
            Ok(session) => {
                state.session = Some(session.clone());
                state.sites_cache = None;
                state.cooldown_until = None;
                Ok(session)
            }
            Err((err, retry_after)) => {
                if let Some(secs) = retry_after {
                    state.cooldown_until = Some(Instant::now() + Duration::from_secs(secs));
                    state.session = None;
                    state.sites_cache = None;
                }
                Err(err)
            }
        }
    }

    pub async fn invalidate_classic_session(&self, bad_cookie: &str) {
        let mut state = self.classic_auth.lock().await;
        if state
            .session
            .as_ref()
            .is_some_and(|s| s.cookie_header == bad_cookie)
        {
            state.session = None;
            state.sites_cache = None;
        }
    }

    async fn classic_get_url(
        &self,
        session: &ClassicSession,
        api_path: &str,
    ) -> Result<Vec<Value>, (u16, String)> {
        let url = self
            .base_url
            .as_deref()
            .ok_or_else(|| (0, "UNIFI_URL manquant".to_string()))?;
        let endpoint = if session.is_unifi_os {
            format!("{}/proxy/network/api/{}", url, api_path)
        } else {
            format!("{}/api/{}", url, api_path)
        };

        let mut req = self
            .http
            .get(&endpoint)
            .header("Cookie", &session.cookie_header)
            .header("Accept", "application/json");
        if let Some(ref csrf) = session.csrf_token {
            req = req.header("X-CSRF-Token", csrf);
        }

        let resp = req.send().await.map_err(|e| (0, format_error_chain(&e)))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let body_txt = resp.text().await.unwrap_or_default();
            let clean: String = body_txt
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(200)
                .collect();
            let msg = if clean.is_empty() {
                format!("Classic API '{}' -> HTTP {}", api_path, status)
            } else {
                format!("Classic API '{}' -> HTTP {}: {}", api_path, status, clean)
            };
            return Err((status, msg));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| (status, format!("JSON invalide sur '{}': {}", api_path, e)))?;
        let items = body
            .get("data")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(items)
    }

    pub async fn resolve_classic_site(
        &self,
        v1_internal_ref: &str,
        v1_site_name: &str,
    ) -> Result<String, String> {
        let _ = self.get_classic_session(None).await?;

        let cached = {
            let state = self.classic_auth.lock().await;
            state.sites_cache.clone()
        };

        let sites = if let Some(list) = cached {
            list
        } else {
            let mut failed_cookie: Option<String> = None;
            let mut loaded: Option<Vec<ClassicSite>> = None;
            for attempt in 0..2 {
                let session = self.get_classic_session(failed_cookie.as_deref()).await?;
                match self.classic_get_url(&session, "self/sites").await {
                    Ok(raw) => {
                        let parsed = parse_classic_sites(&raw);
                        if !parsed.is_empty() {
                            let mut state = self.classic_auth.lock().await;
                            state.sites_cache = Some(parsed.clone());
                            loaded = Some(parsed);
                        }
                        break;
                    }
                    Err((status, msg)) => {
                        let is_site_or_perm =
                            msg.contains("NoSiteContext") || msg.contains("NoPermission");
                        if status == 401 && !is_site_or_perm && attempt == 0 {
                            failed_cookie = Some(session.cookie_header);
                            continue;
                        }
                        warn!(
                            "Lecture Classic self/sites impossible ({}), repli sur le slug configuré",
                            msg
                        );
                        break;
                    }
                }
            }
            loaded.unwrap_or_default()
        };

        if sites.is_empty() {
            return Ok(self
                .classic_site_override
                .as_deref()
                .unwrap_or(v1_internal_ref)
                .to_string());
        }

        let (slug, used_fallback) = select_classic_site_slug(
            &sites,
            self.classic_site_override.as_deref(),
            v1_internal_ref,
            v1_site_name,
        )?;
        if used_fallback {
            warn!(
                "Slug Classic demandé ('{}' / '{}') introuvable dans /self/sites ; utilisation de l'unique site retourné : '{}'",
                self.classic_site_override.as_deref().unwrap_or(v1_internal_ref),
                v1_site_name,
                slug
            );
        }
        Ok(slug)
    }

    async fn classic_get_data(&self, site_ref: &str, resource: &str) -> Result<Vec<Value>, String> {
        let mut failed_cookie: Option<String> = None;
        let api_path = format!("s/{}/{}", site_ref, resource);

        for attempt in 0..2 {
            let session = self.get_classic_session(failed_cookie.as_deref()).await?;
            match self.classic_get_url(&session, &api_path).await {
                Ok(items) => return Ok(items),
                Err((status, msg)) => {
                    let is_site_or_perm =
                        msg.contains("NoSiteContext") || msg.contains("NoPermission");
                    if status == 401 && !is_site_or_perm && attempt == 0 {
                        failed_cookie = Some(session.cookie_header);
                        continue;
                    }
                    return Err(msg);
                }
            }
        }

        Err(format!("Session Classic API expirée sur '{}'", resource))
    }

    async fn fetch_classic_telemetry(
        &self,
        site_internal_ref: &str,
        site_name: &str,
    ) -> (
        ClassicTelemetry,
        HashMap<String, StaRadioMeta>,
        SecurityTelemetry,
    ) {
        if self.mock_mode || !self.is_classic_configured() {
            return (
                ClassicTelemetry::default(),
                HashMap::new(),
                SecurityTelemetry::default(),
            );
        }

        let site_ref = match self
            .resolve_classic_site(site_internal_ref, site_name)
            .await
        {
            Ok(slug) => slug,
            Err(err) => {
                warn!("Classic API indisponible : {}", err);
                return (
                    ClassicTelemetry {
                        enabled: true,
                        connected: false,
                        error: Some(err),
                        ..ClassicTelemetry::default()
                    },
                    HashMap::new(),
                    SecurityTelemetry::default(),
                );
            }
        };

        let (dev_res, sta_res, rogue_res, setting_res, pf_res) = tokio::join!(
            self.classic_get_data(&site_ref, "stat/device"),
            self.classic_get_data(&site_ref, "stat/sta"),
            self.classic_get_data(&site_ref, "stat/rogueap"),
            self.classic_get_data(&site_ref, "rest/setting"),
            self.classic_get_data(&site_ref, "rest/portforward"),
        );

        let raw_devs = match dev_res {
            Ok(v) => v,
            Err(err) => {
                warn!(
                    "Classic stat/device en erreur (slug='{}') : {}",
                    site_ref, err
                );
                return (
                    ClassicTelemetry {
                        enabled: true,
                        connected: false,
                        error: Some(err),
                        ..ClassicTelemetry::default()
                    },
                    HashMap::new(),
                    SecurityTelemetry::default(),
                );
            }
        };

        let raw_stas = match sta_res {
            Ok(v) => v,
            Err(err) => {
                warn!("Classic stat/sta en erreur : {}", err);
                Vec::new()
            }
        };
        let raw_rogues = match rogue_res {
            Ok(v) => v,
            Err(err) => {
                warn!("Classic stat/rogueap en erreur : {}", err);
                Vec::new()
            }
        };
        let raw_settings = match setting_res {
            Ok(v) => v,
            Err(err) => {
                warn!("Classic rest/setting en erreur : {}", err);
                Vec::new()
            }
        };
        let raw_pfs = match pf_res {
            Ok(v) => v,
            Err(err) => {
                warn!("Classic rest/portforward en erreur : {}", err);
                Vec::new()
            }
        };

        let radios = parse_classic_radios(&raw_devs);
        let (wireless_clients_count, avg_signal_dbm, sticky_clients, sta_map) =
            parse_classic_stas(&raw_stas);
        let neighbor_aps = parse_classic_rogues(&raw_rogues);

        let util_vals: Vec<f64> = radios.iter().filter_map(|r| r.channel_util_pct).collect();
        let avg_channel_util_pct = if util_vals.is_empty() {
            None
        } else {
            Some((util_vals.iter().sum::<f64>() / util_vals.len() as f64 * 10.0).round() / 10.0)
        };

        let security = SecurityTelemetry {
            upnp_enabled: parse_upnp_setting(&raw_settings),
            port_forwards: parse_port_forwards(&raw_pfs),
        };

        (
            ClassicTelemetry {
                enabled: true,
                connected: true,
                error: None,
                radios,
                wireless_clients_count,
                avg_signal_dbm,
                avg_channel_util_pct,
                sticky_clients,
                neighbor_aps,
            },
            sta_map,
            security,
        )
    }

    pub async fn fetch_snapshot(
        &self,
        site_override: Option<&str>,
    ) -> Result<SiteSnapshot, String> {
        self.fetch_snapshot_cached(site_override, false)
            .await
            .map(|(snap, _)| snap)
    }

    pub async fn fetch_snapshot_cached(
        &self,
        site_override: Option<&str>,
        bypass_cache: bool,
    ) -> Result<(SiteSnapshot, bool), String> {
        let cache_key = site_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("__default__")
            .to_ascii_lowercase();

        if !bypass_cache && !self.snapshot_cache_ttl.is_zero() {
            let now = Instant::now();
            let mut cache = self.snapshot_cache.lock().await;
            cache.retain(|_, (ts, _)| now.duration_since(*ts) < self.snapshot_cache_ttl);
            if let Some((_, snap)) = cache.get(&cache_key) {
                return Ok((snap.clone(), true));
            }
        }

        let snap = self.fetch_snapshot_live(site_override).await?;

        if !self.snapshot_cache_ttl.is_zero() {
            let now = Instant::now();
            let mut cache = self.snapshot_cache.lock().await;
            cache.retain(|_, (ts, _)| now.duration_since(*ts) < self.snapshot_cache_ttl);
            if cache.len() >= MAX_SNAPSHOT_CACHE_ENTRIES && !cache.contains_key(&cache_key) {
                if let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    cache.remove(&oldest);
                }
            }
            cache.insert(cache_key, (now, snap.clone()));
        }

        Ok((snap, false))
    }

    async fn fetch_snapshot_live(
        &self,
        site_override: Option<&str>,
    ) -> Result<SiteSnapshot, String> {
        if self.mock_mode {
            return Ok(build_mock_snapshot(site_override));
        }

        let sites = self.list_sites().await?;
        let wanted = site_override
            .filter(|s| !s.trim().is_empty())
            .or(self.preferred_site_id.as_deref());

        let chosen_site = if let Some(target) = wanted {
            sites.iter().find(|s| {
                s.id == target
                    || s.internal_ref.eq_ignore_ascii_case(target)
                    || s.name.eq_ignore_ascii_case(target)
            })
        } else {
            sites.first()
        }
        .or_else(|| sites.first())
        .ok_or_else(|| "Aucun site UniFi trouvé".to_string())?;

        let site_id = chosen_site.id.clone();
        let site_internal_ref = chosen_site.internal_ref.clone();
        let site_name = chosen_site.name.clone();

        let devices_path = format!("sites/{}/devices?limit=200", site_id);
        let clients_path = format!("sites/{}/clients?limit=200", site_id);
        let networks_path = format!("sites/{}/networks?limit=200", site_id);
        let wifi_path = format!("sites/{}/wifi/broadcasts?limit=200", site_id);

        let (info_res, dev_res, cli_res, net_res, wifi_res, (classic, sta_map, security)) = tokio::join!(
            self.get_v1("info"),
            self.fetch_list(&devices_path),
            self.fetch_list(&clients_path),
            self.fetch_list(&networks_path),
            self.fetch_list(&wifi_path),
            self.fetch_classic_telemetry(&site_internal_ref, &site_name),
        );

        let (info_ok, application_version) = match info_res {
            Ok((status, body)) if (200..300).contains(&status) => (
                true,
                body.get("applicationVersion")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
            ),
            _ => (false, None),
        };

        let (devices_ok, raw_devices) = dev_res;
        let (clients_ok, raw_clients) = cli_res;
        let (networks_ok, raw_networks) = net_res;
        let (wifi_ok, raw_wifis) = wifi_res;

        let mut devices = Vec::with_capacity(raw_devices.len());
        for (idx, raw) in raw_devices.iter().enumerate() {
            let mut dev = parse_device(raw);
            if idx < 20 && !dev.id.is_empty() {
                let stats_path = format!("sites/{}/devices/{}/statistics/latest", site_id, dev.id);
                if let Ok((status, stats)) = self.get_v1(&stats_path).await {
                    if (200..300).contains(&status) {
                        enrich_device_stats(&mut dev, &stats);
                    }
                }
            }
            devices.push(dev);
        }

        let networks = raw_networks.iter().map(parse_network).collect();

        let mut wifis = Vec::with_capacity(raw_wifis.len());
        for (idx, raw) in raw_wifis.iter().enumerate() {
            let mut wifi = parse_wifi(raw);
            if idx < 15 && !wifi.id.is_empty() {
                let detail_path = format!("sites/{}/wifi/broadcasts/{}", site_id, wifi.id);
                if let Ok((status, detail)) = self.get_v1(&detail_path).await {
                    if (200..300).contains(&status) {
                        wifi = parse_wifi(&detail);
                    }
                }
            }
            wifis.push(wifi);
        }

        let clients = raw_clients
            .iter()
            .map(|raw| {
                let mut c = parse_client(raw);
                let norm = normalize_mac(&c.mac);
                let matched = (!norm.is_empty())
                    .then(|| sta_map.get(&norm))
                    .flatten()
                    .or_else(|| {
                        (!c.ip.is_empty())
                            .then(|| sta_map.get(&format!("ip:{}", c.ip)))
                            .flatten()
                    });
                if let Some(meta) = matched {
                    c.signal_dbm = meta.signal_dbm;
                    c.essid = meta.essid.clone();
                    c.band = meta.band.clone();
                    c.ap_mac = meta.ap_mac.clone();
                    c.satisfaction = meta.satisfaction;
                    c.oui = meta.oui.clone();
                    c.network = meta.network.clone();
                }
                c
            })
            .collect();

        Ok(SiteSnapshot {
            application_version,
            site_id,
            site_internal_ref,
            site_name,
            mock: false,
            endpoints_status: EndpointsStatus {
                info: info_ok,
                devices: devices_ok,
                clients: clients_ok,
                networks: networks_ok,
                wifi: wifi_ok,
                classic_radio: classic.connected,
            },
            devices,
            networks,
            wifis,
            clients,
            classic,
            security,
        })
    }
}

fn parse_classic_sites(items: &[Value]) -> Vec<ClassicSite> {
    items
        .iter()
        .filter_map(|s| {
            let name = str_field(s, &["name"])?;
            let desc = str_field(s, &["desc"]).unwrap_or_else(|| name.clone());
            Some(ClassicSite { name, desc })
        })
        .collect()
}

fn find_classic_site<'a>(sites: &'a [ClassicSite], target: &str) -> Option<&'a str> {
    sites
        .iter()
        .find(|s| s.name == target)
        .or_else(|| sites.iter().find(|s| s.name.eq_ignore_ascii_case(target)))
        .or_else(|| sites.iter().find(|s| s.desc.eq_ignore_ascii_case(target)))
        .map(|s| s.name.as_str())
}

fn select_classic_site_slug(
    sites: &[ClassicSite],
    override_ref: Option<&str>,
    v1_internal_ref: &str,
    v1_site_name: &str,
) -> Result<(String, bool), String> {
    if let Some(ov) = override_ref.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(name) = find_classic_site(sites, ov) {
            return Ok((name.to_string(), false));
        }
    }
    if !v1_internal_ref.trim().is_empty() {
        if let Some(name) = find_classic_site(sites, v1_internal_ref.trim()) {
            return Ok((name.to_string(), false));
        }
    }
    if !v1_site_name.trim().is_empty() {
        if let Some(name) = find_classic_site(sites, v1_site_name.trim()) {
            return Ok((name.to_string(), false));
        }
    }
    if sites.len() == 1 {
        return Ok((sites[0].name.clone(), true));
    }
    let available: Vec<String> = sites
        .iter()
        .map(|s| format!("{} ({})", s.name, s.desc))
        .collect();
    Err(format!(
        "Site Classic introuvable (sites disponibles : {})",
        available.join(", ")
    ))
}

fn parse_retry_after(headers: &HeaderMap) -> u64 {
    headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|secs| secs.clamp(30, 900))
        .unwrap_or(120)
}

fn mock_sites() -> Vec<SiteInfo> {
    vec![
        SiteInfo {
            id: "mock-site-home".to_string(),
            internal_ref: "default".to_string(),
            name: "Maison (Démo)".to_string(),
        },
        SiteInfo {
            id: "mock-site-studio".to_string(),
            internal_ref: "studio".to_string(),
            name: "Atelier (Démo)".to_string(),
        },
    ]
}

fn build_mock_snapshot(site_override: Option<&str>) -> SiteSnapshot {
    let is_studio = site_override.is_some_and(|s| {
        s.eq_ignore_ascii_case("mock-site-studio")
            || s.eq_ignore_ascii_case("studio")
            || s.eq_ignore_ascii_case("Atelier (Démo)")
    });

    if is_studio {
        return SiteSnapshot {
            application_version: Some("10.6.111-mock".to_string()),
            site_id: "mock-site-studio".to_string(),
            site_internal_ref: "studio".to_string(),
            site_name: "Atelier (Démo)".to_string(),
            mock: true,
            endpoints_status: EndpointsStatus {
                info: true,
                devices: true,
                clients: true,
                networks: true,
                wifi: true,
                classic_radio: true,
            },
            devices: vec![DeviceInfo {
                id: "mock-dev-s1".to_string(),
                name: "U7-Pro-Atelier".to_string(),
                model: "U7-Pro".to_string(),
                mac: "70:a7:41:00:02:01".to_string(),
                ip: "10.20.0.2".to_string(),
                state: "ONLINE".to_string(),
                is_ap: true,
                firmware_version: Some("7.0.95".to_string()),
                firmware_updatable: Some(false),
                cpu_pct: Some(18.0),
                memory_pct: Some(41.0),
                tx_retries_pct: Some(4.8),
            }],
            networks: vec![
                NetworkInfo {
                    id: "mock-net-s1".to_string(),
                    name: "Trusted".to_string(),
                    enabled: true,
                    vlan_id: Some(10),
                    is_default: true,
                    internet_access_enabled: Some(true),
                },
                NetworkInfo {
                    id: "mock-net-s2".to_string(),
                    name: "IoT-Atelier".to_string(),
                    enabled: true,
                    vlan_id: Some(20),
                    is_default: false,
                    internet_access_enabled: Some(true),
                },
            ],
            wifis: vec![
                WifiInfo {
                    id: "mock-w-s1".to_string(),
                    name: "Atelier-5G".to_string(),
                    enabled: true,
                    wifi_type: "STANDARD".to_string(),
                    security_type: "WPA2_WPA3_PERSONAL".to_string(),
                    client_isolation: Some(false),
                    hide_name: Some(false),
                    frequencies_ghz: vec!["5".to_string(), "6".to_string()],
                    band_steering: Some(true),
                    bss_transition: Some(true),
                    mlo_enabled: Some(true),
                },
                WifiInfo {
                    id: "mock-w-s2".to_string(),
                    name: "Atelier-IoT".to_string(),
                    enabled: true,
                    wifi_type: "IOT_OPTIMIZED".to_string(),
                    security_type: "WPA2_PERSONAL".to_string(),
                    client_isolation: Some(true),
                    hide_name: Some(false),
                    frequencies_ghz: vec!["2.4".to_string()],
                    band_steering: Some(false),
                    bss_transition: Some(false),
                    mlo_enabled: Some(false),
                },
            ],
            clients: (1i32..=14)
                .map(|i| {
                    let wired = i % 3 == 0;
                    let is_iot = !wired && i % 4 == 0;
                    ClientInfo {
                        id: format!("mock-sc-{}", i),
                        name: format!("appareil-atelier-{:02}", i),
                        ip: format!("10.20.0.{}", 20 + i),
                        mac: format!("aa:bb:cc:20:00:{:02x}", i),
                        connection_type: if wired { "WIRED" } else { "WIRELESS" }.to_string(),
                        signal_dbm: if wired { None } else { Some(-54 - (i % 12)) },
                        essid: if wired {
                            None
                        } else {
                            Some(if is_iot { "Atelier-IoT" } else { "Atelier-5G" }.to_string())
                        },
                        band: if wired {
                            None
                        } else {
                            Some(if is_iot { "2.4 GHz" } else { "5 GHz" }.to_string())
                        },
                        ap_mac: if wired {
                            None
                        } else {
                            Some("70:a7:41:00:02:01".to_string())
                        },
                        satisfaction: if wired { None } else { Some(94) },
                        oui: Some(
                            if is_iot {
                                "Espressif Inc."
                            } else {
                                "Intel Corp."
                            }
                            .to_string(),
                        ),
                        network: Some(if is_iot { "IoT-Atelier" } else { "Trusted" }.to_string()),
                    }
                })
                .collect(),
            classic: ClassicTelemetry {
                enabled: true,
                connected: true,
                error: None,
                radios: vec![
                    RadioInfo {
                        device_name: "U7-Pro-Atelier".to_string(),
                        device_mac: "70:a7:41:00:02:01".to_string(),
                        band: "2.4 GHz".to_string(),
                        channel: Some(11),
                        channel_config: "11".to_string(),
                        width_mhz: Some(20),
                        tx_power_mode: "low".to_string(),
                        tx_power_dbm: Some(12),
                        channel_util_pct: Some(19.0),
                        tx_retries_pct: Some(4.8),
                        num_clients: Some(4),
                    },
                    RadioInfo {
                        device_name: "U7-Pro-Atelier".to_string(),
                        device_mac: "70:a7:41:00:02:01".to_string(),
                        band: "5 GHz".to_string(),
                        channel: Some(44),
                        channel_config: "44".to_string(),
                        width_mhz: Some(80),
                        tx_power_mode: "medium".to_string(),
                        tx_power_dbm: Some(18),
                        channel_util_pct: Some(14.0),
                        tx_retries_pct: Some(3.1),
                        num_clients: Some(6),
                    },
                ],
                wireless_clients_count: 10,
                avg_signal_dbm: Some(-58.4),
                avg_channel_util_pct: Some(16.5),
                sticky_clients: vec![],
                neighbor_aps: vec![],
            },
            security: SecurityTelemetry {
                upnp_enabled: Some(false),
                port_forwards: vec![],
            },
        };
    }

    SiteSnapshot {
        application_version: Some("10.6.111-mock".to_string()),
        site_id: "mock-site-home".to_string(),
        site_internal_ref: "default".to_string(),
        site_name: "Maison (Démo)".to_string(),
        mock: true,
        endpoints_status: EndpointsStatus {
            info: true,
            devices: true,
            clients: true,
            networks: true,
            wifi: true,
            classic_radio: true,
        },
        devices: vec![
            DeviceInfo {
                id: "mock-dev-1".to_string(),
                name: "UX7-Salon".to_string(),
                model: "UX7".to_string(),
                mac: "70:a7:41:00:01:01".to_string(),
                ip: "192.168.1.1".to_string(),
                state: "ONLINE".to_string(),
                is_ap: true,
                firmware_version: Some("4.2.12".to_string()),
                firmware_updatable: Some(false),
                cpu_pct: Some(34.0),
                memory_pct: Some(52.0),
                tx_retries_pct: Some(16.4),
            },
            DeviceInfo {
                id: "mock-dev-2".to_string(),
                name: "U6-Mesh-Bureau".to_string(),
                model: "U6-Mesh".to_string(),
                mac: "70:a7:41:00:01:02".to_string(),
                ip: "192.168.1.12".to_string(),
                state: "ONLINE".to_string(),
                is_ap: true,
                firmware_version: Some("6.6.78".to_string()),
                firmware_updatable: Some(true),
                cpu_pct: Some(21.0),
                memory_pct: Some(46.0),
                tx_retries_pct: Some(7.2),
            },
        ],
        networks: vec![
            NetworkInfo {
                id: "mock-net-1".to_string(),
                name: "Default".to_string(),
                enabled: true,
                vlan_id: Some(1),
                is_default: true,
                internet_access_enabled: Some(true),
            },
            NetworkInfo {
                id: "mock-net-2".to_string(),
                name: "IoT".to_string(),
                enabled: true,
                vlan_id: Some(20),
                is_default: false,
                internet_access_enabled: Some(true),
            },
            NetworkInfo {
                id: "mock-net-3".to_string(),
                name: "Invités".to_string(),
                enabled: true,
                vlan_id: Some(30),
                is_default: false,
                internet_access_enabled: Some(true),
            },
        ],
        wifis: vec![
            WifiInfo {
                id: "mock-w-1".to_string(),
                name: "Maison".to_string(),
                enabled: true,
                wifi_type: "STANDARD".to_string(),
                security_type: "WPA2_WPA3_PERSONAL".to_string(),
                client_isolation: Some(false),
                hide_name: Some(false),
                frequencies_ghz: vec!["5".to_string(), "6".to_string()],
                band_steering: Some(true),
                bss_transition: Some(false),
                mlo_enabled: Some(false),
            },
            WifiInfo {
                id: "mock-w-2".to_string(),
                name: "Maison-IoT".to_string(),
                enabled: true,
                wifi_type: "IOT_OPTIMIZED".to_string(),
                security_type: "WPA2_PERSONAL".to_string(),
                client_isolation: Some(true),
                hide_name: Some(false),
                frequencies_ghz: vec!["2.4".to_string()],
                band_steering: Some(false),
                bss_transition: Some(false),
                mlo_enabled: Some(false),
            },
            WifiInfo {
                id: "mock-w-3".to_string(),
                name: "Maison-Invités".to_string(),
                enabled: true,
                wifi_type: "STANDARD".to_string(),
                security_type: "WPA2_PERSONAL".to_string(),
                client_isolation: Some(false),
                hide_name: Some(false),
                frequencies_ghz: vec!["2.4".to_string(), "5".to_string()],
                band_steering: Some(true),
                bss_transition: Some(true),
                mlo_enabled: Some(false),
            },
        ],
        clients: (1i32..=28)
            .map(|i| {
                let wired = i % 4 == 0;
                let is_sticky = i == 7;
                let is_stray_iot = i == 11;
                let is_iot_vlan = is_sticky || (!wired && i % 3 == 0);
                ClientInfo {
                    id: format!("mock-c-{}", i),
                    name: if is_sticky {
                        "Sonnette-Entree".to_string()
                    } else if is_stray_iot {
                        "Prise-Tapo-Salon".to_string()
                    } else {
                        format!("client-demo-{:02}", i)
                    },
                    ip: format!("192.168.1.{}", 30 + i),
                    mac: if is_sticky {
                        "dc:a6:32:11:22:33".to_string()
                    } else {
                        format!("aa:bb:cc:10:00:{:02x}", i)
                    },
                    connection_type: if wired { "WIRED" } else { "WIRELESS" }.to_string(),
                    signal_dbm: if wired {
                        None
                    } else if is_sticky {
                        Some(-81)
                    } else {
                        Some(-56 - (i % 16))
                    },
                    essid: if wired {
                        None
                    } else {
                        Some(if is_iot_vlan { "Maison-IoT" } else { "Maison" }.to_string())
                    },
                    band: if wired {
                        None
                    } else {
                        Some(if is_iot_vlan { "2.4 GHz" } else { "5 GHz" }.to_string())
                    },
                    ap_mac: if wired {
                        None
                    } else {
                        Some(
                            if i % 2 == 0 {
                                "70:a7:41:00:01:02"
                            } else {
                                "70:a7:41:00:01:01"
                            }
                            .to_string(),
                        )
                    },
                    satisfaction: if wired {
                        None
                    } else if is_sticky {
                        Some(54)
                    } else {
                        Some(92)
                    },
                    oui: Some(if is_sticky || is_stray_iot || is_iot_vlan {
                        "Espressif Inc.".to_string()
                    } else {
                        "Google, Inc.".to_string()
                    }),
                    network: Some(if is_iot_vlan { "IoT" } else { "Default" }.to_string()),
                }
            })
            .collect(),
        classic: ClassicTelemetry {
            enabled: true,
            connected: true,
            error: None,
            radios: vec![
                RadioInfo {
                    device_name: "UX7-Salon".to_string(),
                    device_mac: "70:a7:41:00:01:01".to_string(),
                    band: "2.4 GHz".to_string(),
                    channel: Some(6),
                    channel_config: "6".to_string(),
                    width_mhz: Some(40),
                    tx_power_mode: "auto".to_string(),
                    tx_power_dbm: Some(20),
                    channel_util_pct: Some(48.0),
                    tx_retries_pct: Some(16.4),
                    num_clients: Some(12),
                },
                RadioInfo {
                    device_name: "UX7-Salon".to_string(),
                    device_mac: "70:a7:41:00:01:01".to_string(),
                    band: "5 GHz".to_string(),
                    channel: Some(52),
                    channel_config: "52".to_string(),
                    width_mhz: Some(80),
                    tx_power_mode: "medium".to_string(),
                    tx_power_dbm: Some(18),
                    channel_util_pct: Some(26.0),
                    tx_retries_pct: Some(6.1),
                    num_clients: Some(9),
                },
                RadioInfo {
                    device_name: "U6-Mesh-Bureau".to_string(),
                    device_mac: "70:a7:41:00:01:02".to_string(),
                    band: "2.4 GHz".to_string(),
                    channel: Some(1),
                    channel_config: "1".to_string(),
                    width_mhz: Some(20),
                    tx_power_mode: "low".to_string(),
                    tx_power_dbm: Some(11),
                    channel_util_pct: Some(22.0),
                    tx_retries_pct: Some(5.4),
                    num_clients: Some(4),
                },
            ],
            wireless_clients_count: 21,
            avg_signal_dbm: Some(-66.8),
            avg_channel_util_pct: Some(32.0),
            sticky_clients: vec![StickyClient {
                name: "Sonnette-Entree".to_string(),
                mac: "dc:a6:32:11:22:33".to_string(),
                essid: "Maison-IoT".to_string(),
                band: "2.4 GHz".to_string(),
                channel: Some(6),
                signal_dbm: -81,
                ap_mac: "70:a7:41:00:01:01".to_string(),
                satisfaction: Some(54),
            }],
            neighbor_aps: vec![
                NeighborAp {
                    essid: "Livebox-Voisin1".to_string(),
                    bssid: "00:11:22:33:44:01".to_string(),
                    channel: 6,
                    band: "2.4 GHz".to_string(),
                    signal_dbm: Some(-64),
                },
                NeighborAp {
                    essid: "Freebox-Voisin2".to_string(),
                    bssid: "00:11:22:33:44:02".to_string(),
                    channel: 6,
                    band: "2.4 GHz".to_string(),
                    signal_dbm: Some(-70),
                },
                NeighborAp {
                    essid: "Bbox-Voisin3".to_string(),
                    bssid: "00:11:22:33:44:03".to_string(),
                    channel: 6,
                    band: "2.4 GHz".to_string(),
                    signal_dbm: Some(-72),
                },
            ],
        },
        security: SecurityTelemetry {
            upnp_enabled: Some(true),
            port_forwards: vec![PortForwardInfo {
                name: "HTTPS-ReverseProxy".to_string(),
                enabled: true,
                dst_port: "443".to_string(),
                fwd_ip: "192.168.1.23".to_string(),
                fwd_port: "443".to_string(),
                proto: "tcp".to_string(),
            }],
        },
    }
}

fn extract_cookie_header(headers: &HeaderMap) -> Option<String> {
    let mut pairs = Vec::new();
    for val in headers.get_all(SET_COOKIE) {
        if let Ok(s) = val.to_str() {
            if let Some(first) = s.split(';').next() {
                let trimmed = first.trim();
                if let Some((k, v)) = trimmed.split_once('=') {
                    if !k.trim().is_empty() && !v.trim().is_empty() {
                        pairs.push(trimmed.to_string());
                    }
                }
            }
        }
    }
    if pairs.is_empty() {
        None
    } else {
        Some(pairs.join("; "))
    }
}

fn extract_csrf_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn normalize_mac(mac: &str) -> String {
    mac.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn str_field(v: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = v.get(*k).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn val_to_string(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => "unknown".to_string(),
    }
}

fn val_to_u32(v: Option<&Value>) -> Option<u32> {
    match v {
        Some(Value::Number(n)) => n.as_u64().and_then(|x| u32::try_from(x).ok()),
        Some(Value::String(s)) => s.parse::<u32>().ok(),
        _ => None,
    }
}

fn val_to_i32(v: Option<&Value>) -> Option<i32> {
    match v {
        Some(Value::Number(n)) => n.as_i64().and_then(|x| i32::try_from(x).ok()),
        Some(Value::String(s)) => s.parse::<i32>().ok(),
        _ => None,
    }
}

fn map_band(code: &str) -> String {
    match code.to_ascii_lowercase().as_str() {
        "ng" | "2g" | "2.4" | "2.4ghz" => "2.4 GHz".to_string(),
        "na" | "5g" | "5" | "5ghz" => "5 GHz".to_string(),
        "6e" | "6g" | "6" | "6ghz" => "6 GHz".to_string(),
        other => other.to_string(),
    }
}

fn parse_classic_radios(raw_devs: &[Value]) -> Vec<RadioInfo> {
    let mut radios = Vec::new();
    for dev in raw_devs {
        let dev_name = str_field(dev, &["name", "model"]).unwrap_or_else(|| "AP".to_string());
        let dev_mac = str_field(dev, &["mac"]).unwrap_or_default();
        let radio_table = dev
            .get("radio_table")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let radio_stats = dev
            .get("radio_table_stats")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        for cfg in &radio_table {
            let radio_code = str_field(cfg, &["radio"]).unwrap_or_default();
            let iface_name = str_field(cfg, &["name"]).unwrap_or_default();

            let matched_stat = radio_stats.iter().find(|s| {
                (!iface_name.is_empty() && str_field(s, &["name"]).as_deref() == Some(&iface_name))
                    || (!radio_code.is_empty()
                        && str_field(s, &["radio"]).as_deref() == Some(&radio_code))
            });

            let channel_config = val_to_string(cfg.get("channel"));
            let live_channel = matched_stat
                .and_then(|s| val_to_u32(s.get("channel")))
                .or_else(|| val_to_u32(cfg.get("channel")));

            let width_mhz = val_to_u32(cfg.get("ht"))
                .or_else(|| matched_stat.and_then(|s| val_to_u32(s.get("bw"))));

            let tx_power_mode =
                str_field(cfg, &["tx_power_mode"]).unwrap_or_else(|| "auto".to_string());
            let tx_power_dbm = matched_stat.and_then(|s| val_to_i32(s.get("tx_power")));
            let channel_util_pct =
                matched_stat.and_then(|s| s.get("cu_total").and_then(Value::as_f64));
            let tx_retries_pct = matched_stat.and_then(|s| {
                s.get("tx_retries_pct")
                    .and_then(Value::as_f64)
                    .or_else(|| s.get("tx_retries").and_then(Value::as_f64))
            });
            let num_clients = matched_stat.and_then(|s| val_to_u32(s.get("num_sta")));

            radios.push(RadioInfo {
                device_name: dev_name.clone(),
                device_mac: dev_mac.clone(),
                band: map_band(&radio_code),
                channel: live_channel,
                channel_config,
                width_mhz,
                tx_power_mode,
                tx_power_dbm,
                channel_util_pct,
                tx_retries_pct,
                num_clients,
            });
        }
    }
    radios
}

fn parse_classic_stas(
    raw_stas: &[Value],
) -> (
    usize,
    Option<f64>,
    Vec<StickyClient>,
    HashMap<String, StaRadioMeta>,
) {
    let mut wireless_count = 0usize;
    let mut signals: Vec<i32> = Vec::new();
    let mut sticky: Vec<StickyClient> = Vec::new();
    let mut sta_map: HashMap<String, StaRadioMeta> = HashMap::new();

    for sta in raw_stas {
        let mac = str_field(sta, &["mac"]).unwrap_or_default();
        let oui = str_field(sta, &["oui"]);
        let network = str_field(sta, &["network"]);
        let is_wired = sta.get("is_wired").and_then(Value::as_bool) == Some(true);
        let ip = str_field(sta, &["ip", "last_ip"]).unwrap_or_default();
        let norm_mac = normalize_mac(&mac);

        if is_wired {
            let meta = StaRadioMeta {
                signal_dbm: None,
                essid: None,
                band: None,
                ap_mac: None,
                satisfaction: None,
                oui,
                network,
            };
            if !norm_mac.is_empty() {
                sta_map.insert(norm_mac, meta.clone());
            }
            if !ip.is_empty() {
                sta_map.insert(format!("ip:{}", ip), meta);
            }
            continue;
        }
        wireless_count += 1;

        let signal = val_to_i32(sta.get("signal"))
            .filter(|&s| s < 0 && s > -110)
            .or_else(|| val_to_i32(sta.get("rssi")).map(|r| if r > 0 { r - 95 } else { r }))
            .filter(|&s| s < 0 && s > -110);
        let essid = str_field(sta, &["essid", "ssid"]);
        let channel = val_to_u32(sta.get("channel"));
        let band = str_field(sta, &["radio", "radio_proto"])
            .map(|r| map_band(&r))
            .or_else(|| {
                channel.map(|ch| {
                    if ch <= 14 {
                        "2.4 GHz".to_string()
                    } else {
                        "5 GHz".to_string()
                    }
                })
            });
        let ap_mac = str_field(sta, &["ap_mac"]);
        let satisfaction = val_to_u32(sta.get("satisfaction"));

        let meta = StaRadioMeta {
            signal_dbm: signal,
            essid: essid.clone(),
            band: band.clone(),
            ap_mac: ap_mac.clone(),
            satisfaction,
            oui,
            network,
        };
        if !norm_mac.is_empty() {
            sta_map.insert(norm_mac, meta.clone());
        }
        if !ip.is_empty() {
            sta_map.insert(format!("ip:{}", ip), meta);
        }

        if let Some(sig) = signal {
            signals.push(sig);
            if sig < -75 {
                sticky.push(StickyClient {
                    name: str_field(sta, &["name", "hostname", "mac"])
                        .unwrap_or_else(|| "Client".to_string()),
                    mac,
                    essid: essid.unwrap_or_else(|| "-".to_string()),
                    band: band.unwrap_or_else(|| "-".to_string()),
                    channel,
                    signal_dbm: sig,
                    ap_mac: ap_mac.unwrap_or_default(),
                    satisfaction,
                });
            }
        }
    }

    sticky.sort_by_key(|c| c.signal_dbm);

    let avg_signal = if signals.is_empty() {
        None
    } else {
        let sum: i64 = signals.iter().map(|&x| i64::from(x)).sum();
        Some(((sum as f64 / signals.len() as f64) * 10.0).round() / 10.0)
    };

    (wireless_count, avg_signal, sticky, sta_map)
}

fn parse_classic_rogues(raw_rogues: &[Value]) -> Vec<NeighborAp> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for r in raw_rogues {
        if let Some(age) = r.get("age").and_then(Value::as_u64) {
            if age > 3600 {
                continue;
            }
        }
        let Some(channel) = val_to_u32(r.get("channel")).filter(|&c| c > 0) else {
            continue;
        };
        let bssid = str_field(r, &["bssid"]).unwrap_or_default();
        if !bssid.is_empty() && !seen.insert(bssid.clone()) {
            continue;
        }
        let band = str_field(r, &["radio", "band"])
            .map(|b| map_band(&b))
            .unwrap_or_else(|| {
                if channel <= 14 {
                    "2.4 GHz".to_string()
                } else {
                    "5 GHz".to_string()
                }
            });
        let signal_dbm = val_to_i32(r.get("rssi")).map(|v| if v > 0 { v - 95 } else { v });

        out.push(NeighborAp {
            essid: str_field(r, &["essid"]).unwrap_or_else(|| "<caché>".to_string()),
            bssid,
            channel,
            band,
            signal_dbm,
        });
    }
    out
}

fn detect_is_ap(raw: &Value, model: &str) -> bool {
    if let Some(features) = raw.get("features") {
        if let Some(arr) = features.as_array() {
            if arr.iter().any(|f| {
                f.as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("accessPoint"))
            }) {
                return true;
            }
        } else if let Some(obj) = features.as_object() {
            if obj.contains_key("accessPoint") {
                return true;
            }
        }
    }

    if let Some(interfaces) = raw.get("interfaces") {
        if let Some(arr) = interfaces.as_array() {
            if arr
                .iter()
                .any(|i| i.as_str().is_some_and(|s| s.eq_ignore_ascii_case("radio")))
            {
                return true;
            }
        } else if let Some(obj) = interfaces.as_object() {
            if obj.contains_key("radios") {
                return true;
            }
        }
    }

    let upper = model.to_ascii_uppercase();
    upper.starts_with("U6")
        || upper.starts_with("U7")
        || upper.starts_with("UAP")
        || upper.starts_with("UX")
        || upper.starts_with("UDR")
        || upper.starts_with("UDW")
        || upper.contains("EXPRESS")
        || upper.contains("ACCESS POINT")
}

fn parse_device(raw: &Value) -> DeviceInfo {
    let model = str_field(raw, &["model", "shortname"]).unwrap_or_else(|| "Inconnu".to_string());
    let is_ap = detect_is_ap(raw, &model);

    DeviceInfo {
        id: str_field(raw, &["id"]).unwrap_or_default(),
        name: str_field(raw, &["name", "hostname"]).unwrap_or_else(|| model.clone()),
        model,
        mac: str_field(raw, &["macAddress", "mac"]).unwrap_or_default(),
        ip: str_field(raw, &["ipAddress", "ip"]).unwrap_or_default(),
        state: str_field(raw, &["state"]).unwrap_or_else(|| "UNKNOWN".to_string()),
        is_ap,
        firmware_version: str_field(raw, &["firmwareVersion"]),
        firmware_updatable: raw.get("firmwareUpdatable").and_then(Value::as_bool),
        cpu_pct: None,
        memory_pct: None,
        tx_retries_pct: None,
    }
}

fn enrich_device_stats(dev: &mut DeviceInfo, stats: &Value) {
    dev.cpu_pct = stats.get("cpuUtilizationPct").and_then(Value::as_f64);
    dev.memory_pct = stats.get("memoryUtilizationPct").and_then(Value::as_f64);

    if let Some(radios) = stats
        .get("interfaces")
        .and_then(|i| i.get("radios"))
        .and_then(Value::as_array)
    {
        let max_retry = radios
            .iter()
            .filter_map(|r| r.get("txRetriesPct").and_then(Value::as_f64))
            .fold(None, |acc: Option<f64>, val| {
                Some(acc.map_or(val, |curr| curr.max(val)))
            });
        dev.tx_retries_pct = max_retry;
    }
}

fn parse_network(raw: &Value) -> NetworkInfo {
    NetworkInfo {
        id: str_field(raw, &["id"]).unwrap_or_default(),
        name: str_field(raw, &["name"]).unwrap_or_else(|| "Sans nom".to_string()),
        enabled: raw.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        vlan_id: raw.get("vlanId").and_then(Value::as_u64),
        is_default: raw.get("default").and_then(Value::as_bool).unwrap_or(false),
        internet_access_enabled: raw.get("internetAccessEnabled").and_then(Value::as_bool),
    }
}

fn parse_wifi(raw: &Value) -> WifiInfo {
    let security_type = raw
        .get("securityConfiguration")
        .and_then(|s| {
            s.as_str().map(ToString::to_string).or_else(|| {
                s.get("type")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            })
        })
        .unwrap_or_else(|| "UNKNOWN".to_string());

    let frequencies_ghz = raw
        .get("broadcastingFrequenciesGHz")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    v.as_str()
                        .map(ToString::to_string)
                        .or_else(|| v.as_f64().map(|n| n.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();

    WifiInfo {
        id: str_field(raw, &["id"]).unwrap_or_default(),
        name: str_field(raw, &["name"]).unwrap_or_else(|| "SSID".to_string()),
        enabled: raw.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        wifi_type: str_field(raw, &["type"]).unwrap_or_else(|| "STANDARD".to_string()),
        security_type,
        client_isolation: raw.get("clientIsolationEnabled").and_then(Value::as_bool),
        hide_name: raw.get("hideName").and_then(Value::as_bool),
        frequencies_ghz,
        band_steering: raw.get("bandSteeringEnabled").and_then(Value::as_bool),
        bss_transition: raw.get("bssTransitionEnabled").and_then(Value::as_bool),
        mlo_enabled: raw.get("mloEnabled").and_then(Value::as_bool),
    }
}

fn parse_client(raw: &Value) -> ClientInfo {
    ClientInfo {
        id: str_field(raw, &["id"]).unwrap_or_default(),
        name: str_field(raw, &["name", "hostname", "macAddress"])
            .unwrap_or_else(|| "Client".to_string()),
        ip: str_field(raw, &["ipAddress", "ip"]).unwrap_or_default(),
        mac: str_field(raw, &["macAddress", "mac"]).unwrap_or_default(),
        connection_type: str_field(raw, &["type"]).unwrap_or_else(|| "UNKNOWN".to_string()),
        signal_dbm: None,
        essid: None,
        band: None,
        ap_mac: None,
        satisfaction: None,
        oui: None,
        network: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    #[test]
    fn formats_nested_error_sources() {
        #[derive(Debug)]
        struct Outer(&'static str, Option<Box<dyn std::error::Error + 'static>>);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}", self.0)
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.1.as_deref()
            }
        }

        let root = Outer("invalid peer certificate: IP mismatch", None);
        let mid = Outer("tls handshake failed", Some(Box::new(root)));
        let top = Outer("error sending request", Some(Box::new(mid)));
        assert_eq!(
            format_error_chain(&top),
            "error sending request | cause: tls handshake failed | cause: invalid peer certificate: IP mismatch"
        );
    }

    #[test]
    fn parses_pem_certificate_blocks() {
        let pem = "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n";
        let certs = parse_pem_certificates(pem);
        assert_eq!(certs, vec![vec![1, 2, 3, 4]]);
    }

    #[test]
    fn resolves_classic_site_slug_safely() {
        let sites = vec![ClassicSite {
            name: "default".to_string(),
            desc: "Default".to_string(),
        }];
        assert_eq!(
            select_classic_site_slug(&sites, Some("Default"), "default", "Default").unwrap(),
            ("default".to_string(), false)
        );
        assert_eq!(
            select_classic_site_slug(&sites, Some("mauvais-slug"), "mauvais", "Maison").unwrap(),
            ("default".to_string(), true)
        );
    }

    #[test]
    fn filters_empty_cookies_and_extracts_csrf() {
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("EMPTY=; Path=/; HttpOnly"),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("TOKEN=abc123; Path=/; HttpOnly"),
        );
        headers.insert("x-csrf-token", HeaderValue::from_static("csrf-val"));

        assert_eq!(
            extract_cookie_header(&headers).as_deref(),
            Some("TOKEN=abc123")
        );
        assert_eq!(extract_csrf_token(&headers).as_deref(), Some("csrf-val"));
    }
}
