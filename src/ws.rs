use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use serde::Serialize;
use serde_json::Value;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderValue, COOKIE};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async_tls_with_config, Connector};
use tracing::{info, warn};

use crate::db::Db;
use crate::notify::Notifier;
use crate::unifi::UnifiClient;

const STABLE_CONNECTION_SECS: u64 = 60;
const MAX_BACKOFF_SECS: u64 = 300;

#[derive(Debug, Clone, Serialize, Default)]
pub struct WsStatus {
    pub enabled: bool,
    pub connected: bool,
    pub mock: bool,
    pub messages_received: u64,
    pub events_detected: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedEvent {
    pub kind: String, // "dfs_radar", "roaming_pingpong", "disconnect_loop", "device_event"
    pub severity: String, // "critical", "warning", "info"
    pub title: String,
    pub detail: String,
    pub mac: Option<String>,
}

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_ws_connector(insecure_tls: bool, ca_certs_der: &[Vec<u8>]) -> Option<Connector> {
    if !insecure_tls && ca_certs_der.is_empty() {
        return None;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    if insecure_tls {
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions TLS invalides")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
            .with_no_client_auth();
        return Some(Connector::Rustls(Arc::new(cfg)));
    }
    let mut roots = RootCertStore::empty();
    for der in ca_certs_der {
        if let Err(err) = roots.add(CertificateDer::from(der.clone())) {
            warn!("Certificat CA WebSocket ignoré : {}", err);
        }
    }
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions TLS invalides")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Some(Connector::Rustls(Arc::new(cfg)))
}

#[derive(Default)]
pub struct EventDetector {
    roam_history: HashMap<String, VecDeque<Instant>>,
    disconnect_history: HashMap<String, VecDeque<Instant>>,
}

impl EventDetector {
    pub fn process_payload(&mut self, payload: &Value, now: Instant) -> Vec<DetectedEvent> {
        let Some(items) = payload.get("data").and_then(Value::as_array) else {
            return Vec::new();
        };

        let mut out = Vec::new();
        for ev in items {
            let key = ev
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let msg = ev
                .get("msg")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let mac = ev
                .get("user")
                .or_else(|| ev.get("ap"))
                .or_else(|| ev.get("sw"))
                .or_else(|| ev.get("gw"))
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let client_label = ev
                .get("hostname")
                .or_else(|| ev.get("user"))
                .and_then(Value::as_str)
                .unwrap_or("Client")
                .to_string();
            let ap_label = ev
                .get("ap_name")
                .or_else(|| ev.get("ap"))
                .and_then(Value::as_str)
                .unwrap_or("AP")
                .to_string();

            let lower_key = key.to_ascii_lowercase();
            let lower_msg = msg.to_ascii_lowercase();

            if lower_key.contains("radar")
                || lower_msg.contains("radar")
                || (lower_key.contains("channel") && lower_msg.contains("dfs"))
            {
                out.push(DetectedEvent {
                    kind: "dfs_radar".to_string(),
                    severity: "warning".to_string(),
                    title: format!("Radar DFS détecté sur {}", ap_label),
                    detail: if msg.is_empty() {
                        format!(
                            "Événement {} sur {}. Si cela se répète, déplace le 5 GHz vers un canal non-DFS (36-48).",
                            key, ap_label
                        )
                    } else {
                        msg.clone()
                    },
                    mac: mac.clone(),
                });
                continue;
            }

            if lower_key.contains("lost_contact")
                || key == "EVT_AP_Disconnected"
                || key == "EVT_SW_Disconnected"
                || key == "EVT_GW_Disconnected"
            {
                out.push(DetectedEvent {
                    kind: "device_event".to_string(),
                    severity: "critical".to_string(),
                    title: format!("Perte de contact équipement ({})", ap_label),
                    detail: if msg.is_empty() {
                        key.clone()
                    } else {
                        msg.clone()
                    },
                    mac: mac.clone(),
                });
                continue;
            }

            if lower_key.contains("restarted") || lower_key.contains("restart") {
                out.push(DetectedEvent {
                    kind: "device_event".to_string(),
                    severity: "warning".to_string(),
                    title: format!("Redémarrage équipement ({})", ap_label),
                    detail: if msg.is_empty() {
                        key.clone()
                    } else {
                        msg.clone()
                    },
                    mac: mac.clone(),
                });
                continue;
            }

            if key == "EVT_WU_Roam" || key == "EVT_WU_RoamRadio" {
                let track_key = mac.clone().unwrap_or_else(|| client_label.clone());
                let q = self.roam_history.entry(track_key.clone()).or_default();
                q.push_back(now);
                while let Some(&front) = q.front() {
                    if now.duration_since(front) > Duration::from_secs(600) {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                if q.len() >= 4 {
                    let count = q.len();
                    q.clear();
                    out.push(DetectedEvent {
                        kind: "roaming_pingpong".to_string(),
                        severity: "warning".to_string(),
                        title: format!("Roaming ping-pong détecté : {}", client_label),
                        detail: format!(
                            "{} bascules en moins de 10 min ({}). Baisse la puissance TX ou ajuste le Minimum RSSI.",
                            count, track_key
                        ),
                        mac: mac.clone(),
                    });
                }
                continue;
            }

            if key == "EVT_WU_Disconnected" || key == "EVT_WG_Disconnected" {
                let track_key = mac.clone().unwrap_or_else(|| client_label.clone());
                let q = self
                    .disconnect_history
                    .entry(track_key.clone())
                    .or_default();
                q.push_back(now);
                while let Some(&front) = q.front() {
                    if now.duration_since(front) > Duration::from_secs(900) {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                if q.len() >= 5 {
                    let count = q.len();
                    q.clear();
                    let ssid = ev.get("ssid").and_then(Value::as_str).unwrap_or("Wi-Fi");
                    out.push(DetectedEvent {
                        kind: "disconnect_loop".to_string(),
                        severity: "warning".to_string(),
                        title: format!("Déconnexions en boucle : {} ({})", client_label, ssid),
                        detail: format!(
                            "{} déconnexions en 15 min ({}). Vérifie le signal RSSI, PMF/WPA2 (IoT) ou les interférences canal.",
                            count, track_key
                        ),
                        mac: mac.clone(),
                    });
                }
            }
        }
        out
    }
}

pub fn spawn_ws_listener(
    unifi: UnifiClient,
    db: Db,
    notifier: Notifier,
    status: Arc<Mutex<WsStatus>>,
) {
    if unifi.is_mock() {
        tokio::spawn(async move {
            let mut st = status.lock().await;
            st.enabled = true;
            st.connected = true;
            st.mock = true;
            st.messages_received = 42;
            st.events_detected = 3;
            drop(st);

            if db.count_events(None) == 0 {
                db.save_realtime_event(
                    "Maison (Démo)",
                    "dfs_radar",
                    "warning",
                    "Radar DFS détecté sur UX7-Salon",
                    "Saut forcé depuis le canal 52 (DFS) vers le canal 36. Envisage de fixer le 5 GHz sur 36-48.",
                    Some("70:a7:41:00:01:01"),
                );
                db.save_realtime_event(
                    "Maison (Démo)",
                    "roaming_pingpong",
                    "warning",
                    "Roaming ping-pong détecté : Pixel-Salon",
                    "4 bascules en moins de 10 min entre UX7-Salon et U6-Mesh-Bureau. Baisse la puissance TX en 2.4 GHz.",
                    Some("aa:bb:cc:10:00:02"),
                );
                db.save_realtime_event(
                    "Maison (Démo)",
                    "disconnect_loop",
                    "warning",
                    "Déconnexions en boucle : Sonnette-Entree (Maison-IoT)",
                    "5 déconnexions en 15 min (RSSI -81 dBm). Vérifie la portée 2.4 GHz et PMF désactivé.",
                    Some("dc:a6:32:11:22:33"),
                );
            }
        });
        return;
    }

    if !unifi.is_classic_configured() {
        return;
    }

    tokio::spawn(async move {
        {
            let mut st = status.lock().await;
            st.enabled = true;
        }

        let mut backoff_secs = 5u64;
        let mut detector = EventDetector::default();

        loop {
            let (v1_ref, site_name) = match unifi.list_sites().await {
                Ok(sites) => {
                    if let Some(first) = sites.first() {
                        (first.internal_ref.clone(), first.name.clone())
                    } else {
                        ("default".to_string(), "Default".to_string())
                    }
                }
                Err(_) => ("default".to_string(), "Default".to_string()),
            };

            let site_slug = match unifi.resolve_classic_site(&v1_ref, &site_name).await {
                Ok(slug) => slug,
                Err(err) => {
                    {
                        let mut st = status.lock().await;
                        st.connected = false;
                        st.last_error = Some(err.clone());
                    }
                    warn!("WS UniFi en attente de résolution site/session : {}", err);
                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(MAX_BACKOFF_SECS);
                    continue;
                }
            };

            let session = match unifi.get_classic_session(None).await {
                Ok(s) => s,
                Err(err) => {
                    {
                        let mut st = status.lock().await;
                        st.connected = false;
                        st.last_error = Some(err.clone());
                    }
                    warn!("WS UniFi en attente de session Classic : {}", err);
                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(MAX_BACKOFF_SECS);
                    continue;
                }
            };

            let Some(base_url) = unifi.base_url() else {
                return;
            };

            let ws_base = if let Some(rest) = base_url.strip_prefix("https://") {
                format!("wss://{}", rest)
            } else if let Some(rest) = base_url.strip_prefix("http://") {
                format!("ws://{}", rest)
            } else {
                format!("wss://{}", base_url)
            };

            let ws_url = if session.is_unifi_os {
                format!("{}/proxy/network/wss/s/{}/events", ws_base, site_slug)
            } else {
                format!("{}/wss/s/{}/events", ws_base, site_slug)
            };

            let mut req = match ws_url.into_client_request() {
                Ok(r) => r,
                Err(err) => {
                    warn!("URL WebSocket UniFi invalide : {}", err);
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    continue;
                }
            };

            if let Ok(cookie_val) = HeaderValue::from_str(&session.cookie_header) {
                req.headers_mut().insert(COOKIE, cookie_val);
            }

            let connector = build_ws_connector(unifi.insecure_tls(), unifi.ca_certs_der());
            match connect_async_tls_with_config(req, None, false, connector).await {
                Ok((ws_stream, _)) => {
                    let connected_at = Instant::now();
                    info!(
                        "Flux WebSocket UniFi connecté (site='{}', slug='{}')",
                        site_name, site_slug
                    );
                    {
                        let mut st = status.lock().await;
                        st.connected = true;
                        st.last_error = None;
                    }

                    let (mut write, mut read) = ws_stream.split();
                    while let Some(msg_res) = read.next().await {
                        match msg_res {
                            Ok(Message::Text(txt)) => {
                                {
                                    let mut st = status.lock().await;
                                    st.messages_received += 1;
                                }
                                let raw_str: &str = txt.as_ref();
                                if let Ok(val) = serde_json::from_str::<Value>(raw_str) {
                                    let detected = detector.process_payload(&val, Instant::now());
                                    for ev in detected {
                                        db.save_realtime_event(
                                            &site_name,
                                            &ev.kind,
                                            &ev.severity,
                                            &ev.title,
                                            &ev.detail,
                                            ev.mac.as_deref(),
                                        );
                                        {
                                            let mut st = status.lock().await;
                                            st.events_detected += 1;
                                        }
                                        let dedup = format!(
                                            "ws:{}:{}",
                                            ev.kind,
                                            ev.mac.as_deref().unwrap_or("global")
                                        );
                                        notifier
                                            .send(
                                                &dedup,
                                                &site_name,
                                                &ev.severity,
                                                &ev.title,
                                                &ev.detail,
                                                false,
                                            )
                                            .await;
                                    }
                                }
                            }
                            Ok(Message::Ping(p)) => {
                                let _ = write.send(Message::Pong(p)).await;
                            }
                            Ok(Message::Close(frame)) => {
                                warn!("Flux WebSocket UniFi fermé par le serveur : {:?}", frame);
                                let mut st = status.lock().await;
                                st.last_error = Some(format!("Close: {:?}", frame));
                                break;
                            }
                            Err(err) => {
                                warn!("Flux WebSocket UniFi interrompu : {}", err);
                                let mut st = status.lock().await;
                                st.last_error = Some(err.to_string());
                                break;
                            }
                            _ => {}
                        }
                    }

                    let mut st = status.lock().await;
                    st.connected = false;
                    drop(st);

                    if connected_at.elapsed() >= Duration::from_secs(STABLE_CONNECTION_SECS) {
                        backoff_secs = 5;
                    } else {
                        backoff_secs = (backoff_secs * 2).min(MAX_BACKOFF_SECS);
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    warn!(
                        "Échec connexion WebSocket UniFi (slug='{}') : {}",
                        site_slug, msg
                    );
                    {
                        let mut st = status.lock().await;
                        st.connected = false;
                        st.last_error = Some(msg.clone());
                    }
                    let is_site_or_perm =
                        msg.contains("NoSiteContext") || msg.contains("NoPermission");
                    if msg.contains("401") && !is_site_or_perm {
                        unifi
                            .invalidate_classic_session(&session.cookie_header)
                            .await;
                    }
                    backoff_secs = (backoff_secs * 2).min(MAX_BACKOFF_SECS);
                }
            }

            tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn detects_dfs_radar_event() {
        let mut det = EventDetector::default();
        let payload = json!({
            "data": [{
                "key": "EVT_AP_RadarDetected",
                "ap_name": "U6-Salon",
                "ap": "70:a7:41:00:01:01",
                "msg": "AP[U6-Salon] detected radar on channel 52"
            }]
        });
        let events = det.process_payload(&payload, Instant::now());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "dfs_radar");
    }

    #[test]
    fn detects_roaming_pingpong_after_4_roams() {
        let mut det = EventDetector::default();
        let now = Instant::now();
        let payload = json!({
            "data": [{
                "key": "EVT_WU_Roam",
                "user": "aa:bb:cc:dd:ee:01",
                "hostname": "Pixel"
            }]
        });
        assert!(det.process_payload(&payload, now).is_empty());
        assert!(det
            .process_payload(&payload, now + Duration::from_secs(30))
            .is_empty());
        assert!(det
            .process_payload(&payload, now + Duration::from_secs(60))
            .is_empty());
        let events = det.process_payload(&payload, now + Duration::from_secs(90));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "roaming_pingpong");
    }

    #[test]
    fn detects_iot_disconnect_loop_after_5_events() {
        let mut det = EventDetector::default();
        let now = Instant::now();
        let payload = json!({
            "data": [{
                "key": "EVT_WU_Disconnected",
                "user": "dc:a6:32:00:00:01",
                "hostname": "Capteur-Salon",
                "ssid": "IoT"
            }]
        });
        for i in 0..4 {
            assert!(det
                .process_payload(&payload, now + Duration::from_secs(i * 40))
                .is_empty());
        }
        let events = det.process_payload(&payload, now + Duration::from_secs(200));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "disconnect_loop");
    }
}
