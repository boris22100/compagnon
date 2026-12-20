use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    extract::State,
    http::StatusCode,
    response::Html,
    routing::{get, post},
    Json, Router,
};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tracing::{info, warn};

const INDEX_HTML: &str = include_str!("../static/index.html");

#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Connection>>,
    http: reqwest::Client,
    unifi_url: Option<String>,
    unifi_api_key: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
struct BlueprintInput {
    surface_m2: u32,
    wall_material: String, // "placo", "brique", "beton"
    clients_total: u32,
    iot_devices: u32,
    guest_wifi: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct BlueprintPlan {
    recommended_aps: u32,
    vlans: Vec<String>,
    ssid_strategy: Vec<String>,
    radio_notes: Vec<String>,
}

fn compute_blueprint(input: &BlueprintInput) -> BlueprintPlan {
    let coverage_per_ap: f64 = match input.wall_material.as_str() {
        "beton" => 55.0,
        "brique" => 75.0,
        _ => 100.0,
    };

    let ap_by_area = ((input.surface_m2.max(1) as f64) / coverage_per_ap).ceil() as u32;
    let ap_by_clients = ((input.clients_total.max(1) as f64) / 35.0).ceil() as u32;
    let recommended_aps = ap_by_area.max(ap_by_clients).max(1);

    let mut vlans = vec!["VLAN 10 — Trusted (poste de travail, smartphones, NAS)".to_string()];
    let mut ssid_strategy =
        vec!["SSID Principal (5/6 GHz, WPA3/WPA2-Transition, PMF Optionnel)".to_string()];

    if input.iot_devices > 0 {
        vlans.push(format!(
            "VLAN 20 — IoT ({} appareils, isolation vers Trusted, mDNS contrôlé)",
            input.iot_devices
        ));
        ssid_strategy.push("SSID IoT (2.4 GHz uniquement, WPA2, PMF désactivé)".to_string());
    }

    if input.guest_wifi {
        vlans
            .push("VLAN 30 — Invités (Client Isolation activée, accès WAN uniquement)".to_string());
        ssid_strategy.push("SSID Invités (2.4 + 5 GHz, bande passante plafonnée)".to_string());
    }

    let mut radio_notes = vec![
        "2.4 GHz : largeur 20 MHz stricte, canaux 1 / 6 / 11 uniquement.".to_string(),
        "5 GHz : largeur 80 MHz par défaut (40 MHz si environnement dense).".to_string(),
    ];

    if recommended_aps > 1 {
        radio_notes.push(
            "Multi-AP détecté : éviter la puissance TX en 'Auto' (régler 2.4 GHz en Low et 5 GHz en Medium pour faciliter le roaming)."
                .to_string(),
        );
    }

    BlueprintPlan {
        recommended_aps,
        vlans,
        ssid_strategy,
        radio_notes,
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "compagnon=info".into()),
        )
        .init();

    let db_path = std::env::var("DB_PATH").unwrap_or_else(|_| "/data/compagnon.db".to_string());
    if let Some(parent) = Path::new(&db_path).parent() {
        std::fs::create_dir_all(parent).expect("Impossible de créer le dossier de données");
    }

    let conn = Connection::open(&db_path).expect("Impossible d'ouvrir SQLite");
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS blueprints (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             created_at TEXT NOT NULL DEFAULT (datetime('now')),
             input_json TEXT NOT NULL,
             plan_json TEXT NOT NULL
         );",
    )
    .expect("Échec d'initialisation du schéma SQLite");

    let insecure_tls = std::env::var("UNIFI_INSECURE_TLS")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(true);

    let http = reqwest::Client::builder()
        .danger_accept_invalid_certs(insecure_tls)
        .timeout(Duration::from_secs(10))
        .build()
        .expect("Échec d'initialisation du client HTTP");

    let unifi_url = std::env::var("UNIFI_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let unifi_api_key = std::env::var("UNIFI_API_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        http,
        unifi_url,
        unifi_api_key,
    };

    let app = Router::new()
        .route("/", get(index))
        .route("/api/health", get(health))
        .route("/api/unifi/test", get(test_unifi))
        .route("/api/blueprint", post(create_blueprint))
        .with_state(state);

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    info!(
        "Compagnon UniFi (lecture seule) démarré sur http://{}",
        addr
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Impossible d'écouter sur le port configuré");
    axum::serve(listener, app)
        .await
        .expect("Erreur serveur HTTP");
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn health(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    let saved_blueprints: i64 = {
        let conn = state.db.lock().unwrap();
        conn.query_row("SELECT COUNT(*) FROM blueprints", [], |row| row.get(0))
            .unwrap_or(-1)
    };

    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "mode": "read-only",
            "unifi_configured": state.unifi_url.is_some() && state.unifi_api_key.is_some(),
            "saved_blueprints": saved_blueprints
        })),
    )
}

async fn test_unifi(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    let (Some(url), Some(api_key)) = (&state.unifi_url, &state.unifi_api_key) else {
        return (
            StatusCode::OK,
            Json(json!({
                "configured": false,
                "message": "Mode hors-ligne : définis UNIFI_URL et UNIFI_API_KEY dans .env pour interroger le contrôleur en lecture seule."
            })),
        );
    };

    let endpoint = format!(
        "{}/proxy/network/integration/v1/sites",
        url.trim_end_matches('/')
    );
    match state
        .http
        .get(&endpoint)
        .header("X-API-KEY", api_key)
        .header("Accept", "application/json")
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status();
            let body: Value = resp
                .json()
                .await
                .unwrap_or_else(|_| json!({ "raw": "Réponse non-JSON" }));

            if status.is_success() {
                (
                    StatusCode::OK,
                    Json(json!({
                        "configured": true,
                        "connected": true,
                        "http_status": status.as_u16(),
                        "data": body
                    })),
                )
            } else {
                warn!("Réponse UniFi en erreur: {}", status);
                (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({
                        "configured": true,
                        "connected": false,
                        "http_status": status.as_u16(),
                        "error": body
                    })),
                )
            }
        }
        Err(err) => {
            warn!("Erreur de connexion UniFi: {}", err);
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "configured": true,
                    "connected": false,
                    "error": err.to_string()
                })),
            )
        }
    }
}

async fn create_blueprint(
    State(state): State<AppState>,
    Json(input): Json<BlueprintInput>,
) -> (StatusCode, Json<BlueprintPlan>) {
    let plan = compute_blueprint(&input);

    if let (Ok(in_json), Ok(pl_json)) =
        (serde_json::to_string(&input), serde_json::to_string(&plan))
    {
        let conn = state.db.lock().unwrap();
        let _ = conn.execute(
            "INSERT INTO blueprints (input_json, plan_json) VALUES (?1, ?2)",
            params![in_json, pl_json],
        );
    }

    (StatusCode::OK, Json(plan))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blueprint_brique_multi_ap_with_iot_and_guest() {
        let input = BlueprintInput {
            surface_m2: 105,
            wall_material: "brique".to_string(),
            clients_total: 35,
            iot_devices: 12,
            guest_wifi: true,
        };
        let plan = compute_blueprint(&input);
        assert_eq!(plan.recommended_aps, 2);
        assert_eq!(plan.vlans.len(), 3);
        assert_eq!(plan.ssid_strategy.len(), 3);
        assert!(plan.radio_notes.iter().any(|n| n.contains("Multi-AP")));
    }

    #[test]
    fn blueprint_small_placo_single_ap_no_iot() {
        let input = BlueprintInput {
            surface_m2: 60,
            wall_material: "placo".to_string(),
            clients_total: 10,
            iot_devices: 0,
            guest_wifi: false,
        };
        let plan = compute_blueprint(&input);
        assert_eq!(plan.recommended_aps, 1);
        assert_eq!(plan.vlans.len(), 1);
        assert_eq!(plan.ssid_strategy.len(), 1);
    }
}
