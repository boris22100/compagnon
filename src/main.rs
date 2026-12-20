mod analytics;
mod audit;
mod blueprint;
mod db;
mod unifi;

use std::net::SocketAddr;
use std::time::Duration;

use axum::{
    extract::State,
    http::StatusCode,
    response::Html,
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use tracing::{info, warn};

use crate::analytics::compute_analytics;
use crate::audit::run_audit;
use crate::blueprint::{compute_blueprint, BlueprintInput, BlueprintPlan};
use crate::db::Db;
use crate::unifi::{SiteSnapshot, UnifiClient};

const INDEX_HTML: &str = include_str!("../static/index.html");

#[derive(Clone)]
struct AppState {
    db: Db,
    unifi: UnifiClient,
    poll_interval_secs: u64,
}

fn can_track_config_changes(snapshot: &SiteSnapshot) -> bool {
    let v1_ok = snapshot.endpoints_status.devices
        && snapshot.endpoints_status.networks
        && snapshot.endpoints_status.wifi;
    let classic_consistent = !snapshot.classic.enabled || snapshot.classic.connected;
    v1_ok && classic_consistent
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
    let db = Db::open(&db_path);
    let unifi = UnifiClient::from_env();

    let poll_interval_secs: u64 = std::env::var("POLL_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&v| v >= 30)
        .unwrap_or(300);

    let state = AppState {
        db,
        unifi,
        poll_interval_secs,
    };

    if state.unifi.is_configured() {
        let bg_state = state.clone();
        tokio::spawn(async move {
            info!(
                "Collecteur UniFi lecture seule activé (intervalle: {}s, classic_radio={})",
                bg_state.poll_interval_secs,
                bg_state.unifi.is_classic_configured()
            );
            tokio::time::sleep(Duration::from_secs(10)).await;
            let mut ticker =
                tokio::time::interval(Duration::from_secs(bg_state.poll_interval_secs));
            loop {
                ticker.tick().await;
                match bg_state.unifi.fetch_snapshot().await {
                    Ok(snapshot) => {
                        let bp = bg_state.db.latest_blueprint();
                        let report = run_audit(&snapshot, bp.as_ref());
                        bg_state
                            .db
                            .save_audit_snapshot(&report, can_track_config_changes(&snapshot));
                        info!(
                            "Snapshot enregistré : site='{}' score={} devices={} clients={} classic={}",
                            report.site_name,
                            report.health_score,
                            report.summary.devices_total,
                            report.summary.clients_count,
                            snapshot.classic.connected
                        );
                    }
                    Err(err) => warn!("Échec collecte périodique UniFi : {}", err),
                }
            }
        });
    }

    let app = Router::new()
        .route("/", get(index))
        .route("/api/health", get(health))
        .route("/api/unifi/test", get(test_unifi))
        .route("/api/unifi/snapshot", get(unifi_snapshot))
        .route("/api/audit", get(live_audit))
        .route("/api/history", get(audit_history))
        .route("/api/analytics", get(get_analytics))
        .route("/api/blueprint", post(create_blueprint))
        .route("/api/blueprint/latest", get(latest_blueprint))
        .with_state(state);

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    info!(
        "Compagnon UniFi v{} (lecture seule) démarré sur http://{}",
        env!("CARGO_PKG_VERSION"),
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
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "version": env!("CARGO_PKG_VERSION"),
            "mode": "read-only",
            "unifi_configured": state.unifi.is_configured(),
            "classic_radio_configured": state.unifi.is_classic_configured(),
            "poll_interval_secs": state.poll_interval_secs,
            "saved_blueprints": state.db.count_blueprints(),
            "saved_snapshots": state.db.count_snapshots(),
            "detected_config_changes": state.db.count_config_changes()
        })),
    )
}

async fn test_unifi(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    if !state.unifi.is_configured() {
        return (
            StatusCode::OK,
            Json(json!({
                "configured": false,
                "message": "Mode hors-ligne : définis UNIFI_URL et UNIFI_API_KEY dans .env."
            })),
        );
    }

    match state.unifi.test_sites().await {
        Ok((status, body)) if (200..300).contains(&status) => (
            StatusCode::OK,
            Json(json!({
                "configured": true,
                "connected": true,
                "http_status": status,
                "data": body
            })),
        ),
        Ok((status, body)) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "configured": true,
                "connected": false,
                "http_status": status,
                "error": body
            })),
        ),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "configured": true,
                "connected": false,
                "error": err
            })),
        ),
    }
}

async fn unifi_snapshot(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    if !state.unifi.is_configured() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "UniFi non configuré" })),
        );
    }

    match state.unifi.fetch_snapshot().await {
        Ok(snapshot) => (StatusCode::OK, Json(json!(snapshot))),
        Err(err) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": err }))),
    }
}

async fn live_audit(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    if !state.unifi.is_configured() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Configure UNIFI_URL et UNIFI_API_KEY pour lancer un audit." })),
        );
    }

    match state.unifi.fetch_snapshot().await {
        Ok(snapshot) => {
            let bp = state.db.latest_blueprint();
            let report = run_audit(&snapshot, bp.as_ref());
            state
                .db
                .save_audit_snapshot(&report, can_track_config_changes(&snapshot));
            (
                StatusCode::OK,
                Json(json!({
                    "audit": report,
                    "snapshot": snapshot
                })),
            )
        }
        Err(err) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": err }))),
    }
}

async fn audit_history(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    let history = state.db.recent_history(30);
    (StatusCode::OK, Json(json!({ "history": history })))
}

async fn get_analytics(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    let snapshots = state.db.snapshots_last_days_asc(7);
    let changes = state.db.recent_config_changes(10);
    let report = compute_analytics(&snapshots, &changes);
    (StatusCode::OK, Json(json!(report)))
}

async fn create_blueprint(
    State(state): State<AppState>,
    Json(input): Json<BlueprintInput>,
) -> (StatusCode, Json<BlueprintPlan>) {
    let plan = compute_blueprint(&input);
    state.db.save_blueprint(&input, &plan);
    (StatusCode::OK, Json(plan))
}

async fn latest_blueprint(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    match state.db.latest_blueprint() {
        Some((input, plan)) => (
            StatusCode::OK,
            Json(json!({ "found": true, "input": input, "plan": plan })),
        ),
        None => (StatusCode::OK, Json(json!({ "found": false }))),
    }
}
