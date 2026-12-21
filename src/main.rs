mod analytics;
mod assets;
mod audit;
mod blueprint;
mod db;
mod export;
mod http_security;
mod metrics;
mod notify;
mod security;
mod unifi;
mod ws;

use std::net::{IpAddr, SocketAddr};
use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{Path, Query, State},
    http::header::{CONTENT_DISPOSITION, CONTENT_TYPE},
    http::StatusCode,
    middleware,
    response::IntoResponse,
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::analytics::compute_analytics;
use crate::audit::{run_audit, run_audit_lang};
use crate::blueprint::{compute_blueprint_lang, BlueprintInput, BlueprintPlan};
use crate::db::Db;
use crate::export::{normalize_lang, render_markdown_report};
use crate::http_security::{default_loopback_v4, HttpSecurityConfig};
use crate::metrics::render_prometheus;
use crate::notify::Notifier;
use crate::unifi::{SiteSnapshot, UnifiClient};
use crate::ws::{spawn_ws_listener, WsStatus};

#[derive(Clone)]
struct AppState {
    db: Db,
    unifi: UnifiClient,
    notifier: Notifier,
    ws_status: Arc<Mutex<WsStatus>>,
    http_security: HttpSecurityConfig,
    poll_interval_secs: u64,
}

#[derive(Debug, Deserialize, Default)]
struct SiteQuery {
    site: Option<String>,
    lang: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct LangQuery {
    lang: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct ExportQuery {
    format: Option<String>,
    site: Option<String>,
    lang: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateMutePayload {
    site_name: String,
    finding_id: String,
    #[serde(default)]
    reason: String,
    duration_days: Option<i64>,
}

fn resolve_listen_ip() -> (IpAddr, bool) {
    let in_docker = FsPath::new("/.dockerenv").exists();
    let env_opt = |k: &str| {
        std::env::var(k)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let raw = if let Some(ip) = env_opt("LISTEN_IP") {
        ip
    } else if in_docker {
        "0.0.0.0".to_string()
    } else {
        env_opt("BIND_IP").unwrap_or_else(|| "127.0.0.1".to_string())
    };

    let ip = raw.parse::<IpAddr>().unwrap_or_else(|_| {
        warn!("Adresse d'écoute invalide '{}', repli sur 127.0.0.1", raw);
        default_loopback_v4()
    });
    (ip, in_docker)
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
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);

    if std::env::args().any(|a| a == "--healthcheck") {
        let (listen_ip, _) = resolve_listen_ip();
        let host = if listen_ip.is_unspecified() {
            "127.0.0.1".to_string()
        } else if listen_ip.is_ipv6() {
            format!("[{}]", listen_ip)
        } else {
            listen_ip.to_string()
        };
        let url = format!("http://{}:{}/api/health", host, port);
        let ok = match reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
        {
            Ok(client) => client
                .get(&url)
                .send()
                .await
                .is_ok_and(|r| r.status().is_success()),
            Err(_) => false,
        };
        std::process::exit(if ok { 0 } else { 1 });
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "compagnon=info".into()),
        )
        .init();

    for var in [
        "NOTIFY_DISCORD_URL",
        "NOTIFY_NTFY_URL",
        "NOTIFY_GOTIFY_URL",
        "NOTIFY_WEBHOOK_URL",
    ] {
        if let Ok(val) = std::env::var(var) {
            if val.trim().to_ascii_lowercase().starts_with("http://") {
                warn!(
                    "SÉCURITÉ : {} utilise HTTP en clair. Préfère HTTPS pour protéger les alertes et jetons.",
                    var
                );
            }
        }
    }

    let db_path = std::env::var("DB_PATH").unwrap_or_else(|_| "/data/compagnon.db".to_string());
    let db = Db::open(&db_path);
    let unifi = UnifiClient::from_env();
    let notifier = Notifier::from_env();
    let ws_status = Arc::new(Mutex::new(WsStatus::default()));
    let http_security = HttpSecurityConfig::from_env(db.clone());

    let poll_interval_secs: u64 = std::env::var("POLL_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&v| v >= 30)
        .unwrap_or(300);

    let state = AppState {
        db: db.clone(),
        unifi: unifi.clone(),
        notifier: notifier.clone(),
        ws_status: ws_status.clone(),
        http_security: http_security.clone(),
        poll_interval_secs,
    };

    spawn_ws_listener(unifi, db, notifier, ws_status);

    if state.unifi.is_configured() {
        let bg_state = state.clone();
        tokio::spawn(async move {
            info!(
                "Collecteur UniFi activé (intervalle: {}s, mock={}, classic_radio={}, alertes={})",
                bg_state.poll_interval_secs,
                bg_state.unifi.is_mock(),
                bg_state.unifi.is_classic_configured(),
                bg_state.notifier.is_enabled()
            );
            tokio::time::sleep(Duration::from_secs(5)).await;
            let mut ticker =
                tokio::time::interval(Duration::from_secs(bg_state.poll_interval_secs));
            loop {
                ticker.tick().await;
                match bg_state.unifi.fetch_snapshot_cached(None, true).await {
                    Ok((snapshot, _)) => {
                        let bp = bg_state.db.latest_blueprint();
                        let mutes = bg_state.db.active_mutes_map(&snapshot.site_name);
                        let recent_retries = bg_state.db.recent_tx_retries(&snapshot.site_name, 2);
                        let report = run_audit(&snapshot, bp.as_ref(), &mutes, &recent_retries);
                        bg_state
                            .db
                            .save_audit_snapshot(&report, can_track_config_changes(&snapshot));

                        for f in &report.findings {
                            if !f.muted && (f.severity == "critical" || f.severity == "warning") {
                                let key = format!("finding:{}:{}", report.site_name, f.id);
                                bg_state
                                    .notifier
                                    .send(
                                        &key,
                                        &report.site_name,
                                        &f.severity,
                                        &f.title,
                                        &format!("{} (UniFi : {})", f.detail, f.unifi_path),
                                        false,
                                    )
                                    .await;
                            }
                        }

                        let hist = bg_state
                            .db
                            .snapshots_last_days_asc(7, Some(&report.site_name));
                        let changes = bg_state
                            .db
                            .recent_config_changes(5, Some(&report.site_name));
                        let ana = compute_analytics(&hist, &changes);
                        for an in &ana.anomalies {
                            let key = format!("anomaly:{}:{}", report.site_name, an.metric);
                            bg_state
                                .notifier
                                .send(
                                    &key,
                                    &report.site_name,
                                    &an.severity,
                                    &format!("Anomalie statistique : {}", an.metric),
                                    &an.message,
                                    false,
                                )
                                .await;
                        }
                        for ch in &ana.change_impacts {
                            if ch.verdict == "degraded" {
                                let key = format!("change-degraded:{}", ch.id);
                                bg_state
                                    .notifier
                                    .send(
                                        &key,
                                        &report.site_name,
                                        "warning",
                                        "Dégradation détectée après changement UniFi",
                                        &format!(
                                            "{} — score avant {} / après {:?}",
                                            ch.change_summary, ch.score_before, ch.score_after
                                        ),
                                        false,
                                    )
                                    .await;
                            }
                        }

                        info!(
                            "Snapshot enregistré : site='{}' score={} devices={} clients={} muted={}",
                            report.site_name,
                            report.health_score,
                            report.summary.devices_total,
                            report.summary.clients_count,
                            report.summary.muted_count
                        );
                    }
                    Err(err) => warn!("Échec collecte périodique UniFi : {}", err),
                }
            }
        });
    }

    let is_mock = state.unifi.is_mock();
    let auth_routes = Router::new()
        .route("/api/auth/status", get(http_security::auth_status_handler))
        .route("/api/auth/login", post(http_security::login_handler))
        .route("/api/auth/logout", post(http_security::logout_handler))
        .with_state(http_security.clone());

    let app = Router::new()
        .route("/", get(assets::serve_index))
        .route("/metrics", get(prometheus_metrics))
        .route("/api/health", get(health))
        .route("/api/status", get(app_status))
        .route("/api/sites", get(list_sites))
        .route("/api/unifi/test", get(test_unifi))
        .route("/api/unifi/snapshot", get(unifi_snapshot))
        .route("/api/audit", get(live_audit))
        .route("/api/mutes", get(list_mutes).post(create_mute))
        .route("/api/mutes/{finding_id}", delete(remove_mute))
        .route("/api/history", get(audit_history))
        .route("/api/analytics", get(get_analytics))
        .route("/api/events", get(list_events))
        .route("/api/export", get(export_report))
        .route("/api/notify/test", post(test_notify))
        .route("/api/blueprint", post(create_blueprint))
        .route("/api/blueprint/latest", get(latest_blueprint))
        .fallback(assets::serve_spa)
        .with_state(state)
        .merge(auth_routes)
        .layer(middleware::from_fn_with_state(
            http_security.clone(),
            http_security::security_middleware,
        ));

    let (listen_ip, in_docker) = resolve_listen_ip();
    let addr = SocketAddr::from((listen_ip, port));

    if !http_security.app_auth_enabled() && (!listen_ip.is_loopback() || in_docker) {
        warn!(
            "SÉCURITÉ : authentification désactivée (APP_AUTH_PASSWORD vide) sur {}. Définis APP_AUTH_PASSWORD ou restreins l'accès à un réseau local/reverse proxy authentifié.",
            addr
        );
    }

    info!(
        "Compagnon UniFi v{} (lecture seule, mock={}, auth={}, metrics_auth={}) démarré sur http://{}",
        env!("CARGO_PKG_VERSION"),
        is_mock,
        http_security.app_auth_enabled(),
        http_security.metrics_auth_enabled(),
        addr
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("Impossible d'écouter sur le port configuré");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("Erreur serveur HTTP");
}

async fn prometheus_metrics(State(state): State<AppState>) -> impl IntoResponse {
    let ws = state.ws_status.lock().await.clone();
    let body = render_prometheus(&state.db, &ws);
    (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
}

async fn health() -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

async fn app_status(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    let ws = state.ws_status.lock().await.clone();
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "version": env!("CARGO_PKG_VERSION"),
            "mode": if state.unifi.is_mock() { "mock-read-only" } else { "read-only" },
            "mock_mode": state.unifi.is_mock(),
            "unifi_configured": state.unifi.is_configured(),
            "classic_radio_configured": state.unifi.is_classic_configured(),
            "websocket": ws,
            "notifications": state.notifier.channels(),
            "poll_interval_secs": state.poll_interval_secs,
            "saved_blueprints": state.db.count_blueprints(),
            "saved_snapshots": state.db.count_snapshots(),
            "detected_config_changes": state.db.count_config_changes(),
            "realtime_events": state.db.count_events(None),
            "active_mutes": state.db.count_active_mutes(),
            "auth_enabled": state.http_security.app_auth_enabled(),
            "metrics_auth_enabled": state.http_security.metrics_auth_enabled()
        })),
    )
}

async fn list_sites(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    if !state.unifi.is_configured() {
        return (
            StatusCode::OK,
            Json(json!({ "configured": false, "mock": false, "sites": [] })),
        );
    }
    match state.unifi.list_sites().await {
        Ok(sites) => (
            StatusCode::OK,
            Json(json!({
                "configured": true,
                "mock": state.unifi.is_mock(),
                "sites": sites
            })),
        ),
        Err(err) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": err }))),
    }
}

async fn test_unifi(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    if !state.unifi.is_configured() {
        return (
            StatusCode::OK,
            Json(json!({
                "configured": false,
                "message": "Mode hors-ligne : définis UNIFI_URL et UNIFI_API_KEY (ou UNIFI_MOCK=true)."
            })),
        );
    }

    match state.unifi.test_sites().await {
        Ok((status, body)) if (200..300).contains(&status) => (
            StatusCode::OK,
            Json(json!({
                "configured": true,
                "connected": true,
                "mock": state.unifi.is_mock(),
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

async fn unifi_snapshot(
    State(state): State<AppState>,
    Query(q): Query<SiteQuery>,
) -> (StatusCode, Json<Value>) {
    if !state.unifi.is_configured() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "UniFi non configuré" })),
        );
    }

    match state.unifi.fetch_snapshot(q.site.as_deref()).await {
        Ok(snapshot) => (StatusCode::OK, Json(json!(snapshot))),
        Err(err) => (StatusCode::BAD_GATEWAY, Json(json!({ "error": err }))),
    }
}

async fn live_audit(
    State(state): State<AppState>,
    Query(q): Query<SiteQuery>,
) -> (StatusCode, Json<Value>) {
    if !state.unifi.is_configured() {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                json!({ "error": "Configure UNIFI_URL + UNIFI_API_KEY (ou UNIFI_MOCK=true) pour lancer un audit." }),
            ),
        );
    }

    match state
        .unifi
        .fetch_snapshot_cached(q.site.as_deref(), false)
        .await
    {
        Ok((snapshot, from_cache)) => {
            let lang = normalize_lang(q.lang.as_deref());
            let bp = state.db.latest_blueprint().map(|(inp, _)| {
                let plan = compute_blueprint_lang(&inp, lang);
                (inp, plan)
            });
            let mutes = state.db.active_mutes_map(&snapshot.site_name);
            let recent_retries = state.db.recent_tx_retries(&snapshot.site_name, 2);
            let report = run_audit_lang(&snapshot, bp.as_ref(), &mutes, &recent_retries, lang);
            if !from_cache {
                state
                    .db
                    .save_audit_snapshot(&report, can_track_config_changes(&snapshot));
            }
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

async fn list_mutes(
    State(state): State<AppState>,
    Query(q): Query<SiteQuery>,
) -> (StatusCode, Json<Value>) {
    let site_filter = q.site.as_deref().filter(|s| !s.trim().is_empty());
    let mutes = state.db.list_active_mutes(site_filter);
    (StatusCode::OK, Json(json!({ "mutes": mutes })))
}

async fn create_mute(
    State(state): State<AppState>,
    Json(payload): Json<CreateMutePayload>,
) -> (StatusCode, Json<Value>) {
    let site = payload.site_name.trim();
    let finding_id = payload.finding_id.trim();
    if site.is_empty() || finding_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "site_name et finding_id sont requis" })),
        );
    }
    state
        .db
        .upsert_mute(site, finding_id, &payload.reason, payload.duration_days);
    let mutes = state.db.list_active_mutes(Some(site));
    (StatusCode::OK, Json(json!({ "ok": true, "mutes": mutes })))
}

async fn remove_mute(
    State(state): State<AppState>,
    Path(finding_id): Path<String>,
    Query(q): Query<SiteQuery>,
) -> (StatusCode, Json<Value>) {
    let site_filter = q.site.as_deref().filter(|s| !s.trim().is_empty());
    let removed = state.db.delete_mute(site_filter, finding_id.trim());
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "removed": removed })),
    )
}

async fn audit_history(
    State(state): State<AppState>,
    Query(q): Query<SiteQuery>,
) -> (StatusCode, Json<Value>) {
    let site_filter = q.site.as_deref().filter(|s| !s.trim().is_empty());
    let history = state.db.recent_history(30, site_filter);
    (StatusCode::OK, Json(json!({ "history": history })))
}

async fn get_analytics(
    State(state): State<AppState>,
    Query(q): Query<SiteQuery>,
) -> (StatusCode, Json<Value>) {
    let site_filter = q.site.as_deref().filter(|s| !s.trim().is_empty());
    let snapshots = state.db.snapshots_last_days_asc(7, site_filter);
    let changes = state.db.recent_config_changes(10, site_filter);
    let report = compute_analytics(&snapshots, &changes);
    (StatusCode::OK, Json(json!(report)))
}

async fn list_events(
    State(state): State<AppState>,
    Query(q): Query<SiteQuery>,
) -> (StatusCode, Json<Value>) {
    let site_filter = q.site.as_deref().filter(|s| !s.trim().is_empty());
    let ws = state.ws_status.lock().await.clone();
    let events = state.db.recent_events(40, site_filter);
    (
        StatusCode::OK,
        Json(json!({
            "websocket": ws,
            "events": events
        })),
    )
}

async fn export_report(
    State(state): State<AppState>,
    Query(q): Query<ExportQuery>,
) -> impl IntoResponse {
    if !state.unifi.is_configured() {
        return (
            StatusCode::BAD_REQUEST,
            [
                (CONTENT_TYPE, "application/json; charset=utf-8".to_string()),
                (CONTENT_DISPOSITION, "inline".to_string()),
            ],
            json!({ "error": "UniFi non configuré" }).to_string(),
        );
    }

    let snapshot = match state.unifi.fetch_snapshot(q.site.as_deref()).await {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::BAD_GATEWAY,
                [
                    (CONTENT_TYPE, "application/json; charset=utf-8".to_string()),
                    (CONTENT_DISPOSITION, "inline".to_string()),
                ],
                json!({ "error": err }).to_string(),
            );
        }
    };

    let lang = normalize_lang(q.lang.as_deref());
    let bp = state.db.latest_blueprint().map(|(inp, _)| {
        let plan = compute_blueprint_lang(&inp, lang);
        (inp, plan)
    });
    let mutes = state.db.active_mutes_map(&snapshot.site_name);
    let recent_retries = state.db.recent_tx_retries(&snapshot.site_name, 2);
    let audit = run_audit_lang(&snapshot, bp.as_ref(), &mutes, &recent_retries, lang);
    let hist = state.db.snapshots_last_days_asc(7, Some(&audit.site_name));
    let changes = state.db.recent_config_changes(10, Some(&audit.site_name));
    let analytics = compute_analytics(&hist, &changes);
    let events = state.db.recent_events(25, Some(&audit.site_name));

    let slug: String = audit
        .site_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();

    let fmt = q.format.as_deref().unwrap_or("md");
    if fmt.eq_ignore_ascii_case("json") {
        let body = serde_json::to_string_pretty(&json!({
            "version": env!("CARGO_PKG_VERSION"),
            "audit": audit,
            "blueprint": bp,
            "analytics": analytics,
            "events": events
        }))
        .unwrap_or_else(|_| "{}".to_string());
        return (
            StatusCode::OK,
            [
                (CONTENT_TYPE, "application/json; charset=utf-8".to_string()),
                (
                    CONTENT_DISPOSITION,
                    format!("attachment; filename=\"compagnon-audit-{}.json\"", slug),
                ),
            ],
            body,
        );
    }

    let md = render_markdown_report(&audit, bp.as_ref(), &analytics, &events, lang);
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/markdown; charset=utf-8".to_string()),
            (
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"compagnon-audit-{}.md\"", slug),
            ),
        ],
        md,
    )
}

async fn test_notify(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    if !state.notifier.is_enabled() {
        return (
            StatusCode::OK,
            Json(json!({
                "enabled": false,
                "message": "Aucun canal d'alerte configuré. Définis NOTIFY_DISCORD_URL, NOTIFY_NTFY_URL, NOTIFY_GOTIFY_URL+TOKEN ou NOTIFY_WEBHOOK_URL dans .env."
            })),
        );
    }

    let res = state
        .notifier
        .send(
            "manual-test",
            "Test",
            "info",
            "Notification de test",
            "Compagnon UniFi (lecture seule) est bien connecté à ton canal d'alertes.",
            true,
        )
        .await;

    (
        StatusCode::OK,
        Json(json!({
            "enabled": true,
            "delivered": res.delivered,
            "errors": res.errors
        })),
    )
}

async fn create_blueprint(
    State(state): State<AppState>,
    Query(q): Query<LangQuery>,
    Json(input): Json<BlueprintInput>,
) -> (StatusCode, Json<BlueprintPlan>) {
    let lang = normalize_lang(q.lang.as_deref());
    let plan = compute_blueprint_lang(&input, lang);
    state.db.save_blueprint(&input, &plan);
    (StatusCode::OK, Json(plan))
}

async fn latest_blueprint(
    State(state): State<AppState>,
    Query(q): Query<LangQuery>,
) -> (StatusCode, Json<Value>) {
    let lang = normalize_lang(q.lang.as_deref());
    match state.db.latest_blueprint() {
        Some((input, _)) => {
            let plan = compute_blueprint_lang(&input, lang);
            (
                StatusCode::OK,
                Json(json!({ "found": true, "input": input, "plan": plan })),
            )
        }
        None => (StatusCode::OK, Json(json!({ "found": false }))),
    }
}
