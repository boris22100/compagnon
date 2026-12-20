use std::fmt::Write;

use crate::analytics::compute_analytics;
use crate::db::Db;
use crate::ws::WsStatus;

fn esc_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
}

pub fn render_prometheus(db: &Db, ws: &WsStatus) -> String {
    let mut out = String::with_capacity(2048);

    let _ = writeln!(
        out,
        "# HELP compagnon_up Etat du service Compagnon UniFi (1 = actif)"
    );
    let _ = writeln!(out, "# TYPE compagnon_up gauge");
    let _ = writeln!(out, "compagnon_up 1");

    let _ = writeln!(
        out,
        "# HELP compagnon_ws_connected Etat du flux WebSocket UniFi (1 = connecte)"
    );
    let _ = writeln!(out, "# TYPE compagnon_ws_connected gauge");
    let _ = writeln!(
        out,
        "compagnon_ws_connected {}",
        if ws.connected { 1 } else { 0 }
    );

    let _ = writeln!(
        out,
        "# HELP compagnon_ws_messages_total Messages WebSocket recus depuis le demarrage"
    );
    let _ = writeln!(out, "# TYPE compagnon_ws_messages_total counter");
    let _ = writeln!(out, "compagnon_ws_messages_total {}", ws.messages_received);

    let _ = writeln!(
        out,
        "# HELP compagnon_blueprints_total Nombre de plans cibles enregistres"
    );
    let _ = writeln!(out, "# TYPE compagnon_blueprints_total gauge");
    let _ = writeln!(
        out,
        "compagnon_blueprints_total {}",
        db.count_blueprints().max(0)
    );

    let _ = writeln!(
        out,
        "# HELP compagnon_snapshots_total Nombre total de snapshots d'audit en SQLite"
    );
    let _ = writeln!(out, "# TYPE compagnon_snapshots_total gauge");
    let _ = writeln!(
        out,
        "compagnon_snapshots_total {}",
        db.count_snapshots().max(0)
    );

    let latest_per_site = db.latest_snapshot_per_site();
    if !latest_per_site.is_empty() {
        let _ = writeln!(
            out,
            "# HELP compagnon_health_score Score de sante UniFi (0-100)"
        );
        let _ = writeln!(out, "# TYPE compagnon_health_score gauge");
        for snap in &latest_per_site {
            let site = esc_label(&snap.site_name);
            let _ = writeln!(
                out,
                "compagnon_health_score{{site=\"{}\"}} {}",
                site, snap.health_score
            );
        }

        let _ = writeln!(
            out,
            "# HELP compagnon_devices_total Equipements UniFi adoptes"
        );
        let _ = writeln!(out, "# TYPE compagnon_devices_total gauge");
        for snap in &latest_per_site {
            let site = esc_label(&snap.site_name);
            let _ = writeln!(
                out,
                "compagnon_devices_total{{site=\"{}\"}} {}",
                site, snap.devices_total
            );
        }

        let _ = writeln!(out, "# HELP compagnon_aps_total Points d'acces detectes");
        let _ = writeln!(out, "# TYPE compagnon_aps_total gauge");
        for snap in &latest_per_site {
            let site = esc_label(&snap.site_name);
            let _ = writeln!(
                out,
                "compagnon_aps_total{{site=\"{}\"}} {}",
                site, snap.aps_count
            );
        }

        let _ = writeln!(out, "# HELP compagnon_clients_total Clients actifs");
        let _ = writeln!(out, "# TYPE compagnon_clients_total gauge");
        for snap in &latest_per_site {
            let site = esc_label(&snap.site_name);
            let _ = writeln!(
                out,
                "compagnon_clients_total{{site=\"{}\"}} {}",
                site, snap.clients_count
            );
        }

        let _ = writeln!(
            out,
            "# HELP compagnon_sticky_clients_total Clients faibles (< -75 dBm)"
        );
        let _ = writeln!(out, "# TYPE compagnon_sticky_clients_total gauge");
        for snap in &latest_per_site {
            let site = esc_label(&snap.site_name);
            let _ = writeln!(
                out,
                "compagnon_sticky_clients_total{{site=\"{}\"}} {}",
                site, snap.sticky_clients_count
            );
        }

        let _ = writeln!(
            out,
            "# HELP compagnon_findings_total Anomalies d'audit par severite"
        );
        let _ = writeln!(out, "# TYPE compagnon_findings_total gauge");
        for snap in &latest_per_site {
            let site = esc_label(&snap.site_name);
            let _ = writeln!(
                out,
                "compagnon_findings_total{{site=\"{}\",severity=\"critical\"}} {}",
                site, snap.critical_count
            );
            let _ = writeln!(
                out,
                "compagnon_findings_total{{site=\"{}\",severity=\"warning\"}} {}",
                site, snap.warning_count
            );
        }

        let _ = writeln!(
            out,
            "# HELP compagnon_tx_retries_max_pct Pourcentage max de TX retries"
        );
        let _ = writeln!(out, "# TYPE compagnon_tx_retries_max_pct gauge");
        for snap in &latest_per_site {
            if let Some(v) = snap.max_tx_retries_pct {
                let site = esc_label(&snap.site_name);
                let _ = writeln!(
                    out,
                    "compagnon_tx_retries_max_pct{{site=\"{}\"}} {:.2}",
                    site, v
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP compagnon_avg_signal_dbm Signal Wi-Fi moyen en dBm"
        );
        let _ = writeln!(out, "# TYPE compagnon_avg_signal_dbm gauge");
        for snap in &latest_per_site {
            if let Some(v) = snap.avg_signal_dbm {
                let site = esc_label(&snap.site_name);
                let _ = writeln!(
                    out,
                    "compagnon_avg_signal_dbm{{site=\"{}\"}} {:.2}",
                    site, v
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP compagnon_avg_channel_util_pct Utilisation moyenne des canaux en pourcent"
        );
        let _ = writeln!(out, "# TYPE compagnon_avg_channel_util_pct gauge");
        for snap in &latest_per_site {
            if let Some(v) = snap.avg_channel_util_pct {
                let site = esc_label(&snap.site_name);
                let _ = writeln!(
                    out,
                    "compagnon_avg_channel_util_pct{{site=\"{}\"}} {:.2}",
                    site, v
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP compagnon_anomalies_total Anomalies statistiques Z-score actives"
        );
        let _ = writeln!(out, "# TYPE compagnon_anomalies_total gauge");
        for snap in &latest_per_site {
            let hist = db.snapshots_last_days_asc(7, Some(&snap.site_name));
            let changes = db.recent_config_changes(10, Some(&snap.site_name));
            let ana = compute_analytics(&hist, &changes);
            let site = esc_label(&snap.site_name);
            let _ = writeln!(
                out,
                "compagnon_anomalies_total{{site=\"{}\"}} {}",
                site,
                ana.anomalies.len()
            );
        }
    }

    let event_counts = db.event_counts_by_kind();
    if !event_counts.is_empty() {
        let _ = writeln!(
            out,
            "# HELP compagnon_realtime_events_total Evenements temps reel enregistres (14j)"
        );
        let _ = writeln!(out, "# TYPE compagnon_realtime_events_total gauge");
        for (kind, count) in event_counts {
            let _ = writeln!(
                out,
                "compagnon_realtime_events_total{{kind=\"{}\"}} {}",
                esc_label(&kind),
                count
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_basic_prometheus_metrics() {
        let db = Db::open_in_memory();
        let ws = WsStatus {
            enabled: true,
            connected: true,
            mock: false,
            messages_received: 12,
            events_detected: 1,
            last_error: None,
        };
        let text = render_prometheus(&db, &ws);
        assert!(text.contains("compagnon_up 1"));
        assert!(text.contains("compagnon_ws_connected 1"));
        assert!(text.contains("compagnon_ws_messages_total 12"));
    }
}
