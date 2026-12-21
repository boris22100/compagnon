use std::fmt::Write;

use crate::analytics::AnalyticsReport;
use crate::audit::AuditReport;
use crate::blueprint::{BlueprintInput, BlueprintPlan};
use crate::db::RealtimeEventRow;

pub fn render_markdown_report(
    audit: &AuditReport,
    blueprint: Option<&(BlueprintInput, BlueprintPlan)>,
    analytics: &AnalyticsReport,
    events: &[RealtimeEventRow],
) -> String {
    let mut md = String::with_capacity(4096);

    let _ = writeln!(md, "# Rapport Compagnon UniFi — {}", audit.site_name);
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- **Version Compagnon :** v{}",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(ref ver) = audit.application_version {
        let _ = writeln!(md, "- **UniFi Network :** {}", ver);
    }
    let _ = writeln!(md, "- **Score de santé :** **{}/100**", audit.health_score);
    let _ = writeln!(
        md,
        "- **Résumé :** {} équipement(s) ({} AP) • {} clients • {} réseaux • {} SSID actifs",
        audit.summary.devices_total,
        audit.summary.aps_count,
        audit.summary.clients_count,
        audit.summary.networks_count,
        audit.summary.wifi_enabled_count
    );
    if let Some(r) = audit.summary.max_tx_retries_pct {
        let _ = writeln!(md, "- **TX Retries max :** {:.1}%", r);
    }
    if let Some(sig) = audit.summary.avg_signal_dbm {
        let _ = writeln!(md, "- **Signal Wi-Fi moyen :** {:.1} dBm", sig);
    }

    let _ = writeln!(md, "\n## Constats d'audit\n");
    let _ = writeln!(md, "| Sévérité | Catégorie | Constat | Chemin UniFi |");
    let _ = writeln!(md, "|---|---|---|---|");
    for f in &audit.findings {
        let sev = if f.muted {
            format!("{} (ignoré)", f.severity)
        } else {
            f.severity.clone()
        };
        let _ = writeln!(
            md,
            "| `{}` | {} | **{}** — {} | `{}` |",
            sev,
            f.category,
            f.title.replace('|', "/"),
            f.detail.replace('|', "/"),
            f.unifi_path.replace('|', "/")
        );
    }

    if !audit.checklist.is_empty() {
        let _ = writeln!(md, "\n## Checklist d'installation & conformité\n");
        let _ = writeln!(md, "| Statut | Contrôle | Preuve | Chemin UniFi |");
        let _ = writeln!(md, "|---|---|---|---|");
        for c in &audit.checklist {
            let badge = match c.status.as_str() {
                "pass" => "OK",
                "fail" => "A FAIRE",
                _ => "MANUEL",
            };
            let _ = writeln!(
                md,
                "| **{}** | {} | {} | `{}` |",
                badge,
                c.title.replace('|', "/"),
                c.evidence.replace('|', "/"),
                c.unifi_path.replace('|', "/")
            );
        }
    }

    if let Some((input, plan)) = blueprint {
        let _ = writeln!(md, "\n## Plan cible (Entonnoir v2)\n");
        let _ = writeln!(
            md,
            "- **Surface :** {} m² ({} niveau(x), cloisons `{}`)",
            input.surface_m2, input.floors, input.wall_material
        );
        let _ = writeln!(
            md,
            "- **Volume prévu :** {} clients (dont {} IoT, {} caméras)",
            input.clients_total, input.iot_devices, input.camera_count
        );
        let _ = writeln!(md, "- **AP recommandés :** {}", plan.recommended_aps);

        if !plan.vlan_specs.is_empty() {
            let _ = writeln!(md, "\n### Plan d'adressage VLAN\n");
            let _ = writeln!(md, "| VLAN | Zone | CIDR | Usage |");
            let _ = writeln!(md, "|---|---|---|---|");
            for v in &plan.vlan_specs {
                let _ = writeln!(
                    md,
                    "| {} | {} | `{}` | {} |",
                    v.id, v.name, v.cidr, v.purpose
                );
            }
        }

        if !plan.firewall_rules.is_empty() {
            let _ = writeln!(md, "\n### Matrice Firewall inter-VLAN\n");
            for rule in &plan.firewall_rules {
                let _ = writeln!(md, "- {}", rule);
            }
        }

        if !plan.radio_notes.is_empty() {
            let _ = writeln!(md, "\n### Recommandations Radio & Architecture\n");
            for note in &plan.radio_notes {
                let _ = writeln!(md, "- {}", note);
            }
        }
    }

    let _ = writeln!(md, "\n## Apprentissage continu (7 jours)\n");
    let _ = writeln!(
        md,
        "- **Échantillons :** {} (baseline active : {})",
        analytics.sample_count,
        if analytics.baseline_ready {
            "oui"
        } else {
            "collecte en cours"
        }
    );
    if !analytics.anomalies.is_empty() {
        let _ = writeln!(md, "\n### Anomalies Z-score\n");
        for an in &analytics.anomalies {
            let _ = writeln!(md, "- **[{}]** {}", an.severity, an.message);
        }
    }
    if !analytics.change_impacts.is_empty() {
        let _ = writeln!(md, "\n### Changements de configuration (Avant / Après)\n");
        for ch in &analytics.change_impacts {
            let _ = writeln!(
                md,
                "- `{}` — {} : verdict **{}** (score {} -> {:?})",
                ch.created_at, ch.change_summary, ch.verdict, ch.score_before, ch.score_after
            );
        }
    }

    if !events.is_empty() {
        let _ = writeln!(md, "\n## Événements temps réel récents (WebSocket)\n");
        for ev in events.iter().take(15) {
            let _ = writeln!(
                md,
                "- `{}` **[{} / {}]** {} — {}",
                ev.created_at, ev.severity, ev.kind, ev.title, ev.detail
            );
        }
    }

    md
}
