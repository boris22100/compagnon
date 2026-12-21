use std::fmt::Write;

use crate::analytics::AnalyticsReport;
use crate::audit::AuditReport;
use crate::blueprint::{BlueprintInput, BlueprintPlan};
use crate::db::RealtimeEventRow;

pub fn normalize_lang(raw: Option<&str>) -> &'static str {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("en") => "en",
        Some("es") => "es",
        _ => "fr",
    }
}

struct ExportStrings {
    report_title: &'static str,
    version_lbl: &'static str,
    health_score_lbl: &'static str,
    summary_lbl: &'static str,
    devices_word: &'static str,
    clients_word: &'static str,
    networks_word: &'static str,
    ssids_word: &'static str,
    retries_lbl: &'static str,
    signal_lbl: &'static str,
    findings_sec: &'static str,
    col_severity: &'static str,
    col_category: &'static str,
    col_finding: &'static str,
    col_unifi_path: &'static str,
    muted_tag: &'static str,
    checklist_sec: &'static str,
    col_status: &'static str,
    col_check: &'static str,
    col_evidence: &'static str,
    chk_todo: &'static str,
    chk_manual: &'static str,
    blueprint_sec: &'static str,
    area_lbl: &'static str,
    floors_word: &'static str,
    walls_word: &'static str,
    volume_lbl: &'static str,
    iot_word: &'static str,
    cameras_word: &'static str,
    rec_aps_lbl: &'static str,
    vlan_sec: &'static str,
    col_zone: &'static str,
    col_purpose: &'static str,
    fw_sec: &'static str,
    radio_sec: &'static str,
    analytics_sec: &'static str,
    samples_lbl: &'static str,
    baseline_lbl: &'static str,
    yes_word: &'static str,
    collecting_word: &'static str,
    anomalies_sec: &'static str,
    changes_sec: &'static str,
    verdict_word: &'static str,
    score_word: &'static str,
    events_sec: &'static str,
}

impl ExportStrings {
    fn for_lang(lang: &str) -> Self {
        match lang {
            "en" => Self {
                report_title: "Compagnon UniFi Report",
                version_lbl: "Compagnon version",
                health_score_lbl: "Health score",
                summary_lbl: "Summary",
                devices_word: "device(s)",
                clients_word: "clients",
                networks_word: "networks",
                ssids_word: "active SSIDs",
                retries_lbl: "Max TX Retries",
                signal_lbl: "Average Wi-Fi signal",
                findings_sec: "Audit Findings",
                col_severity: "Severity",
                col_category: "Category",
                col_finding: "Finding",
                col_unifi_path: "UniFi Path",
                muted_tag: "snoozed",
                checklist_sec: "Deployment & Compliance Checklist",
                col_status: "Status",
                col_check: "Check",
                col_evidence: "Evidence",
                chk_todo: "TO DO",
                chk_manual: "MANUAL",
                blueprint_sec: "Target Blueprint (v2)",
                area_lbl: "Area",
                floors_word: "floor(s)",
                walls_word: "walls",
                volume_lbl: "Planned volume",
                iot_word: "IoT",
                cameras_word: "cameras",
                rec_aps_lbl: "Recommended APs",
                vlan_sec: "VLAN Addressing Plan",
                col_zone: "Zone",
                col_purpose: "Purpose",
                fw_sec: "Inter-VLAN Firewall Matrix",
                radio_sec: "Radio & Architecture Recommendations",
                analytics_sec: "Continuous Learning (7 days)",
                samples_lbl: "Samples",
                baseline_lbl: "baseline ready",
                yes_word: "yes",
                collecting_word: "collecting",
                anomalies_sec: "Z-score Anomalies",
                changes_sec: "Configuration Changes (Before / After)",
                verdict_word: "verdict",
                score_word: "score",
                events_sec: "Recent Realtime Events (WebSocket)",
            },
            "es" => Self {
                report_title: "Informe Compagnon UniFi",
                version_lbl: "Versión Compagnon",
                health_score_lbl: "Puntuación de salud",
                summary_lbl: "Resumen",
                devices_word: "dispositivo(s)",
                clients_word: "clientes",
                networks_word: "redes",
                ssids_word: "SSID activos",
                retries_lbl: "TX Retries máx.",
                signal_lbl: "Señal Wi-Fi media",
                findings_sec: "Hallazgos de auditoría",
                col_severity: "Severidad",
                col_category: "Categoría",
                col_finding: "Hallazgo",
                col_unifi_path: "Ruta UniFi",
                muted_tag: "silenciado",
                checklist_sec: "Checklist de instalación y conformidad",
                col_status: "Estado",
                col_check: "Control",
                col_evidence: "Evidencia",
                chk_todo: "PENDIENTE",
                chk_manual: "MANUAL",
                blueprint_sec: "Plan objetivo (v2)",
                area_lbl: "Superficie",
                floors_word: "planta(s)",
                walls_word: "paredes",
                volume_lbl: "Volumen previsto",
                iot_word: "IoT",
                cameras_word: "cámaras",
                rec_aps_lbl: "AP recomendados",
                vlan_sec: "Plan de direccionamiento VLAN",
                col_zone: "Zona",
                col_purpose: "Uso",
                fw_sec: "Matriz Firewall inter-VLAN",
                radio_sec: "Recomendaciones de Radio y Arquitectura",
                analytics_sec: "Aprendizaje continuo (7 días)",
                samples_lbl: "Muestras",
                baseline_lbl: "línea base activa",
                yes_word: "sí",
                collecting_word: "recopilando",
                anomalies_sec: "Anomalías Z-score",
                changes_sec: "Cambios de configuración (Antes / Después)",
                verdict_word: "veredicto",
                score_word: "puntuación",
                events_sec: "Eventos recientes en tiempo real (WebSocket)",
            },
            _ => Self {
                report_title: "Rapport Compagnon UniFi",
                version_lbl: "Version Compagnon",
                health_score_lbl: "Score de santé",
                summary_lbl: "Résumé",
                devices_word: "équipement(s)",
                clients_word: "clients",
                networks_word: "réseaux",
                ssids_word: "SSID actifs",
                retries_lbl: "TX Retries max",
                signal_lbl: "Signal Wi-Fi moyen",
                findings_sec: "Constats d'audit",
                col_severity: "Sévérité",
                col_category: "Catégorie",
                col_finding: "Constat",
                col_unifi_path: "Chemin UniFi",
                muted_tag: "ignoré",
                checklist_sec: "Checklist d'installation & conformité",
                col_status: "Statut",
                col_check: "Contrôle",
                col_evidence: "Preuve",
                chk_todo: "A FAIRE",
                chk_manual: "MANUEL",
                blueprint_sec: "Plan cible (Entonnoir v2)",
                area_lbl: "Surface",
                floors_word: "niveau(x)",
                walls_word: "cloisons",
                volume_lbl: "Volume prévu",
                iot_word: "IoT",
                cameras_word: "caméras",
                rec_aps_lbl: "AP recommandés",
                vlan_sec: "Plan d'adressage VLAN",
                col_zone: "Zone",
                col_purpose: "Usage",
                fw_sec: "Matrice Firewall inter-VLAN",
                radio_sec: "Recommandations Radio & Architecture",
                analytics_sec: "Apprentissage continu (7 jours)",
                samples_lbl: "Échantillons",
                baseline_lbl: "baseline active",
                yes_word: "oui",
                collecting_word: "collecte en cours",
                anomalies_sec: "Anomalies Z-score",
                changes_sec: "Changements de configuration (Avant / Après)",
                verdict_word: "verdict",
                score_word: "score",
                events_sec: "Événements temps réel récents (WebSocket)",
            },
        }
    }
}

pub fn render_markdown_report(
    audit: &AuditReport,
    blueprint: Option<&(BlueprintInput, BlueprintPlan)>,
    analytics: &AnalyticsReport,
    events: &[RealtimeEventRow],
    lang: &str,
) -> String {
    let l = ExportStrings::for_lang(lang);
    let mut md = String::with_capacity(4096);

    let _ = writeln!(md, "# {} — {}", l.report_title, audit.site_name);
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- **{} :** v{}",
        l.version_lbl,
        env!("CARGO_PKG_VERSION")
    );
    if let Some(ref ver) = audit.application_version {
        let _ = writeln!(md, "- **UniFi Network :** {}", ver);
    }
    let _ = writeln!(
        md,
        "- **{} :** **{}/100**",
        l.health_score_lbl, audit.health_score
    );
    let _ = writeln!(
        md,
        "- **{} :** {} {} ({} AP) • {} {} • {} {} • {} {}",
        l.summary_lbl,
        audit.summary.devices_total,
        l.devices_word,
        audit.summary.aps_count,
        audit.summary.clients_count,
        l.clients_word,
        audit.summary.networks_count,
        l.networks_word,
        audit.summary.wifi_enabled_count,
        l.ssids_word
    );
    if let Some(r) = audit.summary.max_tx_retries_pct {
        let _ = writeln!(md, "- **{} :** {:.1}%", l.retries_lbl, r);
    }
    if let Some(sig) = audit.summary.avg_signal_dbm {
        let _ = writeln!(md, "- **{} :** {:.1} dBm", l.signal_lbl, sig);
    }

    let _ = writeln!(md, "\n## {}\n", l.findings_sec);
    let _ = writeln!(
        md,
        "| {} | {} | {} | {} |",
        l.col_severity, l.col_category, l.col_finding, l.col_unifi_path
    );
    let _ = writeln!(md, "|---|---|---|---|");
    for f in &audit.findings {
        let sev = if f.muted {
            format!("{} ({})", f.severity, l.muted_tag)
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
        let _ = writeln!(md, "\n## {}\n", l.checklist_sec);
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} |",
            l.col_status, l.col_check, l.col_evidence, l.col_unifi_path
        );
        let _ = writeln!(md, "|---|---|---|---|");
        for c in &audit.checklist {
            let badge = match c.status.as_str() {
                "pass" => "OK",
                "fail" => l.chk_todo,
                _ => l.chk_manual,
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
        let _ = writeln!(md, "\n## {}\n", l.blueprint_sec);
        let _ = writeln!(
            md,
            "- **{} :** {} m² ({} {}, {} `{}`)",
            l.area_lbl,
            input.surface_m2,
            input.floors,
            l.floors_word,
            l.walls_word,
            input.wall_material
        );
        let _ = writeln!(
            md,
            "- **{} :** {} {} ({} {}, {} {})",
            l.volume_lbl,
            input.clients_total,
            l.clients_word,
            input.iot_devices,
            l.iot_word,
            input.camera_count,
            l.cameras_word
        );
        let _ = writeln!(md, "- **{} :** {}", l.rec_aps_lbl, plan.recommended_aps);

        if !plan.vlan_specs.is_empty() {
            let _ = writeln!(md, "\n### {}\n", l.vlan_sec);
            let _ = writeln!(md, "| VLAN | {} | CIDR | {} |", l.col_zone, l.col_purpose);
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
            let _ = writeln!(md, "\n### {}\n", l.fw_sec);
            for rule in &plan.firewall_rules {
                let _ = writeln!(md, "- {}", rule);
            }
        }

        if !plan.radio_notes.is_empty() {
            let _ = writeln!(md, "\n### {}\n", l.radio_sec);
            for note in &plan.radio_notes {
                let _ = writeln!(md, "- {}", note);
            }
        }
    }

    let _ = writeln!(md, "\n## {}\n", l.analytics_sec);
    let _ = writeln!(
        md,
        "- **{} :** {} ({} : {})",
        l.samples_lbl,
        analytics.sample_count,
        l.baseline_lbl,
        if analytics.baseline_ready {
            l.yes_word
        } else {
            l.collecting_word
        }
    );
    if !analytics.anomalies.is_empty() {
        let _ = writeln!(md, "\n### {}\n", l.anomalies_sec);
        for an in &analytics.anomalies {
            let _ = writeln!(md, "- **[{}]** {}", an.severity, an.message);
        }
    }
    if !analytics.change_impacts.is_empty() {
        let _ = writeln!(md, "\n### {}\n", l.changes_sec);
        for ch in &analytics.change_impacts {
            let _ = writeln!(
                md,
                "- `{}` — {} : {} **{}** ({} {} -> {:?})",
                ch.created_at,
                ch.change_summary,
                l.verdict_word,
                ch.verdict,
                l.score_word,
                ch.score_before,
                ch.score_after
            );
        }
    }

    if !events.is_empty() {
        let _ = writeln!(md, "\n## {}\n", l.events_sec);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_supported_locales() {
        assert_eq!(normalize_lang(Some("fr")), "fr");
        assert_eq!(normalize_lang(Some("EN")), "en");
        assert_eq!(normalize_lang(Some(" es ")), "es");
        assert_eq!(normalize_lang(Some("de")), "fr");
        assert_eq!(normalize_lang(None), "fr");
    }

    #[test]
    fn provides_distinct_strings_per_locale() {
        let fr = ExportStrings::for_lang("fr");
        let en = ExportStrings::for_lang("en");
        let es = ExportStrings::for_lang("es");

        assert_eq!(fr.report_title, "Rapport Compagnon UniFi");
        assert_eq!(en.report_title, "Compagnon UniFi Report");
        assert_eq!(es.report_title, "Informe Compagnon UniFi");
        assert_eq!(en.chk_todo, "TO DO");
        assert_eq!(es.chk_todo, "PENDIENTE");
    }
}
