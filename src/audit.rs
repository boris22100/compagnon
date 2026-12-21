use std::collections::HashMap;

use serde::Serialize;

use crate::blueprint::{BlueprintInput, BlueprintPlan, ChecklistItem};
use crate::db::MutedFindingRow;
use crate::security::{find_sensitive_port, is_likely_iot, is_main_network};
use crate::unifi::SiteSnapshot;

#[derive(Debug, Clone, Serialize)]
pub struct AuditFinding {
    pub id: String,
    pub severity: String, // "critical", "warning", "info", "ok"
    pub category: String, // "devices", "wifi", "radio", "vlans", "security", "blueprint"
    pub title: String,
    pub detail: String,
    pub unifi_path: String,
    pub muted: bool,
    pub mute_reason: Option<String>,
    pub mute_expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChecklistEvaluation {
    pub id: String,
    pub title: String,
    pub category: String,
    pub expected: String,
    pub unifi_path: String,
    pub status: String, // "pass", "fail", "manual"
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditSummary {
    pub devices_total: usize,
    pub devices_online: usize,
    pub aps_count: usize,
    pub networks_count: usize,
    pub wifi_enabled_count: usize,
    pub clients_count: usize,
    pub critical_count: usize,
    pub warning_count: usize,
    pub muted_count: usize,
    pub max_tx_retries_pct: Option<f64>,
    pub smoothed_tx_retries_pct: Option<f64>,
    pub avg_signal_dbm: Option<f64>,
    pub avg_channel_util_pct: Option<f64>,
    pub sticky_clients_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub site_name: String,
    pub application_version: Option<String>,
    pub health_score: u8,
    pub blueprint_active: bool,
    pub config_hash: String,
    pub config_summary: String,
    pub summary: AuditSummary,
    pub findings: Vec<AuditFinding>,
    pub checklist: Vec<ChecklistEvaluation>,
}

fn pick<'a>(lang: &str, fr: &'a str, en: &'a str, es: &'a str) -> &'a str {
    match lang {
        "en" => en,
        "es" => es,
        _ => fr,
    }
}

fn wall_label<'a>(wall: &'a str, lang: &str) -> &'a str {
    match (wall.to_ascii_lowercase().as_str(), lang) {
        ("placo", "en") => "drywall/wood",
        ("placo", "es") => "pladur/madera",
        ("brique", "en") => "brick/plaster",
        ("brique", "es") => "ladrillo/yeso",
        ("beton", "en") => "concrete/stone",
        ("beton", "es") => "hormigón/piedra",
        _ => wall,
    }
}

fn mk_finding(
    id: impl Into<String>,
    severity: impl Into<String>,
    category: impl Into<String>,
    title: impl Into<String>,
    detail: impl Into<String>,
    unifi_path: impl Into<String>,
) -> AuditFinding {
    AuditFinding {
        id: id.into(),
        severity: severity.into(),
        category: category.into(),
        title: title.into(),
        detail: detail.into(),
        unifi_path: unifi_path.into(),
        muted: false,
        mute_reason: None,
        mute_expires_at: None,
    }
}

pub fn compute_config_hash(snapshot: &SiteSnapshot) -> (String, String) {
    let mut parts: Vec<String> = Vec::new();

    let mut devs: Vec<String> = snapshot
        .devices
        .iter()
        .map(|d| format!("dev:{}:{}:{}", d.id, d.model, d.is_ap))
        .collect();
    devs.sort();

    let mut nets: Vec<String> = snapshot
        .networks
        .iter()
        .map(|n| format!("net:{}:{}:{:?}:{}", n.id, n.name, n.vlan_id, n.enabled))
        .collect();
    nets.sort();

    let mut wifis: Vec<String> = snapshot
        .wifis
        .iter()
        .map(|w| {
            let mut freqs = w.frequencies_ghz.clone();
            freqs.sort();
            format!(
                "wifi:{}:{}:{}:{}:{:?}:{:?}:{}",
                w.id,
                w.name,
                w.enabled,
                w.security_type,
                w.client_isolation,
                w.hide_name,
                freqs.join(",")
            )
        })
        .collect();
    wifis.sort();

    parts.extend(devs);
    parts.extend(nets);
    parts.extend(wifis);

    if snapshot.classic.connected {
        let mut radios: Vec<String> = snapshot
            .classic
            .radios
            .iter()
            .map(|r| {
                format!(
                    "rad:{}:{}:{:?}:{:?}:{}",
                    r.device_mac, r.band, r.channel, r.width_mhz, r.tx_power_mode
                )
            })
            .collect();
        radios.sort();
        parts.extend(radios);

        let active_pfs = snapshot
            .security
            .port_forwards
            .iter()
            .filter(|pf| pf.enabled)
            .count();
        parts.push(format!(
            "sec:upnp={:?}:pf={}",
            snapshot.security.upnp_enabled, active_pfs
        ));
    }

    let mut hash: u64 = 0xcbf29ce484222325;
    for b in parts.join("|").as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }

    let aps = snapshot.devices.iter().filter(|d| d.is_ap).count();
    let ssids = snapshot.wifis.iter().filter(|w| w.enabled).count();
    let mut channels: Vec<String> = snapshot
        .classic
        .radios
        .iter()
        .filter_map(|r| r.channel.map(|c| format!("{}@ch{}", r.band, c)))
        .collect();
    channels.sort();

    let summary = if channels.is_empty() {
        format!(
            "AP:{} | VLANs:{} | SSIDs:{}",
            aps,
            snapshot.networks.len(),
            ssids
        )
    } else {
        format!(
            "AP:{} | VLANs:{} | SSIDs:{} | Radios:[{}]",
            aps,
            snapshot.networks.len(),
            ssids,
            channels.join(", ")
        )
    };

    (format!("{:016x}", hash), summary)
}

fn best_24ghz_channel(neighbors: &[crate::unifi::NeighborAp]) -> u32 {
    let candidates = [1u32, 6, 11];
    *candidates
        .iter()
        .min_by_key(|&&ch| {
            neighbors
                .iter()
                .filter(|n| n.band == "2.4 GHz" && n.channel.abs_diff(ch) <= 2)
                .count()
        })
        .unwrap_or(&1)
}

fn evaluate_checklist(
    items: &[ChecklistItem],
    snapshot: &SiteSnapshot,
    plan: &BlueprintPlan,
    aps_count: usize,
    lang: &str,
) -> Vec<ChecklistEvaluation> {
    let wifi_enabled: Vec<_> = snapshot.wifis.iter().filter(|w| w.enabled).collect();

    items
        .iter()
        .map(|item| {
            let (status, evidence) = match item.id.as_str() {
                "chk-aps" => {
                    if (aps_count as u32) >= plan.recommended_aps {
                        (
                            "pass",
                            match lang {
                                "en" => format!(
                                    "{} AP(s) detected >= {} recommended",
                                    aps_count, plan.recommended_aps
                                ),
                                "es" => format!(
                                    "{} AP detectado(s) >= {} recomendado(s)",
                                    aps_count, plan.recommended_aps
                                ),
                                _ => format!(
                                    "{} AP détecté(s) >= {} recommandé(s)",
                                    aps_count, plan.recommended_aps
                                ),
                            },
                        )
                    } else {
                        (
                            "fail",
                            match lang {
                                "en" => format!(
                                    "{} AP(s) detected for {} recommended",
                                    aps_count, plan.recommended_aps
                                ),
                                "es" => format!(
                                    "{} AP detectado(s) de {} recomendado(s)",
                                    aps_count, plan.recommended_aps
                                ),
                                _ => format!(
                                    "{} AP détecté(s) pour {} recommandé(s)",
                                    aps_count, plan.recommended_aps
                                ),
                            },
                        )
                    }
                }
                "chk-ssid-budget" => {
                    if wifi_enabled.len() <= 4 {
                        (
                            "pass",
                            match lang {
                                "en" => format!("{} active SSID(s) (<= 4)", wifi_enabled.len()),
                                "es" => format!("{} SSID activo(s) (<= 4)", wifi_enabled.len()),
                                _ => format!("{} SSID actif(s) (<= 4)", wifi_enabled.len()),
                            },
                        )
                    } else {
                        (
                            "fail",
                            match lang {
                                "en" => format!("{} active SSIDs (> 4)", wifi_enabled.len()),
                                "es" => format!("{} SSID activos (> 4)", wifi_enabled.len()),
                                _ => format!("{} SSID actifs (> 4)", wifi_enabled.len()),
                            },
                        )
                    }
                }
                "chk-vlan-iot" => {
                    let found = snapshot.networks.iter().find(|n| {
                        let l = n.name.to_ascii_lowercase();
                        l.contains("iot") || l.contains("domotique") || l.contains("domotica")
                    });
                    match found {
                        Some(net) => (
                            "pass",
                            match lang {
                                "en" => format!(
                                    "Network '{}' detected (VLAN {})",
                                    net.name,
                                    net.vlan_id.unwrap_or(0)
                                ),
                                "es" => format!(
                                    "Red '{}' detectada (VLAN {})",
                                    net.name,
                                    net.vlan_id.unwrap_or(0)
                                ),
                                _ => format!(
                                    "Réseau '{}' détecté (VLAN {})",
                                    net.name,
                                    net.vlan_id.unwrap_or(0)
                                ),
                            },
                        ),
                        None => (
                            "fail",
                            pick(
                                lang,
                                "Aucun réseau nommé IoT/Domotique trouvé",
                                "No IoT network found",
                                "No se encontró ninguna red IoT/Domótica",
                            )
                            .to_string(),
                        ),
                    }
                }
                "chk-wifi-iot-24" => {
                    let found = wifi_enabled.iter().find(|w| {
                        let l = w.name.to_ascii_lowercase();
                        l.contains("iot")
                            || l.contains("domotique")
                            || l.contains("domotica")
                            || w.wifi_type.eq_ignore_ascii_case("IOT_OPTIMIZED")
                    });
                    match found {
                        Some(w) => {
                            let has_5_or_6 = w
                                .frequencies_ghz
                                .iter()
                                .any(|f| f.starts_with('5') || f.starts_with('6'));
                            if !has_5_or_6 && !w.frequencies_ghz.is_empty() {
                                (
                                    "pass",
                                    match lang {
                                        "en" => format!("SSID '{}' on 2.4 GHz only", w.name),
                                        "es" => format!("SSID '{}' solo en 2.4 GHz", w.name),
                                        _ => format!("SSID '{}' uniquement en 2.4 GHz", w.name),
                                    },
                                )
                            } else if has_5_or_6 {
                                (
                                    "fail",
                                    match lang {
                                        "en" => format!(
                                            "SSID '{}' broadcasts on {:?}",
                                            w.name, w.frequencies_ghz
                                        ),
                                        "es" => format!(
                                            "SSID '{}' emite en {:?}",
                                            w.name, w.frequencies_ghz
                                        ),
                                        _ => format!(
                                            "SSID '{}' diffuse sur {:?}",
                                            w.name, w.frequencies_ghz
                                        ),
                                    },
                                )
                            } else {
                                (
                                    "manual",
                                    match lang {
                                        "en" => {
                                            format!("SSID '{}' detected (bands not exposed)", w.name)
                                        }
                                        "es" => format!(
                                            "SSID '{}' detectado (bandas no expuestas)",
                                            w.name
                                        ),
                                        _ => format!(
                                            "SSID '{}' détecté (bandes non exposées)",
                                            w.name
                                        ),
                                    },
                                )
                            }
                        }
                        None => (
                            "fail",
                            pick(
                                lang,
                                "Aucun SSID IoT actif détecté",
                                "No active IoT SSID detected",
                                "Ningún SSID IoT activo detectado",
                            )
                            .to_string(),
                        ),
                    }
                }
                "chk-wifi-guest" => {
                    let found = wifi_enabled.iter().find(|w| {
                        let l = w.name.to_ascii_lowercase();
                        l.contains("guest") || l.contains("invit")
                    });
                    match found {
                        Some(w) if w.client_isolation == Some(true) => (
                            "pass",
                            match lang {
                                "en" => {
                                    format!("SSID '{}' active with Client Isolation", w.name)
                                }
                                "es" => {
                                    format!("SSID '{}' activo con Client Isolation", w.name)
                                }
                                _ => format!("SSID '{}' actif avec Client Isolation", w.name),
                            },
                        ),
                        Some(w) if w.client_isolation == Some(false) => (
                            "fail",
                            match lang {
                                "en" => format!(
                                    "SSID '{}' active but Client Isolation is disabled",
                                    w.name
                                ),
                                "es" => format!(
                                    "SSID '{}' activo pero Client Isolation está desactivada",
                                    w.name
                                ),
                                _ => format!(
                                    "SSID '{}' actif mais Client Isolation désactivée",
                                    w.name
                                ),
                            },
                        ),
                        Some(w) => (
                            "manual",
                            match lang {
                                "en" => {
                                    format!("SSID '{}' active (isolation not reported)", w.name)
                                }
                                "es" => format!(
                                    "SSID '{}' activo (aislamiento no reportado)",
                                    w.name
                                ),
                                _ => {
                                    format!("SSID '{}' actif (isolation non remontée)", w.name)
                                }
                            },
                        ),
                        None => (
                            "fail",
                            pick(
                                lang,
                                "Aucun SSID Invités/Guest actif",
                                "No active Guest SSID detected",
                                "Ningún SSID Invitados/Guest activo",
                            )
                            .to_string(),
                        ),
                    }
                }
                "chk-vlan-cam" => {
                    let found = snapshot.networks.iter().find(|n| {
                        let l = n.name.to_ascii_lowercase();
                        l.contains("cam") || l.contains("protect") || l.contains("video")
                    });
                    match found {
                        Some(n) => (
                            "pass",
                            match lang {
                                "en" => format!("Network '{}' detected", n.name),
                                "es" => format!("Red '{}' presente", n.name),
                                _ => format!("Réseau '{}' présent", n.name),
                            },
                        ),
                        None => (
                            "fail",
                            pick(
                                lang,
                                "Aucun VLAN Caméras/Protect détecté",
                                "No Cameras/Protect VLAN detected",
                                "Ninguna VLAN Cámaras/Protect detectada",
                            )
                            .to_string(),
                        ),
                    }
                }
                "chk-radio-24" => {
                    if !snapshot.classic.connected {
                        (
                            "manual",
                            pick(
                                lang,
                                "Configure UNIFI_CLASSIC_USER/PASSWORD pour la vérification auto",
                                "Configure UNIFI_CLASSIC_USER/PASSWORD for automated checks",
                                "Configura UNIFI_CLASSIC_USER/PASSWORD para verificación automática",
                            )
                            .to_string(),
                        )
                    } else {
                        let radios_24: Vec<_> = snapshot
                            .classic
                            .radios
                            .iter()
                            .filter(|r| r.band == "2.4 GHz")
                            .collect();
                        if radios_24.is_empty() {
                            (
                                "manual",
                                pick(
                                    lang,
                                    "Aucune radio 2.4 GHz détectée",
                                    "No 2.4 GHz radio detected",
                                    "Ninguna radio 2.4 GHz detectada",
                                )
                                .to_string(),
                            )
                        } else {
                            let all_ok = radios_24.iter().all(|r| {
                                let ch_ok = matches!(r.channel, Some(1 | 6 | 11));
                                let w_ok = r.width_mhz.unwrap_or(20) <= 20;
                                ch_ok && w_ok
                            });
                            if all_ok {
                                (
                                    "pass",
                                    pick(
                                        lang,
                                        "Toutes les radios 2.4 GHz sont en 20 MHz sur 1/6/11",
                                        "All 2.4 GHz radios use 20 MHz on channels 1/6/11",
                                        "Todas las radios 2.4 GHz usan 20 MHz en canales 1/6/11",
                                    )
                                    .to_string(),
                                )
                            } else {
                                (
                                    "fail",
                                    pick(
                                        lang,
                                        "Au moins une radio 2.4 GHz dépasse 20 MHz ou sort de 1/6/11",
                                        "At least one 2.4 GHz radio exceeds 20 MHz or is outside 1/6/11",
                                        "Al menos una radio 2.4 GHz supera 20 MHz o sale de 1/6/11",
                                    )
                                    .to_string(),
                                )
                            }
                        }
                    }
                }
                "chk-tx-power" => {
                    if !snapshot.classic.connected {
                        (
                            "manual",
                            pick(
                                lang,
                                "Configure UNIFI_CLASSIC_USER/PASSWORD pour vérifier la puissance TX",
                                "Configure UNIFI_CLASSIC_USER/PASSWORD to verify TX power",
                                "Configura UNIFI_CLASSIC_USER/PASSWORD para verificar la potencia TX",
                            )
                            .to_string(),
                        )
                    } else {
                        let auto_count = snapshot
                            .classic
                            .radios
                            .iter()
                            .filter(|r| r.tx_power_mode.eq_ignore_ascii_case("auto"))
                            .count();
                        if auto_count == 0 {
                            (
                                "pass",
                                pick(
                                    lang,
                                    "Toutes les radios utilisent une puissance TX manuelle",
                                    "All radios use manual TX power",
                                    "Todas las radios usan potencia TX manual",
                                )
                                .to_string(),
                            )
                        } else {
                            (
                                "fail",
                                match lang {
                                    "en" => format!(
                                        "{} radio(s) still set to 'auto' TX power",
                                        auto_count
                                    ),
                                    "es" => format!(
                                        "{} radio(s) aún en potencia TX 'auto'",
                                        auto_count
                                    ),
                                    _ => format!(
                                        "{} radio(s) encore en puissance TX 'auto'",
                                        auto_count
                                    ),
                                },
                            )
                        }
                    }
                }
                _ => (
                    "manual",
                    pick(
                        lang,
                        "Vérification manuelle recommandée dans l'interface UniFi",
                        "Manual verification recommended in UniFi Network",
                        "Verificación manual recomendada en la interfaz UniFi",
                    )
                    .to_string(),
                ),
            };

            ChecklistEvaluation {
                id: item.id.clone(),
                title: item.title.clone(),
                category: item.category.clone(),
                expected: item.expected.clone(),
                unifi_path: item.unifi_path.clone(),
                status: status.to_string(),
                evidence,
            }
        })
        .collect()
}

pub fn run_audit(
    snapshot: &SiteSnapshot,
    blueprint: Option<&(BlueprintInput, BlueprintPlan)>,
    mutes: &HashMap<String, MutedFindingRow>,
    recent_tx_retries: &[f64],
) -> AuditReport {
    run_audit_lang(snapshot, blueprint, mutes, recent_tx_retries, "fr")
}

pub fn run_audit_lang(
    snapshot: &SiteSnapshot,
    blueprint: Option<&(BlueprintInput, BlueprintPlan)>,
    mutes: &HashMap<String, MutedFindingRow>,
    recent_tx_retries: &[f64],
    lang: &str,
) -> AuditReport {
    let mut raw_findings: Vec<(AuditFinding, i32)> = Vec::new();

    let aps_count = snapshot.devices.iter().filter(|d| d.is_ap).count();
    let devices_online = snapshot
        .devices
        .iter()
        .filter(|d| {
            d.state.eq_ignore_ascii_case("ONLINE") || d.state.eq_ignore_ascii_case("CONNECTED")
        })
        .count();
    let wifi_enabled: Vec<_> = snapshot.wifis.iter().filter(|w| w.enabled).collect();

    let max_tx_retries_pct = snapshot
        .devices
        .iter()
        .filter_map(|d| d.tx_retries_pct)
        .chain(
            snapshot
                .classic
                .radios
                .iter()
                .filter_map(|r| r.tx_retries_pct),
        )
        .fold(None, |acc: Option<f64>, v| {
            Some(acc.map_or(v, |curr| curr.max(v)))
        });

    let smoothed_tx_retries_pct = max_tx_retries_pct.map(|current| {
        let mut samples = vec![current];
        samples.extend(recent_tx_retries.iter().copied().take(2));
        let avg = samples.iter().sum::<f64>() / samples.len() as f64;
        (avg * 10.0).round() / 10.0
    });

    // 1. Équipements (v1 + lissage TX Retries)
    for dev in &snapshot.devices {
        if !dev.state.eq_ignore_ascii_case("ONLINE")
            && !dev.state.eq_ignore_ascii_case("CONNECTED")
            && !dev.state.eq_ignore_ascii_case("UNKNOWN")
        {
            raw_findings.push((
                mk_finding(
                    format!("dev-offline-{}", dev.id),
                    "critical",
                    "devices",
                    match lang {
                        "en" => format!("Device offline: {}", dev.name),
                        "es" => format!("Dispositivo sin conexión: {}", dev.name),
                        _ => format!("Équipement hors ligne : {}", dev.name),
                    },
                    match lang {
                        "en" => format!(
                            "{} ({}) is in state '{}'. Check PoE power or Ethernet uplink.",
                            dev.name, dev.model, dev.state
                        ),
                        "es" => format!(
                            "{} ({}) está en estado '{}'. Revisa la alimentación PoE o el enlace Ethernet.",
                            dev.name, dev.model, dev.state
                        ),
                        _ => format!(
                            "{} ({}) est dans l'état '{}'. Vérifie l'alimentation PoE ou le lien Ethernet.",
                            dev.name, dev.model, dev.state
                        ),
                    },
                    format!("UniFi Devices -> {}", dev.name),
                ),
                20,
            ));
        }

        if let Some(cpu) = dev.cpu_pct {
            if cpu >= 85.0 {
                raw_findings.push((
                    mk_finding(
                        format!("dev-cpu-{}", dev.id),
                        "warning",
                        "devices",
                        match lang {
                            "en" => format!("High CPU load on {} ({:.0}%)", dev.name, cpu),
                            "es" => format!("Carga de CPU alta en {} ({:.0}%)", dev.name, cpu),
                            _ => format!("Charge CPU élevée sur {} ({:.0}%)", dev.name, cpu),
                        },
                        pick(
                            lang,
                            "Une charge soutenue au-delà de 85% peut dégrader la latence routage/IDS.",
                            "Sustained load above 85% can degrade routing/IDS latency.",
                            "Una carga sostenida por encima del 85% puede degradar la latencia de enrutamiento/IDS.",
                        ),
                        format!("UniFi Devices -> {} -> Insights", dev.name),
                    ),
                    10,
                ));
            }
        }

        if let Some(mem) = dev.memory_pct {
            if mem >= 85.0 {
                raw_findings.push((
                    mk_finding(
                        format!("dev-mem-{}", dev.id),
                        "warning",
                        "devices",
                        match lang {
                            "en" => format!("High memory usage on {} ({:.0}%)", dev.name, mem),
                            "es" => format!("Memoria saturada en {} ({:.0}%)", dev.name, mem),
                            _ => format!("Mémoire saturée sur {} ({:.0}%)", dev.name, mem),
                        },
                        pick(
                            lang,
                            "La consommation RAM approche la limite matérielle de l'équipement.",
                            "RAM usage is approaching the hardware limit of the device.",
                            "El uso de RAM se acerca al límite de hardware del dispositivo.",
                        ),
                        format!("UniFi Devices -> {} -> Insights", dev.name),
                    ),
                    10,
                ));
            }
        }

        if let Some(retries) = dev.tx_retries_pct {
            if retries >= 15.0 {
                let smoothed = smoothed_tx_retries_pct.unwrap_or(retries);
                if smoothed >= 15.0 || retries >= 25.0 {
                    raw_findings.push((
                        mk_finding(
                            format!("dev-retries-{}", dev.id),
                            "warning",
                            "wifi",
                            match lang {
                                "en" => format!(
                                    "Sustained TX Retries on {} ({:.1}% avg, {:.1}% live)",
                                    dev.name, smoothed, retries
                                ),
                                "es" => format!(
                                    "TX Retries sostenidos en {} ({:.1}% media, {:.1}% inst.)",
                                    dev.name, smoothed, retries
                                ),
                                _ => format!(
                                    "TX Retries soutenus sur {} ({:.1}% lissé, {:.1}% instantané)",
                                    dev.name, smoothed, retries
                                ),
                            },
                            pick(
                                lang,
                                "Signe d'interférences de canal durables, de largeur de bande trop agressive ou de clients trop éloignés.",
                                "Indicates persistent channel interference, aggressive channel width, or distant clients.",
                                "Indica interferencias persistentes de canal, ancho de banda demasiado agresivo o clientes lejanos.",
                            ),
                            format!("UniFi Devices -> {} -> Settings -> Radios", dev.name),
                        ),
                        12,
                    ));
                } else {
                    raw_findings.push((
                        mk_finding(
                            format!("dev-retries-spike-{}", dev.id),
                            "info",
                            "wifi",
                            match lang {
                                "en" => format!(
                                    "Transient TX Retries spike on {} ({:.1}%, smoothed avg {:.1}%)",
                                    dev.name, retries, smoothed
                                ),
                                "es" => format!(
                                    "Pico puntual de TX Retries en {} ({:.1}%, media {:.1}%)",
                                    dev.name, retries, smoothed
                                ),
                                _ => format!(
                                    "Pic ponctuel de TX Retries sur {} ({:.1}%, moyenne lissée {:.1}%)",
                                    dev.name, retries, smoothed
                                ),
                            },
                            pick(
                                lang,
                                "Variation isolée absorbée par le lissage sur 3 relevés (aucune pénalité sur le score tant que la moyenne reste sous 15%).",
                                "Isolated spike absorbed by 3-sample smoothing (no score penalty while the average stays below 15%).",
                                "Variación aislada absorbida por la media de 3 lecturas (sin penalización mientras permanezca por debajo del 15%).",
                            ),
                            format!("UniFi Devices -> {} -> Insights", dev.name),
                        ),
                        0,
                    ));
                }
            }
        }

        if dev.firmware_updatable == Some(true) {
            raw_findings.push((
                mk_finding(
                    format!("dev-fw-{}", dev.id),
                    "info",
                    "devices",
                    match lang {
                        "en" => format!("Firmware update available for {}", dev.name),
                        "es" => format!("Actualización de firmware disponible para {}", dev.name),
                        _ => format!("Mise à jour firmware disponible pour {}", dev.name),
                    },
                    match lang {
                        "en" => format!(
                            "Current version: {}.",
                            dev.firmware_version.as_deref().unwrap_or("unknown")
                        ),
                        "es" => format!(
                            "Versión actual: {}.",
                            dev.firmware_version.as_deref().unwrap_or("desconocida")
                        ),
                        _ => format!(
                            "Version actuelle : {}.",
                            dev.firmware_version.as_deref().unwrap_or("inconnue")
                        ),
                    },
                    format!("UniFi Devices -> {} -> Update", dev.name),
                ),
                3,
            ));
        }
    }

    // 2. Densité de SSID
    if wifi_enabled.len() > 4 {
        raw_findings.push((
            mk_finding(
                "wifi-ssid-count",
                "warning",
                "wifi",
                match lang {
                    "en" => format!("Too many active SSIDs ({} networks broadcast)", wifi_enabled.len()),
                    "es" => format!("Demasiados SSID activos ({} redes emitidas)", wifi_enabled.len()),
                    _ => format!("Trop de SSID actifs ({} réseaux diffusés)", wifi_enabled.len()),
                },
                pick(
                    lang,
                    "Au-delà de 4 SSID par radio, les trames beacon consomment inutilement l'airtime. Privilégie PPSK ou VLAN dynamique.",
                    "Above 4 SSIDs per radio, beacon frames waste airtime. Prefer PPSK or dynamic VLANs.",
                    "Por encima de 4 SSID por radio, las tramas beacon consumen airtime innecesariamente. Prioriza PPSK o VLAN dinámica.",
                ),
                "Settings -> WiFi",
            ),
            10,
        ));
    }

    // 3. Audit SSID (v1)
    for wifi in &wifi_enabled {
        let lower_name = wifi.name.to_ascii_lowercase();
        let is_guest = lower_name.contains("guest") || lower_name.contains("invit");
        let is_iot = lower_name.contains("iot")
            || lower_name.contains("domotique")
            || lower_name.contains("domotica")
            || wifi.wifi_type.eq_ignore_ascii_case("IOT_OPTIMIZED");

        if wifi.security_type.eq_ignore_ascii_case("OPEN") {
            raw_findings.push((
                mk_finding(
                    format!("wifi-open-{}", wifi.id),
                    "critical",
                    "security",
                    match lang {
                        "en" => format!("Unencrypted Wi-Fi network: {}", wifi.name),
                        "es" => format!("Red Wi-Fi sin cifrado: {}", wifi.name),
                        _ => format!("Réseau Wi-Fi sans chiffrement : {}", wifi.name),
                    },
                    pick(
                        lang,
                        "Un SSID ouvert expose le trafic local en clair. Active WPA2/WPA3 ou un portail captif isolé.",
                        "An open SSID exposes local traffic in cleartext. Enable WPA2/WPA3 or an isolated captive portal.",
                        "Un SSID abierto expone el tráfico local en texto plano. Activa WPA2/WPA3 o un portal cautivo aislado.",
                    ),
                    format!("Settings -> WiFi -> {} -> Security Protocol", wifi.name),
                ),
                18,
            ));
        }

        if wifi.hide_name == Some(true) {
            raw_findings.push((
                mk_finding(
                    format!("wifi-hidden-{}", wifi.id),
                    "warning",
                    "wifi",
                    match lang {
                        "en" => format!("Hidden SSID detected: {}", wifi.name),
                        "es" => format!("SSID oculto detectado: {}", wifi.name),
                        _ => format!("SSID masqué détecté : {}", wifi.name),
                    },
                    pick(
                        lang,
                        "Masquer le nom du Wi-Fi n'apporte aucune sécurité réelle mais dégrade le roaming et la batterie des mobiles.",
                        "Hiding the Wi-Fi name adds no real security while degrading roaming and mobile battery life.",
                        "Ocultar el nombre Wi-Fi no aporta seguridad real y empeora el roaming y la batería de los móviles.",
                    ),
                    format!("Settings -> WiFi -> {} -> Hide WiFi Name", wifi.name),
                ),
                5,
            ));
        }

        if is_guest && wifi.client_isolation == Some(false) {
            raw_findings.push((
                mk_finding(
                    format!("wifi-guest-iso-{}", wifi.id),
                    "warning",
                    "security",
                    match lang {
                        "en" => format!("Client isolation disabled on '{}'", wifi.name),
                        "es" => format!("Aislamiento de clientes desactivado en '{}'", wifi.name),
                        _ => format!("Isolation client désactivée sur '{}'", wifi.name),
                    },
                    pick(
                        lang,
                        "Sans Client Isolation, les appareils invités peuvent communiquer entre eux sur le même VLAN.",
                        "Without Client Isolation, guest devices can communicate with each other on the same VLAN.",
                        "Sin Client Isolation, los dispositivos invitados pueden comunicarse entre sí en la misma VLAN.",
                    ),
                    format!("Settings -> WiFi -> {} -> Client Device Isolation", wifi.name),
                ),
                10,
            ));
        }

        if is_iot
            && wifi
                .frequencies_ghz
                .iter()
                .any(|f| f.starts_with('5') || f.starts_with('6'))
        {
            raw_findings.push((
                mk_finding(
                    format!("wifi-iot-bands-{}", wifi.id),
                    "info",
                    "wifi",
                    match lang {
                        "en" => format!("IoT network '{}' broadcast on 5/6 GHz", wifi.name),
                        "es" => format!("Red IoT '{}' emitida en 5/6 GHz", wifi.name),
                        _ => format!("Réseau IoT '{}' diffusé en 5/6 GHz", wifi.name),
                    },
                    pick(
                        lang,
                        "Limiter le SSID IoT à 2.4 GHz (WPA2, PMF off) fiabilise l'appairage et économise de l'airtime sur 5/6 GHz.",
                        "Restricting the IoT SSID to 2.4 GHz (WPA2, PMF off) improves pairing reliability and saves 5/6 GHz airtime.",
                        "Limitar el SSID IoT a 2.4 GHz (WPA2, PMF desactivado) mejora el emparejamiento y ahorra airtime en 5/6 GHz.",
                    ),
                    format!("Settings -> WiFi -> {} -> WiFi Band", wifi.name),
                ),
                6,
            ));
        }

        if aps_count > 1 && !is_iot && wifi.bss_transition == Some(false) {
            raw_findings.push((
                mk_finding(
                    format!("wifi-bss-{}", wifi.id),
                    "info",
                    "wifi",
                    match lang {
                        "en" => format!("BSS Transition (802.11v) disabled on '{}'", wifi.name),
                        "es" => format!("BSS Transition (802.11v) desactivado en '{}'", wifi.name),
                        _ => format!("BSS Transition (802.11v) désactivé sur '{}'", wifi.name),
                    },
                    pick(
                        lang,
                        "En déploiement multi-AP, BSS Transition aide les clients mobiles à basculer plus vite vers la borne la plus proche.",
                        "In multi-AP deployments, BSS Transition helps mobile clients roam faster to the nearest access point.",
                        "En despliegues multi-AP, BSS Transition ayuda a los clientes móviles a cambiar más rápido al AP más cercano.",
                    ),
                    format!("Settings -> WiFi -> {} -> BSS Transition", wifi.name),
                ),
                4,
            ));
        }
    }

    // 4. Règles radio profondes (Classic API lecture seule)
    if snapshot.classic.connected {
        for radio in &snapshot.classic.radios {
            if radio.band == "2.4 GHz" {
                if let Some(width) = radio.width_mhz {
                    if width > 20 {
                        raw_findings.push((
                            mk_finding(
                                format!("rad-24-width-{}", radio.device_mac),
                                "warning",
                                "radio",
                                match lang {
                                    "en" => format!("2.4 GHz set to {} MHz on {}", width, radio.device_name),
                                    "es" => format!("2.4 GHz configurado en {} MHz en {}", width, radio.device_name),
                                    _ => format!("2.4 GHz en {} MHz sur {}", width, radio.device_name),
                                },
                                pick(
                                    lang,
                                    "En 2.4 GHz, la largeur 40 MHz crée des chevauchements sévères et dégrade les objets IoT. Fixe à 20 MHz.",
                                    "On 2.4 GHz, 40 MHz width causes severe channel overlap and degrades IoT devices. Set to 20 MHz.",
                                    "En 2.4 GHz, el ancho de 40 MHz provoca solapamientos severos y perjudica los dispositivos IoT. Fíjalo en 20 MHz.",
                                ),
                                format!(
                                    "UniFi Devices -> {} -> Settings -> Radios -> 2.4 GHz Channel Width",
                                    radio.device_name
                                ),
                            ),
                            8,
                        ));
                    }
                }

                if let Some(ch) = radio.channel {
                    if !matches!(ch, 1 | 6 | 11) {
                        let best = best_24ghz_channel(&snapshot.classic.neighbor_aps);
                        raw_findings.push((
                            mk_finding(
                                format!("rad-24-ch-{}", radio.device_mac),
                                "warning",
                                "radio",
                                match lang {
                                    "en" => format!(
                                        "Non-overlapping 2.4 GHz channel violation (ch {}) on {}",
                                        ch, radio.device_name
                                    ),
                                    "es" => format!(
                                        "Canal 2.4 GHz no ortogonal (ch {}) en {}",
                                        ch, radio.device_name
                                    ),
                                    _ => format!(
                                        "Canal 2.4 GHz non orthogonal (ch {}) sur {}",
                                        ch, radio.device_name
                                    ),
                                },
                                match lang {
                                    "en" => format!(
                                        "Use only channels 1, 6, or 11. Based on the neighbor scan, channel {} is the least congested.",
                                        best
                                    ),
                                    "es" => format!(
                                        "Usa solo los canales 1, 6 u 11. Según el escaneo vecinal, el canal {} es el menos congestionado.",
                                        best
                                    ),
                                    _ => format!(
                                        "Utilise uniquement les canaux 1, 6 ou 11. D'après le scan voisinage, le canal {} est le moins encombré.",
                                        best
                                    ),
                                },
                                format!(
                                    "UniFi Devices -> {} -> Settings -> Radios -> 2.4 GHz Channel",
                                    radio.device_name
                                ),
                            ),
                            7,
                        ));
                    } else {
                        let co_channel = snapshot
                            .classic
                            .neighbor_aps
                            .iter()
                            .filter(|n| n.band == "2.4 GHz" && n.channel.abs_diff(ch) <= 2)
                            .count();
                        if co_channel >= 3 {
                            let best = best_24ghz_channel(&snapshot.classic.neighbor_aps);
                            if best != ch {
                                raw_findings.push((
                                    mk_finding(
                                        format!("rad-24-congestion-{}", radio.device_mac),
                                        "info",
                                        "radio",
                                        match lang {
                                            "en" => format!(
                                                "Congested 2.4 GHz channel {} ({} neighbor APs)",
                                                ch, co_channel
                                            ),
                                            "es" => format!(
                                                "Entorno denso en el canal 2.4 GHz {} ({} AP vecinos)",
                                                ch, co_channel
                                            ),
                                            _ => format!(
                                                "Voisinage dense sur le canal 2.4 GHz {} ({} AP voisins)",
                                                ch, co_channel
                                            ),
                                        },
                                        match lang {
                                            "en" => format!(
                                                "Channel {} is less crowded around {} according to the neighbor scan.",
                                                best, radio.device_name
                                            ),
                                            "es" => format!(
                                                "El canal {} está menos congestionado alrededor de {} según el escaneo vecinal.",
                                                best, radio.device_name
                                            ),
                                            _ => format!(
                                                "Le canal {} est moins encombré autour de {} selon le relevé voisinage.",
                                                best, radio.device_name
                                            ),
                                        },
                                        format!(
                                            "UniFi Devices -> {} -> Settings -> Radios -> 2.4 GHz Channel",
                                            radio.device_name
                                        ),
                                    ),
                                    4,
                                ));
                            }
                        }
                    }
                }
            }

            if radio.tx_power_mode.eq_ignore_ascii_case("auto") {
                if aps_count > 1 {
                    raw_findings.push((
                        mk_finding(
                            format!("rad-tx-auto-{}-{}", radio.device_mac, radio.band),
                            "warning",
                            "radio",
                            match lang {
                                "en" => format!(
                                    "'Auto' TX power in multi-AP setup ({} • {})",
                                    radio.device_name, radio.band
                                ),
                                "es" => format!(
                                    "Potencia TX 'Auto' en multi-AP ({} • {})",
                                    radio.device_name, radio.band
                                ),
                                _ => format!(
                                    "Puissance TX 'Auto' en multi-AP ({} • {})",
                                    radio.device_name, radio.band
                                ),
                            },
                            pick(
                                lang,
                                "En mode Auto, les bornes émettent souvent au maximum et empêchent le roaming. Règle 2.4 GHz en Low et 5 GHz en Medium.",
                                "In Auto mode, APs often transmit at maximum power, hurting roaming. Set 2.4 GHz to Low and 5 GHz to Medium.",
                                "En modo Auto, los AP suelen transmitir al máximo dificultando el roaming. Configura 2.4 GHz en Low y 5 GHz en Medium.",
                            ),
                            format!(
                                "UniFi Devices -> {} -> Settings -> Radios -> Transmit Power",
                                radio.device_name
                            ),
                        ),
                        6,
                    ));
                } else if radio.band == "2.4 GHz" {
                    raw_findings.push((
                        mk_finding(
                            format!("rad-tx-auto-single-{}", radio.device_mac),
                            "info",
                            "radio",
                            match lang {
                                "en" => format!("2.4 GHz TX power set to 'Auto' on {}", radio.device_name),
                                "es" => format!("Potencia TX 2.4 GHz en 'Auto' en {}", radio.device_name),
                                _ => format!("Puissance TX 2.4 GHz en 'Auto' sur {}", radio.device_name),
                            },
                            pick(
                                lang,
                                "Même avec un seul AP, baisser la 2.4 GHz d'un cran par rapport au 5 GHz favorise la bascule des mobiles en 5 GHz.",
                                "Even with a single AP, setting 2.4 GHz one notch below 5 GHz helps mobile clients prefer 5 GHz.",
                                "Incluso con un solo AP, bajar 2.4 GHz un nivel respecto a 5 GHz ayuda a los móviles a preferir 5 GHz.",
                            ),
                            format!(
                                "UniFi Devices -> {} -> Settings -> Radios -> Transmit Power",
                                radio.device_name
                            ),
                        ),
                        0,
                    ));
                }
            }

            if let Some(cu) = radio.channel_util_pct {
                if cu >= 70.0 {
                    raw_findings.push((
                        mk_finding(
                            format!("rad-cu-{}-{}", radio.device_mac, radio.band),
                            "warning",
                            "radio",
                            match lang {
                                "en" => format!(
                                    "Saturated channel ({:.0}%) on {} ({})",
                                    cu, radio.device_name, radio.band
                                ),
                                "es" => format!(
                                    "Canal saturado ({:.0}%) en {} ({})",
                                    cu, radio.device_name, radio.band
                                ),
                                _ => format!(
                                    "Canal saturé ({:.0}%) sur {} ({})",
                                    cu, radio.device_name, radio.band
                                ),
                            },
                            pick(
                                lang,
                                "Au-delà de 70% d'utilisation canal, la latence et les pertes de paquets augmentent fortement.",
                                "Above 70% channel utilization, latency and packet loss increase sharply.",
                                "Por encima del 70% de uso del canal, la latencia y la pérdida de paquetes aumentan notablemente.",
                            ),
                            format!(
                                "UniFi Devices -> {} -> Insights -> Environment Scan",
                                radio.device_name
                            ),
                        ),
                        10,
                    ));
                }
            }
        }

        if !snapshot.classic.sticky_clients.is_empty() {
            let count = snapshot.classic.sticky_clients.len();
            let worst = &snapshot.classic.sticky_clients[0];
            let pen = (count.min(3) as i32) * 4;
            raw_findings.push((
                mk_finding(
                    "rad-sticky-clients",
                    "warning",
                    "radio",
                    match lang {
                        "en" => format!("{} Wi-Fi client(s) with weak signal (< -75 dBm)", count),
                        "es" => format!("{} cliente(s) Wi-Fi con señal débil (< -75 dBm)", count),
                        _ => format!("{} client(s) Wi-Fi avec signal faible (< -75 dBm)", count),
                    },
                    match lang {
                        "en" => format!(
                            "Worst signal: '{}' at {} dBm ({} • {}). Check AP placement, TX power, or add an access point.",
                            worst.name, worst.signal_dbm, worst.band, worst.essid
                        ),
                        "es" => format!(
                            "Peor señal: '{}' a {} dBm ({} • {}). Revisa la ubicación de los AP, la potencia TX o añade un punto de acceso.",
                            worst.name, worst.signal_dbm, worst.band, worst.essid
                        ),
                        _ => format!(
                            "Pire signal : '{}' à {} dBm ({} • {}). Vérifie le placement des AP, la puissance TX ou ajoute un point d'accès.",
                            worst.name, worst.signal_dbm, worst.band, worst.essid
                        ),
                    },
                    "Client Devices -> Sort by Signal",
                ),
                pen,
            ));
        }
    }

    // 5. Règles sécurité réseau (UPnP, Port Forwarding, IoT sur VLAN principal)
    if snapshot.security.upnp_enabled == Some(true) {
        raw_findings.push((
            mk_finding(
                "sec-upnp-enabled",
                "warning",
                "security",
                pick(
                    lang,
                    "UPnP activé sur la passerelle UniFi",
                    "UPnP enabled on UniFi gateway",
                    "UPnP activado en la pasarela UniFi",
                ),
                pick(
                    lang,
                    "UPnP permet à n'importe quel appareil ou malware du LAN d'ouvrir automatiquement des ports vers Internet. Désactive-le et privilégie des règles explicites.",
                    "UPnP lets any LAN device or malware open inbound ports automatically. Disable it and prefer explicit rules.",
                    "UPnP permite que cualquier dispositivo o malware en la LAN abra puertos hacia Internet automáticamente. Desactívalo y usa reglas explícitas.",
                ),
                "Settings -> Networks -> [Network] / Internet -> UPnP",
            ),
            10,
        ));
    }

    let enabled_pfs: Vec<_> = snapshot
        .security
        .port_forwards
        .iter()
        .filter(|pf| pf.enabled)
        .collect();

    for (idx, pf) in enabled_pfs.iter().enumerate() {
        if let Some(sensitive_port) = find_sensitive_port(&pf.dst_port) {
            raw_findings.push((
                mk_finding(
                    format!("sec-pf-sensitive-{}-{}", sensitive_port, idx),
                    "critical",
                    "security",
                    match lang {
                        "en" => format!(
                            "Sensitive port {} exposed via Port Forwarding ('{}')",
                            sensitive_port, pf.name
                        ),
                        "es" => format!(
                            "Puerto sensible {} expuesto vía Port Forwarding ('{}')",
                            sensitive_port, pf.name
                        ),
                        _ => format!(
                            "Port sensible {} exposé via Port Forwarding ('{}')",
                            sensitive_port, pf.name
                        ),
                    },
                    match lang {
                        "en" => format!(
                            "Active forward {} ({}) -> {}:{}. Prefer a VPN tunnel (WireGuard/Pangolin) over direct exposure.",
                            pf.dst_port, pf.proto, pf.fwd_ip, pf.fwd_port
                        ),
                        "es" => format!(
                            "Redirección activa {} ({}) -> {}:{}. Prioriza un túnel VPN (WireGuard/Pangolin) frente a la exposición directa.",
                            pf.dst_port, pf.proto, pf.fwd_ip, pf.fwd_port
                        ),
                        _ => format!(
                            "Redirection active {} ({}) -> {}:{}. Privilégie un tunnel VPN (WireGuard/Pangolin) plutôt qu'une exposition directe.",
                            pf.dst_port, pf.proto, pf.fwd_ip, pf.fwd_port
                        ),
                    },
                    "Settings -> Routing -> Port Forwarding",
                ),
                15,
            ));
        }
    }

    if enabled_pfs.len() >= 5 {
        raw_findings.push((
            mk_finding(
                "sec-pf-surface",
                "info",
                "security",
                match lang {
                    "en" => format!(
                        "Large WAN exposure surface ({} active port forwards)",
                        enabled_pfs.len()
                    ),
                    "es" => format!(
                        "Superficie de exposición WAN amplia ({} redirecciones de puertos activas)",
                        enabled_pfs.len()
                    ),
                    _ => format!(
                        "Surface d'exposition WAN importante ({} redirections de ports actives)",
                        enabled_pfs.len()
                    ),
                },
                pick(
                    lang,
                    "Audite régulièrement les règles Port Forwarding et supprime celles devenues inutiles.",
                    "Regularly audit Port Forwarding rules and remove those no longer needed.",
                    "Audita periódicamente las reglas de Port Forwarding y elimina las que ya no sean necesarias.",
                ),
                "Settings -> Routing -> Port Forwarding",
            ),
            3,
        ));
    }

    let default_net_names: Vec<String> = snapshot
        .networks
        .iter()
        .filter(|n| n.is_default)
        .map(|n| n.name.to_ascii_lowercase())
        .collect();

    let stray_iot_clients: Vec<&str> = snapshot
        .clients
        .iter()
        .filter(|c| {
            is_likely_iot(&c.name, c.oui.as_deref())
                && is_main_network(c.network.as_deref(), c.essid.as_deref(), &default_net_names)
        })
        .map(|c| c.name.as_str())
        .collect();

    if !stray_iot_clients.is_empty() {
        let preview: Vec<&str> = stray_iot_clients.iter().copied().take(5).collect();
        let suffix = if stray_iot_clients.len() > 5 {
            match lang {
                "en" => format!(" (+{} more)", stray_iot_clients.len() - 5),
                "es" => format!(" (+{} más)", stray_iot_clients.len() - 5),
                _ => format!(" (+{} autres)", stray_iot_clients.len() - 5),
            }
        } else {
            String::new()
        };
        raw_findings.push((
            mk_finding(
                "sec-iot-main-vlan",
                "warning",
                "security",
                match lang {
                    "en" => format!(
                        "{} IoT device(s) detected on the main network",
                        stray_iot_clients.len()
                    ),
                    "es" => format!(
                        "{} dispositivo(s) IoT detectado(s) en la red principal",
                        stray_iot_clients.len()
                    ),
                    _ => format!(
                        "{} appareil(s) IoT détecté(s) sur le réseau principal",
                        stray_iot_clients.len()
                    ),
                },
                match lang {
                    "en" => format!(
                        "Detected devices: {}{}. Move them to an isolated IoT VLAN/SSID to limit lateral movement.",
                        preview.join(", "),
                        suffix
                    ),
                    "es" => format!(
                        "Dispositivos detectados: {}{}. Muévelos a una VLAN/SSID IoT aislada para limitar movimientos laterales.",
                        preview.join(", "),
                        suffix
                    ),
                    _ => format!(
                        "Appareils repérés : {}{}. Déplace-les vers un VLAN/SSID IoT isolé pour limiter les mouvements latéraux.",
                        preview.join(", "),
                        suffix
                    ),
                },
                "Client Devices -> [Client] -> Settings -> Network / WiFi",
            ),
            8,
        ));
    }

    // 6. Comparaison « Plan cible (Blueprint) vs Réalité » + Checklist live
    let checklist = if let Some((input, plan)) = blueprint {
        if (aps_count as u32) < plan.recommended_aps {
            raw_findings.push((
                mk_finding(
                    "bp-aps-gap",
                    "warning",
                    "blueprint",
                    match lang {
                        "en" => format!(
                            "Under-sized coverage: {} AP(s) detected for {} recommended",
                            aps_count, plan.recommended_aps
                        ),
                        "es" => format!(
                            "Cobertura subdimensionada: {} AP detectado(s) de {} recomendado(s)",
                            aps_count, plan.recommended_aps
                        ),
                        _ => format!(
                            "Couverture sous-dimensionnée : {} AP détecté(s) pour {} recommandé(s)",
                            aps_count, plan.recommended_aps
                        ),
                    },
                    match lang {
                        "en" => format!(
                            "Your target blueprint ({} m², {} floor(s), '{}' walls, {} clients) recommends at least {} access points.",
                            input.surface_m2,
                            input.floors.max(1),
                            wall_label(&input.wall_material, lang),
                            input.clients_total,
                            plan.recommended_aps
                        ),
                        "es" => format!(
                            "Tu plan objetivo ({} m², {} planta(s), paredes '{}', {} clientes) recomienda al menos {} puntos de acceso.",
                            input.surface_m2,
                            input.floors.max(1),
                            wall_label(&input.wall_material, lang),
                            input.clients_total,
                            plan.recommended_aps
                        ),
                        _ => format!(
                            "Ton plan cible ({} m², {} niveau(x), cloisons '{}', {} clients) recommande au moins {} points d'accès.",
                            input.surface_m2,
                            input.floors.max(1),
                            wall_label(&input.wall_material, lang),
                            input.clients_total,
                            plan.recommended_aps
                        ),
                    },
                    pick(
                        lang,
                        "UniFi Devices (Adoption AP)",
                        "UniFi Devices (AP Adoption)",
                        "UniFi Devices (Adopción AP)",
                    ),
                ),
                10,
            ));
        } else {
            raw_findings.push((
                mk_finding(
                    "bp-aps-ok",
                    "ok",
                    "blueprint",
                    match lang {
                        "en" => format!(
                            "AP count matches target blueprint ({} detected / {} recommended)",
                            aps_count, plan.recommended_aps
                        ),
                        "es" => format!(
                            "Número de AP conforme al plan objetivo ({} detectado(s) / {} recomendado(s))",
                            aps_count, plan.recommended_aps
                        ),
                        _ => format!(
                            "Nombre d'AP conforme au plan cible ({} détecté(s) / {} recommandé(s))",
                            aps_count, plan.recommended_aps
                        ),
                    },
                    pick(
                        lang,
                        "La capacité radio déployée correspond à ton dimensionnement.",
                        "Deployed radio capacity matches your target sizing.",
                        "La capacidad de radio desplegada coincide con tu dimensionado.",
                    ),
                    "UniFi Devices",
                ),
                0,
            ));
        }

        if input.iot_devices > 0 {
            let has_iot_net = snapshot.networks.iter().any(|n| {
                let l = n.name.to_ascii_lowercase();
                l.contains("iot") || l.contains("domotique") || l.contains("domotica")
            });
            if !has_iot_net {
                raw_findings.push((
                    mk_finding(
                        "bp-vlan-iot-missing",
                        "warning",
                        "vlans",
                        pick(
                            lang,
                            "Aucun VLAN dédié IoT détecté",
                            "No dedicated IoT VLAN detected",
                            "Ninguna VLAN dedicada IoT detectada",
                        ),
                        match lang {
                            "en" => format!(
                                "Your blueprint plans for {} IoT devices. Create a dedicated network (e.g. VLAN 20 IoT) isolated from the main LAN.",
                                input.iot_devices
                            ),
                            "es" => format!(
                                "Tu plan prevé {} dispositivos IoT. Crea una red dedicada (ej. VLAN 20 IoT) aislada de la LAN principal.",
                                input.iot_devices
                            ),
                            _ => format!(
                                "Ton plan prévoit {} objets IoT. Crée un réseau dédié (ex. VLAN 20 IoT) isolé du LAN principal.",
                                input.iot_devices
                            ),
                        },
                        "Settings -> Networks -> New Virtual Network",
                    ),
                    10,
                ));
            } else {
                raw_findings.push((
                    mk_finding(
                        "bp-vlan-iot-ok",
                        "ok",
                        "vlans",
                        pick(
                            lang,
                            "Segmentation VLAN IoT présente",
                            "IoT VLAN segmentation active",
                            "Segmentación VLAN IoT presente",
                        ),
                        pick(
                            lang,
                            "Un réseau dédié IoT est bien configuré sur le contrôleur.",
                            "A dedicated IoT network is configured on the controller.",
                            "Una red dedicada IoT está configurada en el controlador.",
                        ),
                        "Settings -> Networks",
                    ),
                    0,
                ));
            }
        }

        if input.guest_wifi {
            let has_guest = wifi_enabled.iter().any(|w| {
                let l = w.name.to_ascii_lowercase();
                l.contains("guest") || l.contains("invit")
            });
            if !has_guest {
                raw_findings.push((
                    mk_finding(
                        "bp-wifi-guest-missing",
                        "info",
                        "blueprint",
                        pick(
                            lang,
                            "SSID Invités prévu au plan mais non détecté",
                            "Guest SSID planned in blueprint but not detected",
                            "SSID Invitados previsto en el plan pero no detectado",
                        ),
                        pick(
                            lang,
                            "Crée un Wi-Fi invités isolé si tu souhaites séparer les visiteurs de ton LAN.",
                            "Create an isolated Guest Wi-Fi network if you want to separate visitors from your LAN.",
                            "Crea una red Wi-Fi de invitados aislada si deseas separar a los visitantes de tu LAN.",
                        ),
                        "Settings -> WiFi -> Create New",
                    ),
                    6,
                ));
            }
        }

        evaluate_checklist(&plan.checklist, snapshot, plan, aps_count, lang)
    } else {
        Vec::new()
    };

    // Application des règles ignorées (snooze) et calcul du score final
    let mut score: i32 = 100;
    let mut findings: Vec<AuditFinding> = Vec::with_capacity(raw_findings.len());
    for (mut f, penalty) in raw_findings {
        if let Some(m) = mutes.get(&f.id) {
            f.muted = true;
            if !m.reason.is_empty() {
                f.mute_reason = Some(m.reason.clone());
            }
            f.mute_expires_at = m.expires_at.clone();
        } else {
            score -= penalty;
        }
        findings.push(f);
    }

    if findings.is_empty() {
        findings.push(mk_finding(
            "all-clear",
            "ok",
            "devices",
            pick(
                lang,
                "Aucune anomalie détectée",
                "No issues detected",
                "No se detectaron anomalías",
            ),
            pick(
                lang,
                "Les équipements, réseaux et paramètres Wi-Fi exposés par l'API sont sains.",
                "Devices, networks, and Wi-Fi settings exposed by the API look healthy.",
                "Los dispositivos, redes y parámetros Wi-Fi expuestos por la API están sanos.",
            ),
            "Dashboard",
        ));
    }

    findings.sort_by_key(|f| {
        let muted_rank = u8::from(f.muted);
        let sev_rank = match f.severity.as_str() {
            "critical" => 0,
            "warning" => 1,
            "info" => 2,
            _ => 3,
        };
        (muted_rank, sev_rank)
    });

    let critical_count = findings
        .iter()
        .filter(|f| !f.muted && f.severity == "critical")
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| !f.muted && f.severity == "warning")
        .count();
    let muted_count = findings.iter().filter(|f| f.muted).count();
    let (config_hash, config_summary) = compute_config_hash(snapshot);

    AuditReport {
        site_name: snapshot.site_name.clone(),
        application_version: snapshot.application_version.clone(),
        health_score: score.clamp(0, 100) as u8,
        blueprint_active: blueprint.is_some(),
        config_hash,
        config_summary,
        summary: AuditSummary {
            devices_total: snapshot.devices.len(),
            devices_online,
            aps_count,
            networks_count: snapshot.networks.len(),
            wifi_enabled_count: wifi_enabled.len(),
            clients_count: snapshot.clients.len(),
            critical_count,
            warning_count,
            muted_count,
            max_tx_retries_pct,
            smoothed_tx_retries_pct,
            avg_signal_dbm: snapshot.classic.avg_signal_dbm,
            avg_channel_util_pct: snapshot.classic.avg_channel_util_pct,
            sticky_clients_count: snapshot.classic.sticky_clients.len(),
        },
        findings,
        checklist,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blueprint::{compute_blueprint, compute_blueprint_lang};
    use crate::security::{PortForwardInfo, SecurityTelemetry};
    use crate::unifi::{
        ClassicTelemetry, ClientInfo, DeviceInfo, EndpointsStatus, NetworkInfo, RadioInfo,
        StickyClient, WifiInfo,
    };

    fn sample_snapshot() -> SiteSnapshot {
        SiteSnapshot {
            application_version: Some("10.6.111".to_string()),
            site_id: "site-1".to_string(),
            site_internal_ref: "default".to_string(),
            site_name: "Default".to_string(),
            mock: false,
            endpoints_status: EndpointsStatus {
                info: true,
                devices: true,
                clients: true,
                networks: true,
                wifi: true,
                classic_radio: false,
            },
            devices: vec![DeviceInfo {
                id: "d1".to_string(),
                name: "UX7-Salon".to_string(),
                model: "UX7".to_string(),
                mac: "aa:bb:cc:dd:ee:ff".to_string(),
                ip: "192.168.1.1".to_string(),
                state: "ONLINE".to_string(),
                is_ap: true,
                firmware_version: Some("4.1.0".to_string()),
                firmware_updatable: Some(false),
                cpu_pct: Some(22.0),
                memory_pct: Some(45.0),
                tx_retries_pct: Some(4.2),
            }],
            networks: vec![
                NetworkInfo {
                    id: "n1".to_string(),
                    name: "Default".to_string(),
                    enabled: true,
                    vlan_id: Some(1),
                    is_default: true,
                    internet_access_enabled: Some(true),
                },
                NetworkInfo {
                    id: "n2".to_string(),
                    name: "IoT".to_string(),
                    enabled: true,
                    vlan_id: Some(20),
                    is_default: false,
                    internet_access_enabled: Some(true),
                },
            ],
            wifis: vec![WifiInfo {
                id: "w1".to_string(),
                name: "Maison".to_string(),
                enabled: true,
                wifi_type: "STANDARD".to_string(),
                security_type: "WPA2_WPA3_PERSONAL".to_string(),
                client_isolation: Some(false),
                hide_name: Some(false),
                frequencies_ghz: vec!["5".to_string()],
                band_steering: Some(true),
                bss_transition: Some(true),
                mlo_enabled: Some(false),
            }],
            clients: vec![],
            classic: ClassicTelemetry::default(),
            security: SecurityTelemetry::default(),
        }
    }

    #[test]
    fn healthy_snapshot_scores_100() {
        let snap = sample_snapshot();
        let report = run_audit(&snap, None, &HashMap::new(), &[]);
        assert_eq!(report.health_score, 100);
        assert_eq!(report.summary.critical_count, 0);
        assert_eq!(report.summary.warning_count, 0);
    }

    #[test]
    fn smoothing_absorbs_transient_tx_retries_spike() {
        let mut snap = sample_snapshot();
        snap.devices[0].tx_retries_pct = Some(17.0);

        let report = run_audit(&snap, None, &HashMap::new(), &[4.0, 5.0]);
        assert_eq!(report.health_score, 100);
        assert_eq!(report.summary.warning_count, 0);
        assert!(report
            .findings
            .iter()
            .any(|f| f.id == "dev-retries-spike-d1" && f.severity == "info"));

        let sustained = run_audit(&snap, None, &HashMap::new(), &[16.0, 18.0]);
        assert_eq!(sustained.health_score, 88);
        assert_eq!(sustained.summary.warning_count, 1);
    }

    #[test]
    fn security_rules_and_snooze_restore_score() {
        let mut snap = sample_snapshot();
        snap.security = SecurityTelemetry {
            upnp_enabled: Some(true),
            port_forwards: vec![PortForwardInfo {
                name: "SSH-Direct".to_string(),
                enabled: true,
                dst_port: "22".to_string(),
                fwd_ip: "192.168.1.23".to_string(),
                fwd_port: "22".to_string(),
                proto: "tcp".to_string(),
            }],
        };
        snap.clients.push(ClientInfo {
            id: "c1".to_string(),
            name: "Prise-Tapo".to_string(),
            ip: "192.168.1.50".to_string(),
            mac: "11:22:33:44:55:66".to_string(),
            connection_type: "WIRELESS".to_string(),
            signal_dbm: Some(-60),
            essid: Some("Maison".to_string()),
            band: Some("2.4 GHz".to_string()),
            ap_mac: None,
            satisfaction: Some(90),
            oui: Some("Espressif Inc.".to_string()),
            network: Some("Default".to_string()),
        });

        let report = run_audit(&snap, None, &HashMap::new(), &[]);
        assert_eq!(report.health_score, 67);
        assert!(report.findings.iter().any(|f| f.id == "sec-upnp-enabled"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.id == "sec-pf-sensitive-22-0"));
        assert!(report.findings.iter().any(|f| f.id == "sec-iot-main-vlan"));

        let mut mutes = HashMap::new();
        mutes.insert(
            "sec-upnp-enabled".to_string(),
            MutedFindingRow {
                id: 1,
                site_name: "Default".to_string(),
                finding_id: "sec-upnp-enabled".to_string(),
                reason: "Console".to_string(),
                expires_at: None,
                created_at: "2026-12-21 00:00:00".to_string(),
            },
        );
        let muted_report = run_audit(&snap, None, &mutes, &[]);
        assert_eq!(muted_report.health_score, 77);
        assert_eq!(muted_report.summary.muted_count, 1);
    }

    #[test]
    fn detects_classic_radio_issues_and_sticky_clients() {
        let mut snap = sample_snapshot();
        snap.classic = ClassicTelemetry {
            enabled: true,
            connected: true,
            error: None,
            radios: vec![RadioInfo {
                device_name: "UX7-Salon".to_string(),
                device_mac: "aa:bb:cc:dd:ee:ff".to_string(),
                band: "2.4 GHz".to_string(),
                channel: Some(4),
                channel_config: "4".to_string(),
                width_mhz: Some(40),
                tx_power_mode: "auto".to_string(),
                tx_power_dbm: Some(20),
                channel_util_pct: Some(78.0),
                tx_retries_pct: Some(12.0),
                num_clients: Some(10),
            }],
            wireless_clients_count: 10,
            avg_signal_dbm: Some(-71.0),
            avg_channel_util_pct: Some(78.0),
            sticky_clients: vec![StickyClient {
                name: "Capteur-Jardin".to_string(),
                mac: "11:22:33:44:55:66".to_string(),
                essid: "IoT".to_string(),
                band: "2.4 GHz".to_string(),
                channel: Some(4),
                signal_dbm: -84,
                ap_mac: "aa:bb:cc:dd:ee:ff".to_string(),
                satisfaction: Some(42),
            }],
            neighbor_aps: vec![],
        };

        let input = BlueprintInput {
            surface_m2: 105,
            floors: 1,
            wall_material: "brique".to_string(),
            clients_total: 35,
            iot_devices: 12,
            guest_wifi: false,
            camera_count: 0,
            work_vlan: false,
            has_poe_wiring: true,
            isp_bridge_mode: true,
        };
        let plan = compute_blueprint(&input);
        let report = run_audit(&snap, Some(&(input, plan)), &HashMap::new(), &[]);

        assert!(report
            .findings
            .iter()
            .any(|f| f.id.starts_with("rad-24-width-")));
        assert!(report
            .findings
            .iter()
            .any(|f| f.id.starts_with("rad-24-ch-")));
        assert!(report.findings.iter().any(|f| f.id == "rad-sticky-clients"));
        assert!(report
            .checklist
            .iter()
            .any(|c| c.id == "chk-radio-24" && c.status == "fail"));
    }

    #[test]
    fn localizes_findings_and_checklist_in_en_and_es() {
        let mut snap = sample_snapshot();
        snap.devices[0].tx_retries_pct = Some(18.0);
        let input = BlueprintInput {
            surface_m2: 105,
            floors: 1,
            wall_material: "brique".to_string(),
            clients_total: 30,
            iot_devices: 15,
            guest_wifi: false,
            camera_count: 0,
            work_vlan: false,
            has_poe_wiring: true,
            isp_bridge_mode: true,
        };

        let en_plan = compute_blueprint_lang(&input, "en");
        let en = run_audit_lang(
            &snap,
            Some(&(input.clone(), en_plan)),
            &HashMap::new(),
            &[18.0, 18.0],
            "en",
        );
        assert!(en
            .findings
            .iter()
            .any(|f| f.title.starts_with("Sustained TX Retries")));
        assert!(en
            .findings
            .iter()
            .any(|f| f.title.starts_with("Under-sized coverage")));
        assert!(en.checklist.iter().any(|c| c.evidence.contains("detected")));

        let es_plan = compute_blueprint_lang(&input, "es");
        let es = run_audit_lang(
            &snap,
            Some(&(input, es_plan)),
            &HashMap::new(),
            &[18.0, 18.0],
            "es",
        );
        assert!(es
            .findings
            .iter()
            .any(|f| f.title.starts_with("TX Retries sostenidos")));
        assert!(es
            .findings
            .iter()
            .any(|f| f.title.starts_with("Cobertura subdimensionada")));
        assert!(es
            .checklist
            .iter()
            .any(|c| c.evidence.contains("detectado")));
    }
}
