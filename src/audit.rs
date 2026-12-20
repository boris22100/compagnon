use serde::Serialize;

use crate::blueprint::{BlueprintInput, BlueprintPlan, ChecklistItem};
use crate::unifi::SiteSnapshot;

#[derive(Debug, Clone, Serialize)]
pub struct AuditFinding {
    pub id: String,
    pub severity: String, // "critical", "warning", "info", "ok"
    pub category: String, // "devices", "wifi", "radio", "vlans", "security", "blueprint"
    pub title: String,
    pub detail: String,
    pub unifi_path: String,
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
    pub max_tx_retries_pct: Option<f64>,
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
                            format!(
                                "{} AP détecté(s) >= {} recommandé(s)",
                                aps_count, plan.recommended_aps
                            ),
                        )
                    } else {
                        (
                            "fail",
                            format!(
                                "{} AP détecté(s) pour {} recommandé(s)",
                                aps_count, plan.recommended_aps
                            ),
                        )
                    }
                }
                "chk-ssid-budget" => {
                    if wifi_enabled.len() <= 4 {
                        (
                            "pass",
                            format!("{} SSID actif(s) (<= 4)", wifi_enabled.len()),
                        )
                    } else {
                        ("fail", format!("{} SSID actifs (> 4)", wifi_enabled.len()))
                    }
                }
                "chk-vlan-iot" => {
                    let found = snapshot.networks.iter().find(|n| {
                        let l = n.name.to_ascii_lowercase();
                        l.contains("iot") || l.contains("domotique")
                    });
                    match found {
                        Some(net) => (
                            "pass",
                            format!(
                                "Réseau '{}' détecté (VLAN {:?})",
                                net.name,
                                net.vlan_id.unwrap_or(0)
                            ),
                        ),
                        None => (
                            "fail",
                            "Aucun réseau nommé IoT/Domotique trouvé".to_string(),
                        ),
                    }
                }
                "chk-wifi-iot-24" => {
                    let found = wifi_enabled.iter().find(|w| {
                        let l = w.name.to_ascii_lowercase();
                        l.contains("iot")
                            || l.contains("domotique")
                            || w.wifi_type.eq_ignore_ascii_case("IOT_OPTIMIZED")
                    });
                    match found {
                        Some(w) => {
                            let has_5_or_6 = w
                                .frequencies_ghz
                                .iter()
                                .any(|f| f.starts_with('5') || f.starts_with('6'));
                            if !has_5_or_6 && !w.frequencies_ghz.is_empty() {
                                ("pass", format!("SSID '{}' uniquement en 2.4 GHz", w.name))
                            } else if has_5_or_6 {
                                (
                                    "fail",
                                    format!(
                                        "SSID '{}' diffuse sur {:?}",
                                        w.name, w.frequencies_ghz
                                    ),
                                )
                            } else {
                                (
                                    "manual",
                                    format!("SSID '{}' détecté (bandes non exposées)", w.name),
                                )
                            }
                        }
                        None => ("fail", "Aucun SSID IoT actif détecté".to_string()),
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
                            format!("SSID '{}' actif avec Client Isolation", w.name),
                        ),
                        Some(w) if w.client_isolation == Some(false) => (
                            "fail",
                            format!("SSID '{}' actif mais Client Isolation désactivée", w.name),
                        ),
                        Some(w) => (
                            "manual",
                            format!("SSID '{}' actif (isolation non remontée)", w.name),
                        ),
                        None => ("fail", "Aucun SSID Invités/Guest actif".to_string()),
                    }
                }
                "chk-vlan-cam" => {
                    let found = snapshot.networks.iter().find(|n| {
                        let l = n.name.to_ascii_lowercase();
                        l.contains("cam") || l.contains("protect") || l.contains("video")
                    });
                    match found {
                        Some(n) => ("pass", format!("Réseau '{}' présent", n.name)),
                        None => ("fail", "Aucun VLAN Caméras/Protect détecté".to_string()),
                    }
                }
                "chk-radio-24" => {
                    if !snapshot.classic.connected {
                        (
                            "manual",
                            "Configure UNIFI_CLASSIC_USER/PASSWORD pour la vérification auto"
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
                            ("manual", "Aucune radio 2.4 GHz détectée".to_string())
                        } else {
                            let all_ok = radios_24.iter().all(|r| {
                                let ch_ok = matches!(r.channel, Some(1 | 6 | 11));
                                let w_ok = r.width_mhz.unwrap_or(20) <= 20;
                                ch_ok && w_ok
                            });
                            if all_ok {
                                (
                                    "pass",
                                    "Toutes les radios 2.4 GHz sont en 20 MHz sur 1/6/11"
                                        .to_string(),
                                )
                            } else {
                                (
                                    "fail",
                                    "Au moins une radio 2.4 GHz dépasse 20 MHz ou sort de 1/6/11"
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
                            "Configure UNIFI_CLASSIC_USER/PASSWORD pour vérifier la puissance TX"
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
                                "Toutes les radios utilisent une puissance TX manuelle".to_string(),
                            )
                        } else {
                            (
                                "fail",
                                format!("{} radio(s) encore en puissance TX 'auto'", auto_count),
                            )
                        }
                    }
                }
                _ => (
                    "manual",
                    "Vérification manuelle recommandée dans l'interface UniFi".to_string(),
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
) -> AuditReport {
    let mut findings: Vec<AuditFinding> = Vec::new();
    let mut score: i32 = 100;

    let aps_count = snapshot.devices.iter().filter(|d| d.is_ap).count();
    let devices_online = snapshot
        .devices
        .iter()
        .filter(|d| {
            d.state.eq_ignore_ascii_case("ONLINE") || d.state.eq_ignore_ascii_case("CONNECTED")
        })
        .count();
    let wifi_enabled: Vec<_> = snapshot.wifis.iter().filter(|w| w.enabled).collect();

    // Calcul du max TX retries (v1 + Classic)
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

    // 1. Équipements (v1)
    for dev in &snapshot.devices {
        if !dev.state.eq_ignore_ascii_case("ONLINE")
            && !dev.state.eq_ignore_ascii_case("CONNECTED")
            && !dev.state.eq_ignore_ascii_case("UNKNOWN")
        {
            score -= 20;
            findings.push(AuditFinding {
                id: format!("dev-offline-{}", dev.id),
                severity: "critical".to_string(),
                category: "devices".to_string(),
                title: format!("Équipement hors ligne : {}", dev.name),
                detail: format!(
                    "{} ({}) est dans l'état '{}'. Vérifie l'alimentation PoE ou le lien Ethernet.",
                    dev.name, dev.model, dev.state
                ),
                unifi_path: format!("UniFi Devices -> {}", dev.name),
            });
        }

        if let Some(cpu) = dev.cpu_pct {
            if cpu >= 85.0 {
                score -= 10;
                findings.push(AuditFinding {
                    id: format!("dev-cpu-{}", dev.id),
                    severity: "warning".to_string(),
                    category: "devices".to_string(),
                    title: format!("Charge CPU élevée sur {} ({:.0}%)", dev.name, cpu),
                    detail:
                        "Une charge soutenue au-delà de 85% peut dégrader la latence routage/IDS."
                            .to_string(),
                    unifi_path: format!("UniFi Devices -> {} -> Insights", dev.name),
                });
            }
        }

        if let Some(mem) = dev.memory_pct {
            if mem >= 85.0 {
                score -= 10;
                findings.push(AuditFinding {
                    id: format!("dev-mem-{}", dev.id),
                    severity: "warning".to_string(),
                    category: "devices".to_string(),
                    title: format!("Mémoire saturée sur {} ({:.0}%)", dev.name, mem),
                    detail: "La consommation RAM approche la limite matérielle de l'équipement."
                        .to_string(),
                    unifi_path: format!("UniFi Devices -> {} -> Insights", dev.name),
                });
            }
        }

        if let Some(retries) = dev.tx_retries_pct {
            if retries >= 15.0 {
                score -= 12;
                findings.push(AuditFinding {
                    id: format!("dev-retries-{}", dev.id),
                    severity: "warning".to_string(),
                    category: "wifi".to_string(),
                    title: format!("TX Retries élevés sur {} ({:.1}%)", dev.name, retries),
                    detail: "Signe d'interférences de canal, de largeur de bande trop agressive ou de clients trop éloignés."
                        .to_string(),
                    unifi_path: format!("UniFi Devices -> {} -> Settings -> Radios", dev.name),
                });
            }
        }

        if dev.firmware_updatable == Some(true) {
            score -= 3;
            findings.push(AuditFinding {
                id: format!("dev-fw-{}", dev.id),
                severity: "info".to_string(),
                category: "devices".to_string(),
                title: format!("Mise à jour firmware disponible pour {}", dev.name),
                detail: format!(
                    "Version actuelle : {}.",
                    dev.firmware_version.as_deref().unwrap_or("inconnue")
                ),
                unifi_path: format!("UniFi Devices -> {} -> Update", dev.name),
            });
        }
    }

    // 2. Densité de SSID
    if wifi_enabled.len() > 4 {
        score -= 10;
        findings.push(AuditFinding {
            id: "wifi-ssid-count".to_string(),
            severity: "warning".to_string(),
            category: "wifi".to_string(),
            title: format!("Trop de SSID actifs ({} réseaux diffusés)", wifi_enabled.len()),
            detail: "Au-delà de 4 SSID par radio, les trames beacon consomment inutilement l'airtime. Privilégie PPSK ou VLAN dynamique."
                .to_string(),
            unifi_path: "Settings -> WiFi".to_string(),
        });
    }

    // 3. Audit SSID (v1)
    for wifi in &wifi_enabled {
        let lower_name = wifi.name.to_ascii_lowercase();
        let is_guest = lower_name.contains("guest") || lower_name.contains("invit");
        let is_iot = lower_name.contains("iot")
            || lower_name.contains("domotique")
            || wifi.wifi_type.eq_ignore_ascii_case("IOT_OPTIMIZED");

        if wifi.security_type.eq_ignore_ascii_case("OPEN") {
            score -= 18;
            findings.push(AuditFinding {
                id: format!("wifi-open-{}", wifi.id),
                severity: "critical".to_string(),
                category: "security".to_string(),
                title: format!("Réseau Wi-Fi sans chiffrement : {}", wifi.name),
                detail: "Un SSID ouvert expose le trafic local en clair. Active WPA2/WPA3 ou un portail captif isolé."
                    .to_string(),
                unifi_path: format!("Settings -> WiFi -> {} -> Security Protocol", wifi.name),
            });
        }

        if wifi.hide_name == Some(true) {
            score -= 5;
            findings.push(AuditFinding {
                id: format!("wifi-hidden-{}", wifi.id),
                severity: "warning".to_string(),
                category: "wifi".to_string(),
                title: format!("SSID masqué détecté : {}", wifi.name),
                detail: "Masquer le nom du Wi-Fi n'apporte aucune sécurité réelle mais dégrade le roaming et la batterie des mobiles."
                    .to_string(),
                unifi_path: format!("Settings -> WiFi -> {} -> Hide WiFi Name", wifi.name),
            });
        }

        if is_guest && wifi.client_isolation == Some(false) {
            score -= 10;
            findings.push(AuditFinding {
                id: format!("wifi-guest-iso-{}", wifi.id),
                severity: "warning".to_string(),
                category: "security".to_string(),
                title: format!("Isolation client désactivée sur '{}'", wifi.name),
                detail: "Sans Client Isolation, les appareils invités peuvent communiquer entre eux sur le même VLAN."
                    .to_string(),
                unifi_path: format!("Settings -> WiFi -> {} -> Client Device Isolation", wifi.name),
            });
        }

        if is_iot
            && wifi
                .frequencies_ghz
                .iter()
                .any(|f| f.starts_with('5') || f.starts_with('6'))
        {
            score -= 6;
            findings.push(AuditFinding {
                id: format!("wifi-iot-bands-{}", wifi.id),
                severity: "info".to_string(),
                category: "wifi".to_string(),
                title: format!("Réseau IoT '{}' diffusé en 5/6 GHz", wifi.name),
                detail: "Limiter le SSID IoT à 2.4 GHz (WPA2, PMF off) fiabilise l'appairage et économise de l'airtime sur 5/6 GHz."
                    .to_string(),
                unifi_path: format!("Settings -> WiFi -> {} -> WiFi Band", wifi.name),
            });
        }

        if aps_count > 1 && !is_iot && wifi.bss_transition == Some(false) {
            score -= 4;
            findings.push(AuditFinding {
                id: format!("wifi-bss-{}", wifi.id),
                severity: "info".to_string(),
                category: "wifi".to_string(),
                title: format!("BSS Transition (802.11v) désactivé sur '{}'", wifi.name),
                detail: "En déploiement multi-AP, BSS Transition aide les clients mobiles à basculer plus vite vers la borne la plus proche."
                    .to_string(),
                unifi_path: format!("Settings -> WiFi -> {} -> BSS Transition", wifi.name),
            });
        }
    }

    // 4. Règles radio profondes (Classic API lecture seule)
    if snapshot.classic.connected {
        for radio in &snapshot.classic.radios {
            if radio.band == "2.4 GHz" {
                if let Some(width) = radio.width_mhz {
                    if width > 20 {
                        score -= 8;
                        findings.push(AuditFinding {
                            id: format!("rad-24-width-{}", radio.device_mac),
                            severity: "warning".to_string(),
                            category: "radio".to_string(),
                            title: format!(
                                "2.4 GHz en {} MHz sur {}",
                                width, radio.device_name
                            ),
                            detail: "En 2.4 GHz, la largeur 40 MHz crée des chevauchements sévères et dégrade les objets IoT. Fixe à 20 MHz."
                                .to_string(),
                            unifi_path: format!(
                                "UniFi Devices -> {} -> Settings -> Radios -> 2.4 GHz Channel Width",
                                radio.device_name
                            ),
                        });
                    }
                }

                if let Some(ch) = radio.channel {
                    if !matches!(ch, 1 | 6 | 11) {
                        let best = best_24ghz_channel(&snapshot.classic.neighbor_aps);
                        score -= 7;
                        findings.push(AuditFinding {
                            id: format!("rad-24-ch-{}", radio.device_mac),
                            severity: "warning".to_string(),
                            category: "radio".to_string(),
                            title: format!(
                                "Canal 2.4 GHz non orthogonal (ch {}) sur {}",
                                ch, radio.device_name
                            ),
                            detail: format!(
                                "Utilise uniquement les canaux 1, 6 ou 11. D'après le scan voisinage, le canal {} est le moins encombré.",
                                best
                            ),
                            unifi_path: format!(
                                "UniFi Devices -> {} -> Settings -> Radios -> 2.4 GHz Channel",
                                radio.device_name
                            ),
                        });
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
                                score -= 4;
                                findings.push(AuditFinding {
                                    id: format!("rad-24-congestion-{}", radio.device_mac),
                                    severity: "info".to_string(),
                                    category: "radio".to_string(),
                                    title: format!(
                                        "Voisinage dense sur le canal 2.4 GHz {} ({} AP voisins)",
                                        ch, co_channel
                                    ),
                                    detail: format!(
                                        "Le canal {} est moins encombré autour de {} selon le relevé voisinage.",
                                        best, radio.device_name
                                    ),
                                    unifi_path: format!(
                                        "UniFi Devices -> {} -> Settings -> Radios -> 2.4 GHz Channel",
                                        radio.device_name
                                    ),
                                });
                            }
                        }
                    }
                }
            }

            if radio.tx_power_mode.eq_ignore_ascii_case("auto") {
                if aps_count > 1 {
                    score -= 6;
                    findings.push(AuditFinding {
                        id: format!("rad-tx-auto-{}-{}", radio.device_mac, radio.band),
                        severity: "warning".to_string(),
                        category: "radio".to_string(),
                        title: format!(
                            "Puissance TX 'Auto' en multi-AP ({} • {})",
                            radio.device_name, radio.band
                        ),
                        detail: "En mode Auto, les bornes émettent souvent au maximum et empêchent le roaming. Règle 2.4 GHz en Low et 5 GHz en Medium."
                            .to_string(),
                        unifi_path: format!(
                            "UniFi Devices -> {} -> Settings -> Radios -> Transmit Power",
                            radio.device_name
                        ),
                    });
                } else if radio.band == "2.4 GHz" {
                    findings.push(AuditFinding {
                        id: format!("rad-tx-auto-single-{}", radio.device_mac),
                        severity: "info".to_string(),
                        category: "radio".to_string(),
                        title: format!("Puissance TX 2.4 GHz en 'Auto' sur {}", radio.device_name),
                        detail: "Même avec un seul AP, baisser la 2.4 GHz d'un cran par rapport au 5 GHz favorise la bascule des mobiles en 5 GHz."
                            .to_string(),
                        unifi_path: format!(
                            "UniFi Devices -> {} -> Settings -> Radios -> Transmit Power",
                            radio.device_name
                        ),
                    });
                }
            }

            if let Some(cu) = radio.channel_util_pct {
                if cu >= 70.0 {
                    score -= 10;
                    findings.push(AuditFinding {
                        id: format!("rad-cu-{}-{}", radio.device_mac, radio.band),
                        severity: "warning".to_string(),
                        category: "radio".to_string(),
                        title: format!(
                            "Canal saturé ({:.0}%) sur {} ({})",
                            cu, radio.device_name, radio.band
                        ),
                        detail: "Au-delà de 70% d'utilisation canal, la latence et les pertes de paquets augmentent fortement."
                            .to_string(),
                        unifi_path: format!(
                            "UniFi Devices -> {} -> Insights -> Environment Scan",
                            radio.device_name
                        ),
                    });
                }
            }
        }

        if !snapshot.classic.sticky_clients.is_empty() {
            let count = snapshot.classic.sticky_clients.len();
            let worst = &snapshot.classic.sticky_clients[0];
            score -= (count.min(3) as i32) * 4;
            findings.push(AuditFinding {
                id: "rad-sticky-clients".to_string(),
                severity: "warning".to_string(),
                category: "radio".to_string(),
                title: format!(
                    "{} client(s) Wi-Fi avec signal faible (< -75 dBm)",
                    count
                ),
                detail: format!(
                    "Pire signal : '{}' à {} dBm ({} • {}). Vérifie le placement des AP, la puissance TX ou ajoute un point d'accès.",
                    worst.name, worst.signal_dbm, worst.band, worst.essid
                ),
                unifi_path: "Client Devices -> Sort by Signal".to_string(),
            });
        }
    }

    // 5. Comparaison « Plan cible (Blueprint) vs Réalité » + Checklist live
    let checklist = if let Some((input, plan)) = blueprint {
        if (aps_count as u32) < plan.recommended_aps {
            score -= 10;
            findings.push(AuditFinding {
                id: "bp-aps-gap".to_string(),
                severity: "warning".to_string(),
                category: "blueprint".to_string(),
                title: format!(
                    "Couverture sous-dimensionnée : {} AP détecté(s) pour {} recommandé(s)",
                    aps_count, plan.recommended_aps
                ),
                detail: format!(
                    "Ton plan cible ({} m², {} niveau(x), cloisons '{}', {} clients) recommande au moins {} points d'accès.",
                    input.surface_m2,
                    input.floors.max(1),
                    input.wall_material,
                    input.clients_total,
                    plan.recommended_aps
                ),
                unifi_path: "UniFi Devices (Adoption AP)".to_string(),
            });
        } else {
            findings.push(AuditFinding {
                id: "bp-aps-ok".to_string(),
                severity: "ok".to_string(),
                category: "blueprint".to_string(),
                title: format!(
                    "Nombre d'AP conforme au plan cible ({} détecté(s) / {} recommandé(s))",
                    aps_count, plan.recommended_aps
                ),
                detail: "La capacité radio déployée correspond à ton dimensionnement.".to_string(),
                unifi_path: "UniFi Devices".to_string(),
            });
        }

        if input.iot_devices > 0 {
            let has_iot_net = snapshot.networks.iter().any(|n| {
                let l = n.name.to_ascii_lowercase();
                l.contains("iot") || l.contains("domotique")
            });
            if !has_iot_net {
                score -= 10;
                findings.push(AuditFinding {
                    id: "bp-vlan-iot-missing".to_string(),
                    severity: "warning".to_string(),
                    category: "vlans".to_string(),
                    title: "Aucun VLAN dédié IoT détecté".to_string(),
                    detail: format!(
                        "Ton plan prévoit {} objets IoT. Crée un réseau dédié (ex. VLAN 20 IoT) isolé du LAN principal.",
                        input.iot_devices
                    ),
                    unifi_path: "Settings -> Networks -> New Virtual Network".to_string(),
                });
            } else {
                findings.push(AuditFinding {
                    id: "bp-vlan-iot-ok".to_string(),
                    severity: "ok".to_string(),
                    category: "vlans".to_string(),
                    title: "Segmentation VLAN IoT présente".to_string(),
                    detail: "Un réseau dédié IoT est bien configuré sur le contrôleur.".to_string(),
                    unifi_path: "Settings -> Networks".to_string(),
                });
            }
        }

        if input.guest_wifi {
            let has_guest = wifi_enabled.iter().any(|w| {
                let l = w.name.to_ascii_lowercase();
                l.contains("guest") || l.contains("invit")
            });
            if !has_guest {
                score -= 6;
                findings.push(AuditFinding {
                    id: "bp-wifi-guest-missing".to_string(),
                    severity: "info".to_string(),
                    category: "blueprint".to_string(),
                    title: "SSID Invités prévu au plan mais non détecté".to_string(),
                    detail: "Crée un Wi-Fi invités isolé si tu souhaites séparer les visiteurs de ton LAN."
                        .to_string(),
                    unifi_path: "Settings -> WiFi -> Create New".to_string(),
                });
            }
        }

        evaluate_checklist(&plan.checklist, snapshot, plan, aps_count)
    } else {
        Vec::new()
    };

    if findings.is_empty() {
        findings.push(AuditFinding {
            id: "all-clear".to_string(),
            severity: "ok".to_string(),
            category: "devices".to_string(),
            title: "Aucune anomalie détectée".to_string(),
            detail: "Les équipements, réseaux et paramètres Wi-Fi exposés par l'API sont sains."
                .to_string(),
            unifi_path: "Dashboard".to_string(),
        });
    }

    findings.sort_by_key(|f| match f.severity.as_str() {
        "critical" => 0,
        "warning" => 1,
        "info" => 2,
        _ => 3,
    });

    let critical_count = findings.iter().filter(|f| f.severity == "critical").count();
    let warning_count = findings.iter().filter(|f| f.severity == "warning").count();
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
            max_tx_retries_pct,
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
    use crate::blueprint::compute_blueprint;
    use crate::unifi::{
        ClassicTelemetry, DeviceInfo, EndpointsStatus, NetworkInfo, RadioInfo, StickyClient,
        WifiInfo,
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
        }
    }

    #[test]
    fn healthy_snapshot_scores_100() {
        let snap = sample_snapshot();
        let report = run_audit(&snap, None);
        assert_eq!(report.health_score, 100);
        assert_eq!(report.summary.critical_count, 0);
        assert_eq!(report.summary.warning_count, 0);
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
        let report = run_audit(&snap, Some(&(input, plan)));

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
}
