use serde::Serialize;

use crate::blueprint::{BlueprintInput, BlueprintPlan};
use crate::unifi::SiteSnapshot;

#[derive(Debug, Clone, Serialize)]
pub struct AuditFinding {
    pub id: String,
    pub severity: String, // "critical", "warning", "info", "ok"
    pub category: String, // "devices", "wifi", "vlans", "security", "blueprint"
    pub title: String,
    pub detail: String,
    pub unifi_path: String,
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
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub site_name: String,
    pub application_version: Option<String>,
    pub health_score: u8,
    pub blueprint_active: bool,
    pub summary: AuditSummary,
    pub findings: Vec<AuditFinding>,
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

    // 1. Équipements hors ligne ou en erreur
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

    // 2. Densité de SSID (overhead airtime)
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

    // 3. Audit détaillé de chaque SSID actif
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
                title: format!("Isolation client désactivée sur le réseau invités '{}'", wifi.name),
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

    // 4. Comparaison « Plan cible (Blueprint) vs Réalité »
    if let Some((input, plan)) = blueprint {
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
                    "Ton plan cible ({} m², cloisons '{}', {} clients) recommande au moins {} points d'accès.",
                    input.surface_m2, input.wall_material, input.clients_total, plan.recommended_aps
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
    }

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

    AuditReport {
        site_name: snapshot.site_name.clone(),
        application_version: snapshot.application_version.clone(),
        health_score: score.clamp(0, 100) as u8,
        blueprint_active: blueprint.is_some(),
        summary: AuditSummary {
            devices_total: snapshot.devices.len(),
            devices_online,
            aps_count,
            networks_count: snapshot.networks.len(),
            wifi_enabled_count: wifi_enabled.len(),
            clients_count: snapshot.clients.len(),
            critical_count,
            warning_count,
        },
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blueprint::compute_blueprint;
    use crate::unifi::{DeviceInfo, EndpointsStatus, NetworkInfo, WifiInfo};

    fn sample_snapshot() -> SiteSnapshot {
        SiteSnapshot {
            application_version: Some("10.1.84".to_string()),
            site_id: "site-1".to_string(),
            site_name: "Default".to_string(),
            endpoints_status: EndpointsStatus {
                info: true,
                devices: true,
                clients: true,
                networks: true,
                wifi: true,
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
    fn detects_open_wifi_and_blueprint_gap() {
        let mut snap = sample_snapshot();
        snap.networks.retain(|n| n.name != "IoT");
        snap.wifis.push(WifiInfo {
            id: "w2".to_string(),
            name: "Guest".to_string(),
            enabled: true,
            wifi_type: "STANDARD".to_string(),
            security_type: "OPEN".to_string(),
            client_isolation: Some(false),
            hide_name: Some(true),
            frequencies_ghz: vec!["2.4".to_string()],
            band_steering: None,
            bss_transition: None,
            mlo_enabled: None,
        });

        let input = BlueprintInput {
            surface_m2: 120,
            wall_material: "brique".to_string(),
            clients_total: 40,
            iot_devices: 10,
            guest_wifi: true,
        };
        let plan = compute_blueprint(&input);
        let report = run_audit(&snap, Some(&(input, plan)));

        assert!(report.health_score < 60);
        assert_eq!(report.summary.critical_count, 1);
        assert!(report
            .findings
            .iter()
            .any(|f| f.id == "bp-vlan-iot-missing"));
        assert!(report.findings.iter().any(|f| f.id == "bp-aps-gap"));
    }
}
