use serde::{Deserialize, Serialize};

fn default_one() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BlueprintInput {
    pub surface_m2: u32,
    #[serde(default = "default_one")]
    pub floors: u32,
    pub wall_material: String, // "placo", "brique", "beton"
    pub clients_total: u32,
    pub iot_devices: u32,
    pub guest_wifi: bool,
    #[serde(default)]
    pub camera_count: u32,
    #[serde(default)]
    pub work_vlan: bool,
    #[serde(default = "default_true")]
    pub has_poe_wiring: bool,
    #[serde(default = "default_true")]
    pub isp_bridge_mode: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct VlanSpec {
    pub id: u16,
    pub name: String,
    pub cidr: String,
    pub purpose: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ChecklistItem {
    pub id: String,
    pub title: String,
    pub category: String,
    pub expected: String,
    pub unifi_path: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct BlueprintPlan {
    pub recommended_aps: u32,
    pub vlans: Vec<String>,
    #[serde(default)]
    pub vlan_specs: Vec<VlanSpec>,
    pub ssid_strategy: Vec<String>,
    pub radio_notes: Vec<String>,
    #[serde(default)]
    pub firewall_rules: Vec<String>,
    #[serde(default)]
    pub checklist: Vec<ChecklistItem>,
}

pub fn compute_blueprint(input: &BlueprintInput) -> BlueprintPlan {
    let floors = input.floors.max(1);
    let coverage_per_ap: f64 = match input.wall_material.as_str() {
        "beton" => 55.0,
        "brique" => 75.0,
        _ => 100.0,
    };

    let ap_by_area = ((input.surface_m2.max(1) as f64) / coverage_per_ap).ceil() as u32;
    let ap_by_clients = ((input.clients_total.max(1) as f64) / 35.0).ceil() as u32;
    let ap_by_floors = if floors > 1 && (input.wall_material == "beton" || input.surface_m2 >= 90) {
        floors
    } else {
        1
    };
    let recommended_aps = ap_by_area.max(ap_by_clients).max(ap_by_floors).max(1);

    let mut vlan_specs = vec![VlanSpec {
        id: 10,
        name: "Trusted".to_string(),
        cidr: "192.168.10.0/24".to_string(),
        purpose: "Postes de travail, smartphones, serveurs et NAS".to_string(),
    }];
    let mut vlans =
        vec!["VLAN 10 — Trusted (192.168.10.0/24 : postes, smartphones, NAS)".to_string()];
    let mut ssid_strategy = vec![
        "SSID Principal (5/6 GHz, WPA3/WPA2-Transition, PMF Optionnel -> VLAN 10)".to_string(),
    ];
    let mut firewall_rules = vec![
        "Allow Established/Related sur toutes les zones avant les règles de blocage.".to_string(),
    ];
    let mut checklist = vec![
        ChecklistItem {
            id: "chk-aps".to_string(),
            title: format!("Déployer au moins {} point(s) d'accès", recommended_aps),
            category: "hardware".to_string(),
            expected: format!(">= {} AP adopté(s) et en ligne", recommended_aps),
            unifi_path: "UniFi Devices".to_string(),
        },
        ChecklistItem {
            id: "chk-ssid-budget".to_string(),
            title: "Limiter la diffusion à 4 SSID actifs maximum".to_string(),
            category: "wifi".to_string(),
            expected: "<= 4 SSID actifs (préserver l'airtime)".to_string(),
            unifi_path: "Settings -> WiFi".to_string(),
        },
    ];

    if input.iot_devices > 0 {
        vlan_specs.push(VlanSpec {
            id: 20,
            name: "IoT".to_string(),
            cidr: "192.168.20.0/24".to_string(),
            purpose: format!("{} objets connectés isolés du LAN", input.iot_devices),
        });
        vlans.push(format!(
            "VLAN 20 — IoT (192.168.20.0/24 : {} appareils, isolé de Trusted, mDNS contrôlé)",
            input.iot_devices
        ));
        ssid_strategy
            .push("SSID IoT (2.4 GHz uniquement, WPA2, PMF désactivé -> VLAN 20)".to_string());
        firewall_rules.push(
            "Trusted -> IoT : Allow (initiation autorisée, retour via Established/Related)."
                .to_string(),
        );
        firewall_rules.push(
            "IoT -> RFC1918 (LAN internes) : Block (sauf DNS local port 53 si nécessaire)."
                .to_string(),
        );
        checklist.push(ChecklistItem {
            id: "chk-vlan-iot".to_string(),
            title: "Créer un VLAN dédié IoT".to_string(),
            category: "vlans".to_string(),
            expected: "Réseau virtuel nommé IoT / Domotique actif".to_string(),
            unifi_path: "Settings -> Networks -> New Virtual Network".to_string(),
        });
        checklist.push(ChecklistItem {
            id: "chk-wifi-iot-24".to_string(),
            title: "Restreindre le SSID IoT à la bande 2.4 GHz".to_string(),
            category: "wifi".to_string(),
            expected: "SSID IoT actif en 2.4 GHz uniquement".to_string(),
            unifi_path: "Settings -> WiFi -> IoT -> WiFi Band".to_string(),
        });
    }

    if input.guest_wifi {
        vlan_specs.push(VlanSpec {
            id: 30,
            name: "Invités".to_string(),
            cidr: "192.168.30.0/24".to_string(),
            purpose: "Visiteurs avec Client Isolation et accès WAN uniquement".to_string(),
        });
        vlans.push(
            "VLAN 30 — Invités (192.168.30.0/24 : Client Isolation, WAN uniquement)".to_string(),
        );
        ssid_strategy
            .push("SSID Invités (2.4 + 5 GHz, Client Isolation activée -> VLAN 30)".to_string());
        firewall_rules
            .push("Invités -> RFC1918 : Block strict + Client Device Isolation.".to_string());
        checklist.push(ChecklistItem {
            id: "chk-wifi-guest".to_string(),
            title: "Activer un SSID Invités avec isolation client".to_string(),
            category: "security".to_string(),
            expected: "SSID Invités/Guest actif + Client Isolation = true".to_string(),
            unifi_path: "Settings -> WiFi -> Guest -> Client Device Isolation".to_string(),
        });
    }

    if input.camera_count > 0 {
        vlan_specs.push(VlanSpec {
            id: 40,
            name: "Caméras".to_string(),
            cidr: "192.168.40.0/24".to_string(),
            purpose: format!(
                "{} caméra(s) / NVR sans accès Internet direct",
                input.camera_count
            ),
        });
        vlans.push(format!(
            "VLAN 40 — Caméras (192.168.40.0/24 : {} équipement(s), sans sortie WAN)",
            input.camera_count
        ));
        firewall_rules
            .push("Caméras -> WAN : Block (flux strictement local vers NVR/Protect).".to_string());
        checklist.push(ChecklistItem {
            id: "chk-vlan-cam".to_string(),
            title: "Isoler les caméras dans un VLAN dédié".to_string(),
            category: "vlans".to_string(),
            expected: "Réseau Caméras / Protect configuré".to_string(),
            unifi_path: "Settings -> Networks -> New Virtual Network".to_string(),
        });
    }

    if input.work_vlan {
        vlan_specs.push(VlanSpec {
            id: 50,
            name: "Télétravail".to_string(),
            cidr: "192.168.50.0/24".to_string(),
            purpose: "PC professionnel isolé du réseau personnel".to_string(),
        });
        vlans.push(
            "VLAN 50 — Télétravail (192.168.50.0/24 : poste pro isolé du LAN perso)".to_string(),
        );
        firewall_rules.push(
            "Télétravail <-> Trusted/IoT : Block bidirectionnel (sortie WAN dédiée).".to_string(),
        );
    }

    let mut radio_notes = vec![
        "2.4 GHz : largeur 20 MHz stricte, canaux 1 / 6 / 11 uniquement.".to_string(),
        "5 GHz : largeur 80 MHz par défaut (40 MHz si voisinage dense, éviter les canaux DFS en cas de radars).".to_string(),
    ];

    if recommended_aps > 1 {
        radio_notes.push(
            "Multi-AP : désactiver la puissance TX 'Auto' (2.4 GHz en Low, 5 GHz en Medium) et activer BSS Transition (802.11v)."
                .to_string(),
        );
    }

    if !input.has_poe_wiring {
        radio_notes.push(
            "Sans câblage RJ45/PoE aux emplacements AP : privilégier un backhaul filaire dès que possible (le Mesh divise le débit 5 GHz par 2)."
                .to_string(),
        );
    }

    if !input.isp_bridge_mode {
        radio_notes.push(
            "Box opérateur non bridgée : risque de Double NAT. Basculer la box en mode Bridge (ou DMZ dédiée) pour la passerelle UniFi."
                .to_string(),
        );
    }

    checklist.push(ChecklistItem {
        id: "chk-radio-24".to_string(),
        title: "Régler le 2.4 GHz en 20 MHz sur les canaux 1, 6 ou 11".to_string(),
        category: "radio".to_string(),
        expected: "Largeur 20 MHz + canal 1/6/11 (vérifié via Classic API)".to_string(),
        unifi_path: "UniFi Devices -> [AP] -> Settings -> Radios".to_string(),
    });

    if recommended_aps > 1 {
        checklist.push(ChecklistItem {
            id: "chk-tx-power".to_string(),
            title: "Sortir les puissances TX du mode 'Auto'".to_string(),
            category: "radio".to_string(),
            expected: "Puissance TX manuelle (Low/Medium) sur les AP".to_string(),
            unifi_path: "UniFi Devices -> [AP] -> Settings -> Radios -> Transmit Power".to_string(),
        });
    }

    checklist.push(ChecklistItem {
        id: "chk-fw-matrix".to_string(),
        title: "Appliquer les règles d'isolation inter-VLAN".to_string(),
        category: "security".to_string(),
        expected: "Zone-Based Firewall / règles RFC1918 validées".to_string(),
        unifi_path: "Settings -> Policy Engine / Firewall".to_string(),
    });

    BlueprintPlan {
        recommended_aps,
        vlans,
        vlan_specs,
        ssid_strategy,
        radio_notes,
        firewall_rules,
        checklist,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blueprint_brique_multi_ap_with_iot_and_guest() {
        let input = BlueprintInput {
            surface_m2: 105,
            floors: 1,
            wall_material: "brique".to_string(),
            clients_total: 35,
            iot_devices: 12,
            guest_wifi: true,
            camera_count: 0,
            work_vlan: false,
            has_poe_wiring: true,
            isp_bridge_mode: true,
        };
        let plan = compute_blueprint(&input);
        assert_eq!(plan.recommended_aps, 2);
        assert_eq!(plan.vlans.len(), 3);
        assert_eq!(plan.ssid_strategy.len(), 3);
        assert!(plan.radio_notes.iter().any(|n| n.contains("Multi-AP")));
        assert!(plan.checklist.iter().any(|c| c.id == "chk-vlan-iot"));
    }

    #[test]
    fn blueprint_deserializes_legacy_v01_json() {
        let legacy = r#"{"surface_m2":105,"wall_material":"brique","clients_total":35,"iot_devices":12,"guest_wifi":true}"#;
        let parsed: BlueprintInput = serde_json::from_str(legacy).expect("compat v0.1");
        assert_eq!(parsed.floors, 1);
        assert!(parsed.has_poe_wiring);
        assert!(parsed.isp_bridge_mode);
        assert_eq!(parsed.camera_count, 0);
    }

    #[test]
    fn blueprint_multi_floor_cameras_and_work() {
        let input = BlueprintInput {
            surface_m2: 130,
            floors: 2,
            wall_material: "beton".to_string(),
            clients_total: 45,
            iot_devices: 10,
            guest_wifi: true,
            camera_count: 4,
            work_vlan: true,
            has_poe_wiring: false,
            isp_bridge_mode: false,
        };
        let plan = compute_blueprint(&input);
        assert_eq!(plan.recommended_aps, 3);
        assert_eq!(plan.vlan_specs.len(), 5);
        assert!(plan.radio_notes.iter().any(|n| n.contains("Double NAT")));
    }
}
