use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BlueprintInput {
    pub surface_m2: u32,
    pub wall_material: String, // "placo", "brique", "beton"
    pub clients_total: u32,
    pub iot_devices: u32,
    pub guest_wifi: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct BlueprintPlan {
    pub recommended_aps: u32,
    pub vlans: Vec<String>,
    pub ssid_strategy: Vec<String>,
    pub radio_notes: Vec<String>,
}

pub fn compute_blueprint(input: &BlueprintInput) -> BlueprintPlan {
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
