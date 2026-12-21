use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlueprintInput {
    pub surface_m2: u32,
    pub floors: u32,
    pub wall_material: String, // "placo", "brique", "beton"
    pub clients_total: u32,
    pub iot_devices: u32,
    pub guest_wifi: bool,
    pub camera_count: u32,
    pub work_vlan: bool,
    pub has_poe_wiring: bool,
    pub isp_bridge_mode: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanSpec {
    pub id: u16,
    pub name: String,
    pub cidr: String,
    pub purpose: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChecklistItem {
    pub id: String,
    pub title: String,
    pub category: String,
    pub expected: String,
    pub unifi_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlueprintPlan {
    pub recommended_aps: u32,
    pub vlans: Vec<String>,
    pub vlan_specs: Vec<VlanSpec>,
    pub ssid_strategy: Vec<String>,
    pub radio_notes: Vec<String>,
    pub firewall_rules: Vec<String>,
    pub checklist: Vec<ChecklistItem>,
}

fn pick<'a>(lang: &str, fr: &'a str, en: &'a str, es: &'a str) -> &'a str {
    match lang {
        "en" => en,
        "es" => es,
        _ => fr,
    }
}

pub fn compute_blueprint(input: &BlueprintInput) -> BlueprintPlan {
    compute_blueprint_lang(input, "fr")
}

pub fn compute_blueprint_lang(input: &BlueprintInput, lang: &str) -> BlueprintPlan {
    let area_per_ap = match input.wall_material.to_ascii_lowercase().as_str() {
        "placo" => 110u32,
        "beton" => 60u32,
        _ => 80u32,
    };

    let by_area = input.surface_m2.max(10).div_ceil(area_per_ap);
    let by_floors = input.floors.max(1);
    let by_clients = input.clients_total.max(1).div_ceil(35);
    let recommended_aps = by_area.max(by_floors).max(by_clients).max(1);

    let mut vlan_specs = vec![VlanSpec {
        id: 10,
        name: "Trusted".to_string(),
        cidr: "192.168.10.0/24".to_string(),
        purpose: pick(
            lang,
            "Postes de travail, smartphones, serveurs et NAS",
            "Workstations, smartphones, servers and NAS",
            "Equipos de trabajo, smartphones, servidores y NAS",
        )
        .to_string(),
    }];

    let mut ssid_strategy = vec![pick(
        lang,
        "SSID Principal (5/6 GHz, WPA3/WPA2-Transition, PMF Optionnel -> VLAN 10)",
        "Primary SSID (5/6 GHz, WPA3/WPA2-Transition, Optional PMF -> VLAN 10)",
        "SSID Principal (5/6 GHz, WPA3/WPA2-Transition, PMF Opcional -> VLAN 10)",
    )
    .to_string()];

    let mut firewall_rules = vec![pick(
        lang,
        "Allow Established/Related sur toutes les zones avant les règles de blocage.",
        "Allow Established/Related across all zones before block rules.",
        "Permitir Established/Related en todas las zonas antes de las reglas de bloqueo.",
    )
    .to_string()];

    let mut checklist = vec![
        ChecklistItem {
            id: "chk-aps".to_string(),
            title: pick(
                lang,
                "Nombre de points d'accès conforme",
                "Recommended number of access points",
                "Número de puntos de acceso conforme",
            )
            .to_string(),
            category: "blueprint".to_string(),
            expected: match lang {
                "en" => format!("At least {} UniFi AP(s) adopted", recommended_aps),
                "es" => format!("Al menos {} AP UniFi adoptado(s)", recommended_aps),
                _ => format!("Au moins {} AP UniFi adopté(s)", recommended_aps),
            },
            unifi_path: "UniFi Devices".to_string(),
        },
        ChecklistItem {
            id: "chk-ssid-budget".to_string(),
            title: pick(
                lang,
                "Budget SSID maîtrisé (<= 4 SSID actifs)",
                "Controlled SSID budget (<= 4 active SSIDs)",
                "Presupuesto SSID controlado (<= 4 SSID activos)",
            )
            .to_string(),
            category: "wifi".to_string(),
            expected: pick(
                lang,
                "Maximum 4 SSID actifs par radio pour préserver l'airtime",
                "Maximum 4 active SSIDs per radio to preserve airtime",
                "Máximo 4 SSID activos por radio para preservar el airtime",
            )
            .to_string(),
            unifi_path: "Settings -> WiFi".to_string(),
        },
    ];

    if input.iot_devices > 0 {
        vlan_specs.push(VlanSpec {
            id: 20,
            name: "IoT".to_string(),
            cidr: "192.168.20.0/24".to_string(),
            purpose: match lang {
                "en" => format!("{} smart/IoT devices isolated from LAN", input.iot_devices),
                "es" => format!("{} dispositivos IoT aislados de la LAN", input.iot_devices),
                _ => format!("{} objets connectés isolés du LAN", input.iot_devices),
            },
        });
        ssid_strategy.push(
            pick(
                lang,
                "SSID IoT (2.4 GHz uniquement, WPA2, PMF désactivé -> VLAN 20)",
                "IoT SSID (2.4 GHz only, WPA2, PMF disabled -> VLAN 20)",
                "SSID IoT (solo 2.4 GHz, WPA2, PMF desactivado -> VLAN 20)",
            )
            .to_string(),
        );
        firewall_rules.push(
            pick(
                lang,
                "Trusted -> IoT : Allow (initiation autorisée, retour via Established/Related).",
                "Trusted -> IoT: Allow (outbound initiation, return via Established/Related).",
                "Trusted -> IoT: Permitir (inicio autorizado, retorno vía Established/Related).",
            )
            .to_string(),
        );
        firewall_rules.push(
            pick(
                lang,
                "IoT -> RFC1918 (LAN internes) : Block (sauf DNS local port 53 si nécessaire).",
                "IoT -> RFC1918 (internal LANs): Block (except local DNS port 53 if needed).",
                "IoT -> RFC1918 (LAN internas): Bloquear (salvo DNS local puerto 53 si es necesario).",
            )
            .to_string(),
        );
        checklist.push(ChecklistItem {
            id: "chk-vlan-iot".to_string(),
            title: pick(
                lang,
                "VLAN dédié IoT créé",
                "Dedicated IoT VLAN created",
                "VLAN dedicada para IoT creada",
            )
            .to_string(),
            category: "vlans".to_string(),
            expected: pick(
                lang,
                "Un réseau virtuel IoT/Domotique actif",
                "An active IoT virtual network",
                "Una red virtual IoT/Domótica activa",
            )
            .to_string(),
            unifi_path: "Settings -> Networks".to_string(),
        });
        checklist.push(ChecklistItem {
            id: "chk-wifi-iot-24".to_string(),
            title: pick(
                lang,
                "SSID IoT cantonné au 2.4 GHz",
                "IoT SSID restricted to 2.4 GHz",
                "SSID IoT limitado a 2.4 GHz",
            )
            .to_string(),
            category: "wifi".to_string(),
            expected: pick(
                lang,
                "SSID IoT diffusé uniquement sur 2.4 GHz (WPA2)",
                "IoT SSID broadcast on 2.4 GHz only (WPA2)",
                "SSID IoT emitido únicamente en 2.4 GHz (WPA2)",
            )
            .to_string(),
            unifi_path: "Settings -> WiFi -> IoT -> WiFi Band".to_string(),
        });
    }

    if input.guest_wifi {
        vlan_specs.push(VlanSpec {
            id: 30,
            name: pick(lang, "Invités", "Guests", "Invitados").to_string(),
            cidr: "192.168.30.0/24".to_string(),
            purpose: pick(
                lang,
                "Visiteurs avec Client Isolation et accès WAN uniquement",
                "Visitors with Client Isolation and WAN-only access",
                "Visitantes con Client Isolation y acceso solo a WAN",
            )
            .to_string(),
        });
        ssid_strategy.push(
            pick(
                lang,
                "SSID Invités (2.4 + 5 GHz, Client Isolation activée -> VLAN 30)",
                "Guest SSID (2.4 + 5 GHz, Client Isolation enabled -> VLAN 30)",
                "SSID Invitados (2.4 + 5 GHz, Client Isolation activada -> VLAN 30)",
            )
            .to_string(),
        );
        firewall_rules.push(
            pick(
                lang,
                "Invités -> RFC1918 : Block strict + Client Device Isolation.",
                "Guests -> RFC1918: Strict Block + Client Device Isolation.",
                "Invitados -> RFC1918: Bloqueo estricto + Client Device Isolation.",
            )
            .to_string(),
        );
        checklist.push(ChecklistItem {
            id: "chk-wifi-guest".to_string(),
            title: pick(
                lang,
                "Wi-Fi Invités isolé",
                "Isolated Guest Wi-Fi",
                "Wi-Fi Invitados aislado",
            )
            .to_string(),
            category: "security".to_string(),
            expected: pick(
                lang,
                "SSID Invités actif avec Client Device Isolation activée",
                "Active Guest SSID with Client Device Isolation enabled",
                "SSID Invitados activo con Client Device Isolation activada",
            )
            .to_string(),
            unifi_path: "Settings -> WiFi -> Guest -> Client Device Isolation".to_string(),
        });
    }

    if input.camera_count > 0 {
        vlan_specs.push(VlanSpec {
            id: 40,
            name: pick(lang, "Caméras", "Cameras", "Cámaras").to_string(),
            cidr: "192.168.40.0/24".to_string(),
            purpose: match lang {
                "en" => format!(
                    "{} IP camera(s) without direct WAN access",
                    input.camera_count
                ),
                "es" => format!(
                    "{} cámara(s) IP sin acceso directo a WAN",
                    input.camera_count
                ),
                _ => format!("{} caméra(s) IP sans accès WAN direct", input.camera_count),
            },
        });
        firewall_rules.push(
            pick(
                lang,
                "Caméras -> WAN & RFC1918 : Block (flux local vers NVR/Protect uniquement).",
                "Cameras -> WAN & RFC1918: Block (local stream to NVR/Protect only).",
                "Cámaras -> WAN y RFC1918: Bloquear (solo flujo local hacia NVR/Protect).",
            )
            .to_string(),
        );
        checklist.push(ChecklistItem {
            id: "chk-vlan-cam".to_string(),
            title: pick(
                lang,
                "VLAN dédié Caméras / Protect",
                "Dedicated Cameras / Protect VLAN",
                "VLAN dedicada Cámaras / Protect",
            )
            .to_string(),
            category: "vlans".to_string(),
            expected: pick(
                lang,
                "Réseau isolé pour les flux vidéo",
                "Isolated network for video streams",
                "Red aislada para flujos de vídeo",
            )
            .to_string(),
            unifi_path: "Settings -> Networks".to_string(),
        });
    }

    if input.work_vlan {
        vlan_specs.push(VlanSpec {
            id: 50,
            name: pick(lang, "Télétravail", "Work", "Teletrabajo").to_string(),
            cidr: "192.168.50.0/24".to_string(),
            purpose: pick(
                lang,
                "Postes professionnels isolés du LAN domestique",
                "Work devices isolated from home LAN",
                "Equipos de trabajo aislados de la LAN doméstica",
            )
            .to_string(),
        });
        firewall_rules.push(
            pick(
                lang,
                "Télétravail <-> Trusted/IoT : Block bidirectionnel (accès WAN uniquement).",
                "Work <-> Trusted/IoT: Bidirectional Block (WAN-only access).",
                "Teletrabajo <-> Trusted/IoT: Bloqueo bidireccional (solo acceso WAN).",
            )
            .to_string(),
        );
    }

    let mut radio_notes = vec![
        pick(
            lang,
            "2.4 GHz : largeur 20 MHz stricte, canaux 1 / 6 / 11 uniquement.",
            "2.4 GHz: strict 20 MHz width, non-overlapping channels 1 / 6 / 11 only.",
            "2.4 GHz: ancho estricto de 20 MHz, solo canales ortogonales 1 / 6 / 11.",
        )
        .to_string(),
        pick(
            lang,
            "5 GHz : largeur 80 MHz par défaut (40 MHz si voisinage dense, éviter les canaux DFS en cas de radars).",
            "5 GHz: 80 MHz width by default (40 MHz in dense neighborhoods, avoid DFS channels if radar hits occur).",
            "5 GHz: ancho de 80 MHz por defecto (40 MHz en entornos densos, evitar canales DFS si hay radares).",
        )
        .to_string(),
    ];

    if recommended_aps > 1 {
        radio_notes.push(
            pick(
                lang,
                "Multi-AP : désactiver la puissance TX 'Auto' (2.4 GHz en Low, 5 GHz en Medium) et activer BSS Transition (802.11v).",
                "Multi-AP: disable 'Auto' TX power (2.4 GHz Low, 5 GHz Medium) and enable BSS Transition (802.11v).",
                "Multi-AP: desactivar potencia TX 'Auto' (2.4 GHz en Low, 5 GHz en Medium) y activar BSS Transition (802.11v).",
            )
            .to_string(),
        );
    } else {
        radio_notes.push(
            pick(
                lang,
                "Mono-AP : maintenir la puissance 2.4 GHz un cran sous le 5 GHz pour favoriser la bascule des mobiles en 5 GHz.",
                "Single-AP: keep 2.4 GHz TX power one step below 5 GHz to encourage clients to prefer 5 GHz.",
                "Mono-AP: mantener la potencia de 2.4 GHz un nivel por debajo de 5 GHz para favorecer el salto a 5 GHz.",
            )
            .to_string(),
        );
    }

    if !input.has_poe_wiring {
        radio_notes.push(
            pick(
                lang,
                "Sans câblage RJ45 : le mesh sans fil consomme la moitié du débit 5 GHz par saut ; privilégier un câble Ethernet dès que possible.",
                "No Ethernet/PoE wiring: wireless meshing halves 5 GHz throughput per hop; prefer wired backhaul whenever possible.",
                "Sin cableado RJ45/PoE: el mesh inalámbrico reduce a la mitad el rendimiento 5 GHz por salto; priorizar enlace Ethernet.",
            )
            .to_string(),
        );
    }

    if !input.isp_bridge_mode {
        radio_notes.push(
            pick(
                lang,
                "Box opérateur non bridgée : risque de double NAT ; activer le mode Bridge ou la DMZ vers la passerelle UniFi et couper le Wi-Fi de la box.",
                "ISP router not in Bridge mode: double NAT risk; enable Bridge mode or DMZ toward the UniFi gateway and disable ISP Wi-Fi.",
                "Router del operador sin modo Bridge: riesgo de doble NAT; activar modo Bridge o DMZ hacia la pasarela UniFi y apagar su Wi-Fi.",
            )
            .to_string(),
        );
    }

    checklist.push(ChecklistItem {
        id: "chk-radio-24".to_string(),
        title: pick(
            lang,
            "Radios 2.4 GHz en 20 MHz sur canaux 1 / 6 / 11",
            "2.4 GHz radios set to 20 MHz on channels 1 / 6 / 11",
            "Radios 2.4 GHz en 20 MHz en canales 1 / 6 / 11",
        )
        .to_string(),
        category: "radio".to_string(),
        expected: pick(
            lang,
            "Largeur 20 MHz et canal orthogonal 1, 6 ou 11 sur chaque AP",
            "20 MHz channel width and orthogonal channel 1, 6 or 11 on every AP",
            "Ancho de 20 MHz y canal ortogonal 1, 6 u 11 en cada AP",
        )
        .to_string(),
        unifi_path: "UniFi Devices -> [AP] -> Settings -> Radios".to_string(),
    });

    checklist.push(ChecklistItem {
        id: "chk-tx-power".to_string(),
        title: pick(
            lang,
            "Puissance TX manuelle (pas de mode Auto)",
            "Manual TX power (avoid Auto mode)",
            "Potencia TX manual (evitar modo Auto)",
        )
        .to_string(),
        category: "radio".to_string(),
        expected: pick(
            lang,
            "2.4 GHz en Low/Medium, 5 GHz en Medium/High selon la densité",
            "2.4 GHz Low/Medium, 5 GHz Medium/High depending on density",
            "2.4 GHz en Low/Medium, 5 GHz en Medium/High según la densidad",
        )
        .to_string(),
        unifi_path: "UniFi Devices -> [AP] -> Settings -> Radios -> Transmit Power".to_string(),
    });

    let vlans = vlan_specs
        .iter()
        .map(|v| format!("VLAN {} — {} ({})", v.id, v.name, v.cidr))
        .collect();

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
    fn computes_localized_blueprint_plans() {
        let input = BlueprintInput {
            surface_m2: 105,
            floors: 1,
            wall_material: "brique".to_string(),
            clients_total: 30,
            iot_devices: 20,
            guest_wifi: true,
            camera_count: 0,
            work_vlan: false,
            has_poe_wiring: true,
            isp_bridge_mode: true,
        };

        let fr = compute_blueprint_lang(&input, "fr");
        let en = compute_blueprint_lang(&input, "en");
        let es = compute_blueprint_lang(&input, "es");

        assert_eq!(fr.recommended_aps, 2);
        assert_eq!(en.recommended_aps, 2);
        assert_eq!(es.recommended_aps, 2);
        assert!(en.vlan_specs.iter().any(|v| v.name == "Guests"));
        assert!(es.vlan_specs.iter().any(|v| v.name == "Invitados"));
        assert!(en.ssid_strategy[0].starts_with("Primary SSID"));
        assert!(es.firewall_rules[0].starts_with("Permitir"));
    }
}
