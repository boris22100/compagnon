use serde::Serialize;
use serde_json::Value;

const SENSITIVE_PORTS: [u16; 10] = [21, 22, 23, 445, 1433, 3306, 3389, 5432, 5900, 6379];

const IOT_SIGNATURES: [&str; 23] = [
    "espressif",
    "tuya",
    "shelly",
    "aqara",
    "sonoff",
    "netatmo",
    "signify",
    "philips lighting",
    "roborock",
    "irobot",
    "eufy",
    "meross",
    "switchbot",
    "somfy",
    "tapo",
    "kasa",
    "tasmota",
    "broadlink",
    "wyze",
    "yeelight",
    "wiz",
    "sonnette",
    "capteur",
];

#[derive(Debug, Clone, Serialize)]
pub struct PortForwardInfo {
    pub name: String,
    pub enabled: bool,
    pub dst_port: String,
    pub fwd_ip: String,
    pub fwd_port: String,
    pub proto: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SecurityTelemetry {
    pub upnp_enabled: Option<bool>,
    pub port_forwards: Vec<PortForwardInfo>,
}

fn val_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

pub fn parse_upnp_setting(raw_settings: &[Value]) -> Option<bool> {
    // Priorité à l'objet de configuration "usg"
    for item in raw_settings {
        if item.get("key").and_then(Value::as_str) == Some("usg") {
            if let Some(enabled) = item.get("upnp_enabled").and_then(Value::as_bool) {
                return Some(enabled);
            }
        }
    }
    raw_settings
        .iter()
        .find_map(|item| item.get("upnp_enabled").and_then(Value::as_bool))
}

pub fn parse_port_forwards(raw: &[Value]) -> Vec<PortForwardInfo> {
    raw.iter()
        .map(|item| PortForwardInfo {
            name: item
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("Règle sans nom")
                .to_string(),
            enabled: item.get("enabled").and_then(Value::as_bool).unwrap_or(true),
            dst_port: val_str(item.get("dst_port")),
            fwd_ip: val_str(item.get("fwd")),
            fwd_port: val_str(item.get("fwd_port")),
            proto: item
                .get("proto")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("tcp_udp")
                .to_string(),
        })
        .collect()
}

pub fn find_sensitive_port(port_spec: &str) -> Option<u16> {
    for token in port_spec.split(',') {
        let part = token.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                let (lo, hi) = if start <= end {
                    (start, end)
                } else {
                    (end, start)
                };
                for &p in &SENSITIVE_PORTS {
                    if p >= lo && p <= hi {
                        return Some(p);
                    }
                }
            }
        } else if let Ok(port) = part.parse::<u16>() {
            if SENSITIVE_PORTS.contains(&port) {
                return Some(port);
            }
        }
    }
    None
}

pub fn is_likely_iot(name: &str, oui: Option<&str>) -> bool {
    let lower_name = name.to_ascii_lowercase();
    let lower_oui = oui.unwrap_or_default().to_ascii_lowercase();
    IOT_SIGNATURES
        .iter()
        .any(|sig| lower_name.contains(sig) || lower_oui.contains(sig))
}

pub fn is_main_network(
    network_name: Option<&str>,
    essid: Option<&str>,
    default_net_names: &[String],
) -> bool {
    let is_isolated_label = |label: &str| {
        label.contains("iot")
            || label.contains("domotique")
            || label.contains("guest")
            || label.contains("invit")
            || label.contains("cam")
            || label.contains("protect")
            || label.contains("work")
            || label.contains("teletravail")
    };

    if let Some(net) = network_name.map(str::trim).filter(|s| !s.is_empty()) {
        let l = net.to_ascii_lowercase();
        if is_isolated_label(&l) {
            return false;
        }
        return default_net_names.iter().any(|d| d == &l)
            || l == "default"
            || l == "lan"
            || l.contains("trusted")
            || l.contains("main")
            || l.contains("principal");
    }

    if let Some(ssid) = essid.map(str::trim).filter(|s| !s.is_empty()) {
        let l = ssid.to_ascii_lowercase();
        return !is_isolated_label(&l);
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_upnp_and_port_forwards() {
        let settings = vec![
            json!({"key": "mgmt", "auto_upgrade": true}),
            json!({"key": "usg", "upnp_enabled": true}),
        ];
        assert_eq!(parse_upnp_setting(&settings), Some(true));

        let pfs = parse_port_forwards(&[json!({
            "name": "SSH-Lab",
            "enabled": true,
            "dst_port": 22,
            "fwd": "192.168.1.23",
            "fwd_port": "22",
            "proto": "tcp"
        })]);
        assert_eq!(pfs.len(), 1);
        assert_eq!(find_sensitive_port(&pfs[0].dst_port), Some(22));
        assert_eq!(find_sensitive_port("3380-3395"), Some(3389));
        assert_eq!(find_sensitive_port("443,8443"), None);
    }

    #[test]
    fn detects_iot_signatures_and_main_network() {
        assert!(is_likely_iot("Prise-Salon", Some("Espressif Inc.")));
        assert!(is_likely_iot("tapo-p110", None));
        assert!(!is_likely_iot("Pixel-11-Pro", Some("Google, Inc.")));

        let defaults = vec!["default".to_string()];
        assert!(is_main_network(Some("Default"), Some("Maison"), &defaults));
        assert!(!is_main_network(Some("IoT"), Some("Maison-IoT"), &defaults));
    }
}
