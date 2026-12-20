use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};
use tracing::warn;

#[derive(Clone)]
pub struct UnifiClient {
    http: reqwest::Client,
    base_url: Option<String>,
    api_key: Option<String>,
    preferred_site_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EndpointsStatus {
    pub info: bool,
    pub devices: bool,
    pub clients: bool,
    pub networks: bool,
    pub wifi: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub model: String,
    pub mac: String,
    pub ip: String,
    pub state: String,
    pub is_ap: bool,
    pub firmware_version: Option<String>,
    pub firmware_updatable: Option<bool>,
    pub cpu_pct: Option<f64>,
    pub memory_pct: Option<f64>,
    pub tx_retries_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkInfo {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub vlan_id: Option<u64>,
    pub is_default: bool,
    pub internet_access_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WifiInfo {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub wifi_type: String,
    pub security_type: String,
    pub client_isolation: Option<bool>,
    pub hide_name: Option<bool>,
    pub frequencies_ghz: Vec<String>,
    pub band_steering: Option<bool>,
    pub bss_transition: Option<bool>,
    pub mlo_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientInfo {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub mac: String,
    pub connection_type: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteSnapshot {
    pub application_version: Option<String>,
    pub site_id: String,
    pub site_name: String,
    pub endpoints_status: EndpointsStatus,
    pub devices: Vec<DeviceInfo>,
    pub networks: Vec<NetworkInfo>,
    pub wifis: Vec<WifiInfo>,
    pub clients: Vec<ClientInfo>,
}

impl UnifiClient {
    pub fn from_env() -> Self {
        let insecure_tls = std::env::var("UNIFI_INSECURE_TLS")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(true);

        let http = reqwest::Client::builder()
            .danger_accept_invalid_certs(insecure_tls)
            .timeout(Duration::from_secs(12))
            .build()
            .expect("Échec d'initialisation du client HTTP");

        let base_url = std::env::var("UNIFI_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());

        let api_key = std::env::var("UNIFI_API_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let preferred_site_id = std::env::var("UNIFI_SITE_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        Self {
            http,
            base_url,
            api_key,
            preferred_site_id,
        }
    }

    pub fn is_configured(&self) -> bool {
        self.base_url.is_some() && self.api_key.is_some()
    }

    async fn get_v1(&self, path: &str) -> Result<(u16, Value), String> {
        let (Some(url), Some(api_key)) = (&self.base_url, &self.api_key) else {
            return Err("UNIFI_URL ou UNIFI_API_KEY non configuré".to_string());
        };

        let endpoint = format!("{}/proxy/network/integration/v1/{}", url, path);
        let resp = self
            .http
            .get(&endpoint)
            .header("X-API-KEY", api_key)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| e.to_string())?;

        let status = resp.status().as_u16();
        let body: Value = resp
            .json()
            .await
            .unwrap_or_else(|_| json!({ "raw": "Réponse non-JSON" }));

        Ok((status, body))
    }

    pub async fn test_sites(&self) -> Result<(u16, Value), String> {
        self.get_v1("sites").await
    }

    async fn fetch_list(&self, path: &str) -> (bool, Vec<Value>) {
        match self.get_v1(path).await {
            Ok((status, body)) if (200..300).contains(&status) => {
                let items = body
                    .get("data")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                (true, items)
            }
            Ok((status, _)) => {
                warn!("Endpoint UniFi '{}' a répondu HTTP {}", path, status);
                (false, Vec::new())
            }
            Err(err) => {
                warn!("Erreur endpoint UniFi '{}': {}", path, err);
                (false, Vec::new())
            }
        }
    }

    pub async fn fetch_snapshot(&self) -> Result<SiteSnapshot, String> {
        let (sites_status, sites_body) = self.get_v1("sites").await?;
        if !(200..300).contains(&sites_status) {
            return Err(format!("Échec lecture /sites (HTTP {})", sites_status));
        }

        let sites = sites_body
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| "Format /sites inattendu".to_string())?;

        let chosen_site = if let Some(ref wanted) = self.preferred_site_id {
            sites.iter().find(|s| {
                s.get("id").and_then(Value::as_str) == Some(wanted.as_str())
                    || s.get("internalReference").and_then(Value::as_str) == Some(wanted.as_str())
            })
        } else {
            sites.first()
        }
        .ok_or_else(|| "Aucun site UniFi trouvé".to_string())?;

        let site_id = chosen_site
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Site sans identifiant".to_string())?
            .to_string();

        let site_name = chosen_site
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Default")
            .to_string();

        let devices_path = format!("sites/{}/devices?limit=200", site_id);
        let clients_path = format!("sites/{}/clients?limit=200", site_id);
        let networks_path = format!("sites/{}/networks?limit=200", site_id);
        let wifi_path = format!("sites/{}/wifi/broadcasts?limit=200", site_id);

        let (info_res, dev_res, cli_res, net_res, wifi_res) = tokio::join!(
            self.get_v1("info"),
            self.fetch_list(&devices_path),
            self.fetch_list(&clients_path),
            self.fetch_list(&networks_path),
            self.fetch_list(&wifi_path),
        );

        let (info_ok, application_version) = match info_res {
            Ok((status, body)) if (200..300).contains(&status) => (
                true,
                body.get("applicationVersion")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
            ),
            _ => (false, None),
        };

        let (devices_ok, raw_devices) = dev_res;
        let (clients_ok, raw_clients) = cli_res;
        let (networks_ok, raw_networks) = net_res;
        let (wifi_ok, raw_wifis) = wifi_res;

        let mut devices = Vec::with_capacity(raw_devices.len());
        for (idx, raw) in raw_devices.iter().enumerate() {
            let mut dev = parse_device(raw);
            // Récupère les stats temps réel des 20 premiers équipements max
            if idx < 20 && !dev.id.is_empty() {
                let stats_path = format!("sites/{}/devices/{}/statistics/latest", site_id, dev.id);
                if let Ok((status, stats)) = self.get_v1(&stats_path).await {
                    if (200..300).contains(&status) {
                        enrich_device_stats(&mut dev, &stats);
                    }
                }
            }
            devices.push(dev);
        }

        let networks = raw_networks.iter().map(parse_network).collect();

        let mut wifis = Vec::with_capacity(raw_wifis.len());
        for (idx, raw) in raw_wifis.iter().enumerate() {
            let mut wifi = parse_wifi(raw);
            // Récupère les détails Wi-Fi (fréquences, clientIsolation, hideName, bssTransition...)
            if idx < 15 && !wifi.id.is_empty() {
                let detail_path = format!("sites/{}/wifi/broadcasts/{}", site_id, wifi.id);
                if let Ok((status, detail)) = self.get_v1(&detail_path).await {
                    if (200..300).contains(&status) {
                        wifi = parse_wifi(&detail);
                    }
                }
            }
            wifis.push(wifi);
        }

        let clients = raw_clients.iter().map(parse_client).collect();

        Ok(SiteSnapshot {
            application_version,
            site_id,
            site_name,
            endpoints_status: EndpointsStatus {
                info: info_ok,
                devices: devices_ok,
                clients: clients_ok,
                networks: networks_ok,
                wifi: wifi_ok,
            },
            devices,
            networks,
            wifis,
            clients,
        })
    }
}

fn str_field(v: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = v.get(*k).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn detect_is_ap(raw: &Value, model: &str) -> bool {
    if let Some(features) = raw.get("features") {
        if let Some(arr) = features.as_array() {
            if arr.iter().any(|f| {
                f.as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("accessPoint"))
            }) {
                return true;
            }
        } else if let Some(obj) = features.as_object() {
            if obj.contains_key("accessPoint") {
                return true;
            }
        }
    }

    if let Some(interfaces) = raw.get("interfaces") {
        if let Some(arr) = interfaces.as_array() {
            if arr
                .iter()
                .any(|i| i.as_str().is_some_and(|s| s.eq_ignore_ascii_case("radio")))
            {
                return true;
            }
        } else if let Some(obj) = interfaces.as_object() {
            if obj.contains_key("radios") {
                return true;
            }
        }
    }

    let upper = model.to_ascii_uppercase();
    upper.starts_with("U6")
        || upper.starts_with("U7")
        || upper.starts_with("UAP")
        || upper.starts_with("UX")
        || upper.starts_with("UDR")
        || upper.starts_with("UDW")
        || upper.contains("EXPRESS")
        || upper.contains("ACCESS POINT")
}

fn parse_device(raw: &Value) -> DeviceInfo {
    let model = str_field(raw, &["model", "shortname"]).unwrap_or_else(|| "Inconnu".to_string());
    let is_ap = detect_is_ap(raw, &model);

    DeviceInfo {
        id: str_field(raw, &["id"]).unwrap_or_default(),
        name: str_field(raw, &["name", "hostname"]).unwrap_or_else(|| model.clone()),
        model,
        mac: str_field(raw, &["macAddress", "mac"]).unwrap_or_default(),
        ip: str_field(raw, &["ipAddress", "ip"]).unwrap_or_default(),
        state: str_field(raw, &["state"]).unwrap_or_else(|| "UNKNOWN".to_string()),
        is_ap,
        firmware_version: str_field(raw, &["firmwareVersion"]),
        firmware_updatable: raw.get("firmwareUpdatable").and_then(Value::as_bool),
        cpu_pct: None,
        memory_pct: None,
        tx_retries_pct: None,
    }
}

fn enrich_device_stats(dev: &mut DeviceInfo, stats: &Value) {
    dev.cpu_pct = stats.get("cpuUtilizationPct").and_then(Value::as_f64);
    dev.memory_pct = stats.get("memoryUtilizationPct").and_then(Value::as_f64);

    if let Some(radios) = stats
        .get("interfaces")
        .and_then(|i| i.get("radios"))
        .and_then(Value::as_array)
    {
        let max_retry = radios
            .iter()
            .filter_map(|r| r.get("txRetriesPct").and_then(Value::as_f64))
            .fold(None, |acc: Option<f64>, val| {
                Some(acc.map_or(val, |curr| curr.max(val)))
            });
        dev.tx_retries_pct = max_retry;
    }
}

fn parse_network(raw: &Value) -> NetworkInfo {
    NetworkInfo {
        id: str_field(raw, &["id"]).unwrap_or_default(),
        name: str_field(raw, &["name"]).unwrap_or_else(|| "Sans nom".to_string()),
        enabled: raw.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        vlan_id: raw.get("vlanId").and_then(Value::as_u64),
        is_default: raw.get("default").and_then(Value::as_bool).unwrap_or(false),
        internet_access_enabled: raw.get("internetAccessEnabled").and_then(Value::as_bool),
    }
}

fn parse_wifi(raw: &Value) -> WifiInfo {
    let security_type = raw
        .get("securityConfiguration")
        .and_then(|s| {
            s.as_str().map(ToString::to_string).or_else(|| {
                s.get("type")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            })
        })
        .unwrap_or_else(|| "UNKNOWN".to_string());

    let frequencies_ghz = raw
        .get("broadcastingFrequenciesGHz")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    v.as_str()
                        .map(ToString::to_string)
                        .or_else(|| v.as_f64().map(|n| n.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();

    WifiInfo {
        id: str_field(raw, &["id"]).unwrap_or_default(),
        name: str_field(raw, &["name"]).unwrap_or_else(|| "SSID".to_string()),
        enabled: raw.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        wifi_type: str_field(raw, &["type"]).unwrap_or_else(|| "STANDARD".to_string()),
        security_type,
        client_isolation: raw.get("clientIsolationEnabled").and_then(Value::as_bool),
        hide_name: raw.get("hideName").and_then(Value::as_bool),
        frequencies_ghz,
        band_steering: raw.get("bandSteeringEnabled").and_then(Value::as_bool),
        bss_transition: raw.get("bssTransitionEnabled").and_then(Value::as_bool),
        mlo_enabled: raw.get("mloEnabled").and_then(Value::as_bool),
    }
}

fn parse_client(raw: &Value) -> ClientInfo {
    ClientInfo {
        id: str_field(raw, &["id"]).unwrap_or_default(),
        name: str_field(raw, &["name", "hostname", "macAddress"])
            .unwrap_or_else(|| "Client".to_string()),
        ip: str_field(raw, &["ipAddress", "ip"]).unwrap_or_default(),
        mac: str_field(raw, &["macAddress", "mac"]).unwrap_or_default(),
        connection_type: str_field(raw, &["type"]).unwrap_or_else(|| "UNKNOWN".to_string()),
    }
}
