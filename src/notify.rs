use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tracing::{info, warn};

#[derive(Clone)]
pub struct Notifier {
    http: reqwest::Client,
    discord_url: Option<String>,
    ntfy_url: Option<String>,
    ntfy_token: Option<String>,
    gotify_url: Option<String>,
    gotify_token: Option<String>,
    webhook_url: Option<String>,
    min_severity: u8,
    cooldown: Duration,
    last_sent: Arc<Mutex<HashMap<String, Instant>>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotifyChannels {
    pub discord: bool,
    pub ntfy: bool,
    pub gotify: bool,
    pub webhook: bool,
    pub any_enabled: bool,
    pub min_severity: String,
    pub cooldown_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotifyDispatchResult {
    pub delivered: Vec<String>,
    pub errors: Vec<String>,
}

fn severity_rank(sev: &str) -> u8 {
    match sev.to_ascii_lowercase().as_str() {
        "critical" | "crit" => 3,
        "warning" | "warn" => 2,
        "info" => 1,
        _ => 0,
    }
}

fn severity_label(rank: u8) -> &'static str {
    match rank {
        3 => "critical",
        2 => "warning",
        1 => "info",
        _ => "all",
    }
}

fn is_discord_webhook_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("discord.com/api/webhooks/") || lower.contains("discordapp.com/api/webhooks/")
}

fn build_discord_payload(full_title: &str, severity: &str, message: &str) -> Value {
    let color: u32 = match severity {
        "critical" => 0xef4444,
        "warning" => 0xf59e0b,
        _ => 0x38bdf8,
    };
    json!({
        "username": "Compagnon UniFi",
        "embeds": [{
            "title": full_title,
            "description": message,
            "color": color,
            "footer": { "text": format!("Sévérité : {} • Mode lecture seule", severity) }
        }]
    })
}

fn build_generic_webhook_payload(
    dedup_key: &str,
    site_name: &str,
    severity: &str,
    full_title: &str,
    title: &str,
    message: &str,
) -> Value {
    json!({
        "username": "Compagnon UniFi",
        "text": format!("**{}**\n{}", full_title, message),
        "source": "compagnon-unifi",
        "site": site_name,
        "severity": severity,
        "key": dedup_key,
        "title": title,
        "message": message
    })
}

async fn format_http_error(channel: &str, resp: reqwest::Response) -> String {
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    let clean: String = body
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(200)
        .collect();
    if clean.is_empty() {
        format!("{} HTTP {}", channel, status)
    } else {
        format!("{} HTTP {}: {}", channel, status, clean)
    }
}

impl Notifier {
    pub fn from_env() -> Self {
        let env_opt = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };

        let insecure_tls = std::env::var("NOTIFY_INSECURE_TLS")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

        let http = reqwest::Client::builder()
            .danger_accept_invalid_certs(insecure_tls)
            .timeout(Duration::from_secs(10))
            .build()
            .expect("Échec d'initialisation client HTTP Notifier");

        let min_severity = env_opt("ALERT_MIN_SEVERITY")
            .map(|s| severity_rank(&s))
            .filter(|&r| r > 0)
            .unwrap_or(2);

        let cooldown_secs = std::env::var("ALERT_COOLDOWN_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(1800);

        Self {
            http,
            discord_url: env_opt("NOTIFY_DISCORD_URL"),
            ntfy_url: env_opt("NOTIFY_NTFY_URL"),
            ntfy_token: env_opt("NOTIFY_NTFY_TOKEN"),
            gotify_url: env_opt("NOTIFY_GOTIFY_URL").map(|s| s.trim_end_matches('/').to_string()),
            gotify_token: env_opt("NOTIFY_GOTIFY_TOKEN"),
            webhook_url: env_opt("NOTIFY_WEBHOOK_URL"),
            min_severity,
            cooldown: Duration::from_secs(cooldown_secs),
            last_sent: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn channels(&self) -> NotifyChannels {
        let discord = self.discord_url.is_some();
        let ntfy = self.ntfy_url.is_some();
        let gotify = self.gotify_url.is_some() && self.gotify_token.is_some();
        let webhook = self.webhook_url.is_some();
        NotifyChannels {
            discord,
            ntfy,
            gotify,
            webhook,
            any_enabled: discord || ntfy || gotify || webhook,
            min_severity: severity_label(self.min_severity).to_string(),
            cooldown_secs: self.cooldown.as_secs(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.channels().any_enabled
    }

    async fn should_dispatch(&self, dedup_key: &str, severity: &str, force: bool) -> bool {
        if !self.is_enabled() {
            return false;
        }
        if !force && severity_rank(severity) < self.min_severity {
            return false;
        }
        if force {
            return true;
        }
        let mut map = self.last_sent.lock().await;
        let now = Instant::now();
        if let Some(prev) = map.get(dedup_key) {
            if now.duration_since(*prev) < self.cooldown {
                return false;
            }
        }
        map.insert(dedup_key.to_string(), now);
        true
    }

    pub async fn send(
        &self,
        dedup_key: &str,
        site_name: &str,
        severity: &str,
        title: &str,
        message: &str,
        force: bool,
    ) -> NotifyDispatchResult {
        if !self.should_dispatch(dedup_key, severity, force).await {
            return NotifyDispatchResult {
                delivered: Vec::new(),
                errors: Vec::new(),
            };
        }

        let mut delivered = Vec::new();
        let mut errors = Vec::new();
        let full_title = format!("[Compagnon UniFi • {}] {}", site_name, title);

        if let Some(ref url) = self.discord_url {
            let payload = build_discord_payload(&full_title, severity, message);
            match self.http.post(url).json(&payload).send().await {
                Ok(r) if r.status().is_success() => delivered.push("discord".to_string()),
                Ok(r) => errors.push(format_http_error("discord", r).await),
                Err(e) => errors.push(format!("discord: {}", e)),
            }
        }

        if let Some(ref url) = self.ntfy_url {
            let prio = match severity {
                "critical" => "5",
                "warning" => "4",
                _ => "3",
            };
            let mut req = self
                .http
                .post(url)
                .header("Title", &full_title)
                .header("Priority", prio)
                .header("Tags", "satellite,shield")
                .body(message.to_string());
            if let Some(ref tok) = self.ntfy_token {
                req = req.bearer_auth(tok);
            }
            match req.send().await {
                Ok(r) if r.status().is_success() => delivered.push("ntfy".to_string()),
                Ok(r) => errors.push(format_http_error("ntfy", r).await),
                Err(e) => errors.push(format!("ntfy: {}", e)),
            }
        }

        if let (Some(ref url), Some(ref tok)) = (&self.gotify_url, &self.gotify_token) {
            let prio: u8 = match severity {
                "critical" => 8,
                "warning" => 6,
                _ => 3,
            };
            let endpoint = format!("{}/message", url);
            let payload = json!({
                "title": full_title,
                "message": message,
                "priority": prio
            });
            match self
                .http
                .post(&endpoint)
                .header("X-Gotify-Key", tok)
                .json(&payload)
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => delivered.push("gotify".to_string()),
                Ok(r) => errors.push(format_http_error("gotify", r).await),
                Err(e) => errors.push(format!("gotify: {}", e)),
            }
        }

        if let Some(ref url) = self.webhook_url {
            let payload = if is_discord_webhook_url(url) {
                build_discord_payload(&full_title, severity, message)
            } else {
                build_generic_webhook_payload(
                    dedup_key,
                    site_name,
                    severity,
                    &full_title,
                    title,
                    message,
                )
            };
            match self.http.post(url).json(&payload).send().await {
                Ok(r) if r.status().is_success() => delivered.push("webhook".to_string()),
                Ok(r) => errors.push(format_http_error("webhook", r).await),
                Err(e) => errors.push(format!("webhook: {}", e)),
            }
        }

        if !delivered.is_empty() {
            info!(
                "Alerte envoyée ({}) : [{}] {}",
                delivered.join(", "),
                severity,
                title
            );
        }
        if !errors.is_empty() {
            warn!("Erreurs envoi alerte : {}", errors.join(" | "));
        }

        NotifyDispatchResult { delivered, errors }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cooldown_and_severity_filter_work() {
        let notifier = Notifier {
            http: reqwest::Client::new(),
            discord_url: None,
            ntfy_url: None,
            ntfy_token: None,
            gotify_url: None,
            gotify_token: None,
            webhook_url: Some("http://127.0.0.1:9/noop".to_string()),
            min_severity: severity_rank("warning"),
            cooldown: Duration::from_secs(600),
            last_sent: Arc::new(Mutex::new(HashMap::new())),
        };

        assert!(!notifier.should_dispatch("k1", "info", false).await);
        assert!(notifier.should_dispatch("k1", "warning", false).await);
        assert!(!notifier.should_dispatch("k1", "warning", false).await);
        assert!(notifier.should_dispatch("k2", "critical", false).await);
    }

    #[test]
    fn webhook_helpers_handle_discord_and_chat_payloads() {
        assert!(is_discord_webhook_url(
            "https://discord.com/api/webhooks/12345/abcdef"
        ));
        assert!(!is_discord_webhook_url(
            "https://chat.example.tld/hooks/xyz"
        ));

        let payload = build_generic_webhook_payload(
            "k1",
            "Default",
            "warning",
            "[Compagnon UniFi • Default] Test",
            "Test",
            "Détail alerte",
        );
        assert!(payload.get("text").and_then(Value::as_str).is_some());
        assert_eq!(payload["site"], "Default");
        assert_eq!(payload["severity"], "warning");
    }
}
