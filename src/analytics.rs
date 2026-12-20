use serde::Serialize;

use crate::db::{ConfigChangeRow, HistoryPoint};

#[derive(Debug, Clone, Serialize)]
pub struct MetricBaseline {
    pub metric: String,
    pub label: String,
    pub unit: String,
    pub latest: Option<f64>,
    pub ewma: Option<f64>,
    pub mean: Option<f64>,
    pub std_dev: Option<f64>,
    pub z_score: Option<f64>,
    pub status: String, // "collecting", "normal", "anomaly"
}

#[derive(Debug, Clone, Serialize)]
pub struct AnomalyAlert {
    pub metric: String,
    pub severity: String,
    pub message: String,
    pub z_score: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HourlyBucket {
    pub hour_utc: u8,
    pub samples: usize,
    pub avg_clients: f64,
    pub avg_score: f64,
    pub avg_retries: Option<f64>,
    pub avg_channel_util: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChangeImpact {
    pub id: i64,
    pub created_at: String,
    pub change_summary: String,
    pub score_before: i64,
    pub score_after: Option<f64>,
    pub delta_score: Option<f64>,
    pub retries_before: Option<f64>,
    pub retries_after: Option<f64>,
    pub delta_retries: Option<f64>,
    pub signal_before: Option<f64>,
    pub signal_after: Option<f64>,
    pub delta_signal: Option<f64>,
    pub samples_after: usize,
    pub verdict: String, // "collecting", "improved", "degraded", "neutral"
}

#[derive(Debug, Clone, Serialize)]
pub struct SparkPoint {
    pub created_at: String,
    pub health_score: u8,
    pub clients_count: usize,
    pub max_tx_retries_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalyticsReport {
    pub window_days: u32,
    pub sample_count: usize,
    pub baseline_ready: bool,
    pub baselines: Vec<MetricBaseline>,
    pub anomalies: Vec<AnomalyAlert>,
    pub peak_hour_utc: Option<u8>,
    pub hourly_profile: Vec<HourlyBucket>,
    pub change_impacts: Vec<ChangeImpact>,
    pub series: Vec<SparkPoint>,
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn ewma(values: &[f64], alpha: f64) -> Option<f64> {
    let mut iter = values.iter().copied();
    let first = iter.next()?;
    let acc = iter.fold(first, |prev, x| alpha * x + (1.0 - alpha) * prev);
    Some(round1(acc))
}

fn mean_and_std(values: &[f64]) -> Option<(f64, f64)> {
    if values.is_empty() {
        return None;
    }
    let n = values.len() as f64;
    let mean = values.iter().sum::<f64>() / n;
    let var = values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / n;
    Some((mean, var.sqrt()))
}

fn build_baseline(
    metric: &str,
    label: &str,
    unit: &str,
    values: &[f64],
    alert_high: bool,
    alert_low: bool,
) -> (MetricBaseline, Option<AnomalyAlert>) {
    let latest = values.last().copied().map(round1);
    let ewma_val = ewma(values, 0.25);

    if values.len() < 6 {
        return (
            MetricBaseline {
                metric: metric.to_string(),
                label: label.to_string(),
                unit: unit.to_string(),
                latest,
                ewma: ewma_val,
                mean: mean_and_std(values).map(|(m, _)| round1(m)),
                std_dev: None,
                z_score: None,
                status: "collecting".to_string(),
            },
            None,
        );
    }

    let hist = &values[..values.len() - 1];
    let last = *values.last().expect("values non vide");
    let (mean, std) = mean_and_std(hist).unwrap_or((last, 0.0));
    let effective_std = std.max(1.0);
    let z = Some(((last - mean) / effective_std * 100.0).round() / 100.0);

    let mut is_anomaly = false;
    let mut alert = None;
    if let Some(zv) = z {
        if alert_high && zv >= 2.0 {
            is_anomaly = true;
            alert = Some(AnomalyAlert {
                metric: metric.to_string(),
                severity: if zv >= 3.0 { "critical" } else { "warning" }.to_string(),
                message: format!(
                    "{} anormalement élevé : {}{} (moyenne 7j : {}{}, Z={:+.2})",
                    label,
                    round1(last),
                    unit,
                    round1(mean),
                    unit,
                    zv
                ),
                z_score: zv,
            });
        } else if alert_low && zv <= -2.0 {
            is_anomaly = true;
            alert = Some(AnomalyAlert {
                metric: metric.to_string(),
                severity: if zv <= -3.0 { "critical" } else { "warning" }.to_string(),
                message: format!(
                    "{} en baisse anormale : {}{} (moyenne 7j : {}{}, Z={:+.2})",
                    label,
                    round1(last),
                    unit,
                    round1(mean),
                    unit,
                    zv
                ),
                z_score: zv,
            });
        }
    }

    (
        MetricBaseline {
            metric: metric.to_string(),
            label: label.to_string(),
            unit: unit.to_string(),
            latest,
            ewma: ewma_val,
            mean: Some(round1(mean)),
            std_dev: Some(round1(std)),
            z_score: z,
            status: if is_anomaly { "anomaly" } else { "normal" }.to_string(),
        },
        alert,
    )
}

pub fn compute_analytics(
    snapshots_asc: &[HistoryPoint],
    changes_desc: &[ConfigChangeRow],
) -> AnalyticsReport {
    let scores: Vec<f64> = snapshots_asc
        .iter()
        .map(|s| f64::from(s.health_score))
        .collect();
    let clients: Vec<f64> = snapshots_asc
        .iter()
        .map(|s| s.clients_count as f64)
        .collect();
    let retries: Vec<f64> = snapshots_asc
        .iter()
        .filter_map(|s| s.max_tx_retries_pct)
        .collect();
    let signals: Vec<f64> = snapshots_asc
        .iter()
        .filter_map(|s| s.avg_signal_dbm)
        .collect();
    let chan_utils: Vec<f64> = snapshots_asc
        .iter()
        .filter_map(|s| s.avg_channel_util_pct)
        .collect();

    let mut baselines = Vec::new();
    let mut anomalies = Vec::new();

    for (b, a) in [
        build_baseline(
            "health_score",
            "Score de santé",
            "/100",
            &scores,
            false,
            true,
        ),
        build_baseline("clients_count", "Clients actifs", "", &clients, true, false),
        build_baseline("tx_retries", "TX Retries max", "%", &retries, true, false),
        build_baseline(
            "avg_signal",
            "Signal Wi-Fi moyen",
            " dBm",
            &signals,
            false,
            true,
        ),
        build_baseline(
            "channel_util",
            "Occupation canal",
            "%",
            &chan_utils,
            true,
            false,
        ),
    ] {
        baselines.push(b);
        if let Some(alert) = a {
            anomalies.push(alert);
        }
    }

    // Profil horaire (0..23 UTC)
    let mut hourly_profile = Vec::new();
    for h in 0u8..24 {
        let bucket: Vec<&HistoryPoint> = snapshots_asc
            .iter()
            .filter(|s| {
                s.created_at
                    .get(11..13)
                    .and_then(|hh| hh.parse::<u8>().ok())
                    == Some(h)
            })
            .collect();
        if bucket.is_empty() {
            continue;
        }
        let avg_clients = round1(
            bucket.iter().map(|s| s.clients_count as f64).sum::<f64>() / bucket.len() as f64,
        );
        let avg_score = round1(
            bucket
                .iter()
                .map(|s| f64::from(s.health_score))
                .sum::<f64>()
                / bucket.len() as f64,
        );
        let r_vals: Vec<f64> = bucket.iter().filter_map(|s| s.max_tx_retries_pct).collect();
        let avg_retries = if r_vals.is_empty() {
            None
        } else {
            Some(round1(r_vals.iter().sum::<f64>() / r_vals.len() as f64))
        };
        let cu_vals: Vec<f64> = bucket
            .iter()
            .filter_map(|s| s.avg_channel_util_pct)
            .collect();
        let avg_channel_util = if cu_vals.is_empty() {
            None
        } else {
            Some(round1(cu_vals.iter().sum::<f64>() / cu_vals.len() as f64))
        };

        hourly_profile.push(HourlyBucket {
            hour_utc: h,
            samples: bucket.len(),
            avg_clients,
            avg_score,
            avg_retries,
            avg_channel_util,
        });
    }

    let peak_hour_utc = hourly_profile
        .iter()
        .max_by(|a, b| {
            let ka = a.avg_channel_util.unwrap_or(a.avg_clients);
            let kb = b.avg_channel_util.unwrap_or(b.avg_clients);
            ka.total_cmp(&kb)
        })
        .map(|b| b.hour_utc);

    // Comparaison Avant / Après sur chaque changement de config détecté
    let change_impacts: Vec<ChangeImpact> = changes_desc
        .iter()
        .map(|chg| {
            let after: Vec<&HistoryPoint> = snapshots_asc
                .iter()
                .filter(|s| s.created_at > chg.created_at)
                .take(96) // jusqu'à ~8h à 48h selon intervalle
                .collect();

            let samples_after = after.len();
            let score_after = if after.is_empty() {
                None
            } else {
                Some(round1(
                    after.iter().map(|s| f64::from(s.health_score)).sum::<f64>()
                        / after.len() as f64,
                ))
            };
            let delta_score = score_after.map(|sa| round1(sa - chg.score_before as f64));

            let r_after_vals: Vec<f64> =
                after.iter().filter_map(|s| s.max_tx_retries_pct).collect();
            let retries_after = if r_after_vals.is_empty() {
                None
            } else {
                Some(round1(
                    r_after_vals.iter().sum::<f64>() / r_after_vals.len() as f64,
                ))
            };
            let delta_retries = match (chg.retries_before, retries_after) {
                (Some(b), Some(a)) => Some(round1(a - b)),
                _ => None,
            };

            let s_after_vals: Vec<f64> = after.iter().filter_map(|s| s.avg_signal_dbm).collect();
            let signal_after = if s_after_vals.is_empty() {
                None
            } else {
                Some(round1(
                    s_after_vals.iter().sum::<f64>() / s_after_vals.len() as f64,
                ))
            };
            let delta_signal = match (chg.signal_before, signal_after) {
                (Some(b), Some(a)) => Some(round1(a - b)),
                _ => None,
            };

            let verdict = if samples_after < 2 {
                "collecting"
            } else if delta_score.unwrap_or(0.0) >= 3.0
                || delta_retries.unwrap_or(0.0) <= -2.0
                || delta_signal.unwrap_or(0.0) >= 2.0
            {
                "improved"
            } else if delta_score.unwrap_or(0.0) <= -3.0
                || delta_retries.unwrap_or(0.0) >= 3.0
                || delta_signal.unwrap_or(0.0) <= -2.0
            {
                "degraded"
            } else {
                "neutral"
            };

            ChangeImpact {
                id: chg.id,
                created_at: chg.created_at.clone(),
                change_summary: chg.change_summary.clone(),
                score_before: chg.score_before,
                score_after,
                delta_score,
                retries_before: chg.retries_before,
                retries_after,
                delta_retries,
                signal_before: chg.signal_before,
                signal_after,
                delta_signal,
                samples_after,
                verdict: verdict.to_string(),
            }
        })
        .collect();

    let start = snapshots_asc.len().saturating_sub(48);
    let series: Vec<SparkPoint> = snapshots_asc[start..]
        .iter()
        .map(|s| SparkPoint {
            created_at: s.created_at.clone(),
            health_score: s.health_score,
            clients_count: s.clients_count,
            max_tx_retries_pct: s.max_tx_retries_pct,
        })
        .collect();

    AnalyticsReport {
        window_days: 7,
        sample_count: snapshots_asc.len(),
        baseline_ready: snapshots_asc.len() >= 6,
        baselines,
        anomalies,
        peak_hour_utc,
        hourly_profile,
        change_impacts,
        series,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_point(id: i64, ts: &str, score: u8, clients: usize, retries: f64) -> HistoryPoint {
        HistoryPoint {
            id,
            created_at: ts.to_string(),
            site_name: "Default".to_string(),
            health_score: score,
            devices_total: 1,
            aps_count: 1,
            clients_count: clients,
            critical_count: 0,
            warning_count: 0,
            max_tx_retries_pct: Some(retries),
            avg_signal_dbm: Some(-62.0),
            avg_channel_util_pct: Some(25.0),
            sticky_clients_count: 0,
        }
    }

    #[test]
    fn detects_zscore_anomaly_on_retries_spike() {
        let pts = vec![
            mk_point(1, "2026-12-20 10:00:00", 92, 25, 4.0),
            mk_point(2, "2026-12-20 11:00:00", 92, 26, 4.5),
            mk_point(3, "2026-12-20 12:00:00", 91, 24, 3.8),
            mk_point(4, "2026-12-20 13:00:00", 92, 27, 4.2),
            mk_point(5, "2026-12-20 14:00:00", 92, 25, 4.1),
            mk_point(6, "2026-12-20 20:00:00", 85, 28, 19.5),
        ];
        let report = compute_analytics(&pts, &[]);
        assert!(report.baseline_ready);
        assert!(report.anomalies.iter().any(|a| a.metric == "tx_retries"));
    }

    #[test]
    fn evaluates_before_after_change_improvement() {
        let pts = vec![
            mk_point(1, "2026-12-20 10:00:00", 80, 25, 16.0),
            mk_point(2, "2026-12-20 12:00:00", 95, 25, 5.0),
            mk_point(3, "2026-12-20 13:00:00", 95, 26, 4.5),
        ];
        let changes = vec![ConfigChangeRow {
            id: 1,
            created_at: "2026-12-20 11:00:00".to_string(),
            site_name: "Default".to_string(),
            prev_hash: "aaaa".to_string(),
            new_hash: "bbbb".to_string(),
            change_summary: "AP:1 | VLANs:3 | SSIDs:3".to_string(),
            score_before: 80,
            retries_before: Some(16.0),
            signal_before: Some(-68.0),
        }];
        let report = compute_analytics(&pts, &changes);
        assert_eq!(report.change_impacts.len(), 1);
        assert_eq!(report.change_impacts[0].verdict, "improved");
    }
}
