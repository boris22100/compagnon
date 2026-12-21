use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, Error as SqlError};
use serde::Serialize;

use crate::audit::AuditReport;
use crate::blueprint::{compute_blueprint, BlueprintInput, BlueprintPlan};

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryPoint {
    pub id: i64,
    pub created_at: String,
    pub site_name: String,
    pub health_score: u8,
    pub devices_total: usize,
    pub aps_count: usize,
    pub clients_count: usize,
    pub critical_count: usize,
    pub warning_count: usize,
    pub max_tx_retries_pct: Option<f64>,
    pub avg_signal_dbm: Option<f64>,
    pub avg_channel_util_pct: Option<f64>,
    pub sticky_clients_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigChangeRow {
    pub id: i64,
    pub created_at: String,
    pub site_name: String,
    pub prev_hash: String,
    pub new_hash: String,
    pub change_summary: String,
    pub score_before: i64,
    pub retries_before: Option<f64>,
    pub signal_before: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RealtimeEventRow {
    pub id: i64,
    pub created_at: String,
    pub site_name: String,
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub mac: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MutedFindingRow {
    pub id: i64,
    pub site_name: String,
    pub finding_id: String,
    pub reason: String,
    pub expires_at: Option<String>,
    pub created_at: String,
}

fn ensure_column(conn: &Connection, table: &str, col: &str, col_def: &str) {
    let pragma = format!("PRAGMA table_info({})", table);
    let mut stmt = conn.prepare(&pragma).expect("PRAGMA table_info failed");
    let exists = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .expect("query_map table_info failed")
        .filter_map(Result::ok)
        .any(|name| name == col);
    if !exists {
        let alter = format!("ALTER TABLE {} ADD COLUMN {} {}", table, col, col_def);
        conn.execute(&alter, []).expect("ALTER TABLE failed");
    }
}

fn map_history_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<HistoryPoint> {
    Ok(HistoryPoint {
        id: r.get(0)?,
        created_at: r.get(1)?,
        site_name: r.get(2)?,
        health_score: r.get::<_, i64>(3)?.clamp(0, 100) as u8,
        devices_total: r.get::<_, i64>(4)?.max(0) as usize,
        aps_count: r.get::<_, i64>(5)?.max(0) as usize,
        clients_count: r.get::<_, i64>(6)?.max(0) as usize,
        critical_count: r.get::<_, i64>(7)?.max(0) as usize,
        warning_count: r.get::<_, i64>(8)?.max(0) as usize,
        max_tx_retries_pct: r.get(9)?,
        avg_signal_dbm: r.get(10)?,
        avg_channel_util_pct: r.get(11)?,
        sticky_clients_count: r.get::<_, i64>(12)?.max(0) as usize,
    })
}

fn purge_expired_mutes_conn(conn: &Connection) {
    let _ = conn.execute(
        "DELETE FROM muted_findings WHERE expires_at IS NOT NULL AND expires_at <= datetime('now')",
        [],
    );
}

impl Db {
    pub fn open(path: &str) -> Self {
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).expect("Impossible de créer le dossier SQLite");
            }
        }
        let conn = Connection::open(path).expect("Impossible d'ouvrir SQLite");
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Self {
        let conn = Connection::open_in_memory().expect("Impossible d'ouvrir SQLite en mémoire");
        Self::init(conn)
    }

    fn init(conn: Connection) -> Self {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS blueprints (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 created_at TEXT NOT NULL DEFAULT (datetime('now')),
                 input_json TEXT NOT NULL,
                 plan_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_snapshots (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 created_at TEXT NOT NULL DEFAULT (datetime('now')),
                 site_name TEXT NOT NULL,
                 health_score INTEGER NOT NULL,
                 devices_total INTEGER NOT NULL,
                 aps_count INTEGER NOT NULL,
                 clients_count INTEGER NOT NULL,
                 critical_count INTEGER NOT NULL,
                 warning_count INTEGER NOT NULL,
                 report_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS config_changes (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 created_at TEXT NOT NULL DEFAULT (datetime('now')),
                 site_name TEXT NOT NULL,
                 prev_hash TEXT NOT NULL,
                 new_hash TEXT NOT NULL,
                 change_summary TEXT NOT NULL,
                 score_before INTEGER NOT NULL,
                 retries_before REAL,
                 signal_before REAL
             );
             CREATE TABLE IF NOT EXISTS realtime_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 created_at TEXT NOT NULL DEFAULT (datetime('now')),
                 site_name TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 title TEXT NOT NULL,
                 detail TEXT NOT NULL,
                 mac TEXT
             );
             CREATE TABLE IF NOT EXISTS muted_findings (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 site_name TEXT NOT NULL,
                 finding_id TEXT NOT NULL,
                 reason TEXT NOT NULL DEFAULT '',
                 expires_at TEXT,
                 created_at TEXT NOT NULL DEFAULT (datetime('now')),
                 UNIQUE(site_name, finding_id)
             );
             CREATE TABLE IF NOT EXISTS auth_sessions (
                 token TEXT PRIMARY KEY,
                 username TEXT NOT NULL,
                 cred_hash TEXT NOT NULL DEFAULT '',
                 expires_at INTEGER NOT NULL
             );",
        )
        .expect("Échec d'initialisation du schéma SQLite");
        let _ = conn.execute(
            "ALTER TABLE auth_sessions ADD COLUMN cred_hash TEXT NOT NULL DEFAULT ''",
            [],
        );

        ensure_column(&conn, "audit_snapshots", "max_tx_retries", "REAL");
        ensure_column(&conn, "audit_snapshots", "avg_signal_dbm", "REAL");
        ensure_column(&conn, "audit_snapshots", "avg_channel_util", "REAL");
        ensure_column(
            &conn,
            "audit_snapshots",
            "sticky_clients",
            "INTEGER NOT NULL DEFAULT 0",
        );
        ensure_column(
            &conn,
            "audit_snapshots",
            "config_hash",
            "TEXT NOT NULL DEFAULT ''",
        );

        Self {
            conn: Arc::new(Mutex::new(conn)),
        }
    }

    pub fn count_blueprints(&self) -> i64 {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        conn.query_row("SELECT COUNT(*) FROM blueprints", [], |row| row.get(0))
            .unwrap_or(-1)
    }

    pub fn count_snapshots(&self) -> i64 {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        conn.query_row("SELECT COUNT(*) FROM audit_snapshots", [], |row| row.get(0))
            .unwrap_or(-1)
    }

    pub fn count_config_changes(&self) -> i64 {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        conn.query_row("SELECT COUNT(*) FROM config_changes", [], |row| row.get(0))
            .unwrap_or(-1)
    }

    pub fn count_events(&self, site: Option<&str>) -> i64 {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        conn.query_row(
            "SELECT COUNT(*) FROM realtime_events WHERE (?1 IS NULL OR site_name = ?1)",
            params![site],
            |row| row.get(0),
        )
        .unwrap_or(0)
    }

    pub fn save_session(
        &self,
        token_hash: &str,
        username: &str,
        cred_hash: &str,
        expires_at_unix: i64,
        now_unix: i64,
    ) {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        let _ = conn.execute(
            "DELETE FROM auth_sessions WHERE expires_at <= ?1 OR cred_hash != ?2",
            params![now_unix, cred_hash],
        );
        let _ = conn.execute(
            "INSERT OR REPLACE INTO auth_sessions (token, username, cred_hash, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![token_hash, username, cred_hash, expires_at_unix],
        );
    }

    pub fn get_session_username(
        &self,
        token_hash: &str,
        cred_hash: &str,
        now_unix: i64,
    ) -> Option<String> {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        let _ = conn.execute(
            "DELETE FROM auth_sessions WHERE expires_at <= ?1",
            params![now_unix],
        );
        conn.query_row(
            "SELECT username FROM auth_sessions WHERE token = ?1 AND cred_hash = ?2 AND expires_at > ?3",
            params![token_hash, cred_hash, now_unix],
            |r| r.get(0),
        )
        .ok()
    }

    pub fn delete_session(&self, token_hash: &str) {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        let _ = conn.execute(
            "DELETE FROM auth_sessions WHERE token = ?1",
            params![token_hash],
        );
    }

    pub fn purge_sessions(
        &self,
        current_cred_hash: Option<&str>,
        now_unix: i64,
        purge_all: bool,
    ) -> usize {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        if purge_all {
            return conn.execute("DELETE FROM auth_sessions", []).unwrap_or(0);
        }
        match current_cred_hash {
            Some(ch) => conn
                .execute(
                    "DELETE FROM auth_sessions WHERE cred_hash != ?1 OR expires_at <= ?2",
                    params![ch, now_unix],
                )
                .unwrap_or(0),
            None => conn.execute("DELETE FROM auth_sessions", []).unwrap_or(0),
        }
    }

    pub fn count_active_mutes(&self) -> i64 {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        purge_expired_mutes_conn(&conn);
        conn.query_row("SELECT COUNT(*) FROM muted_findings", [], |row| row.get(0))
            .unwrap_or(0)
    }

    pub fn upsert_mute(
        &self,
        site_name: &str,
        finding_id: &str,
        reason: &str,
        duration_days: Option<i64>,
    ) {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        purge_expired_mutes_conn(&conn);
        let modifier = duration_days.map(|d| format!("+{} days", d.clamp(1, 365)));
        let _ = conn.execute(
            "INSERT INTO muted_findings (site_name, finding_id, reason, expires_at)
             VALUES (?1, ?2, ?3, CASE WHEN ?4 IS NULL THEN NULL ELSE datetime('now', ?4) END)
             ON CONFLICT(site_name, finding_id) DO UPDATE SET
               reason = excluded.reason,
               expires_at = excluded.expires_at,
               created_at = datetime('now')",
            params![site_name, finding_id, reason.trim(), modifier],
        );
    }

    pub fn delete_mute(&self, site_name: Option<&str>, finding_id: &str) -> usize {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        conn.execute(
            "DELETE FROM muted_findings
             WHERE finding_id = ?1 AND (?2 IS NULL OR site_name = ?2)",
            params![finding_id, site_name],
        )
        .unwrap_or(0)
    }

    pub fn list_active_mutes(&self, site: Option<&str>) -> Vec<MutedFindingRow> {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        purge_expired_mutes_conn(&conn);
        let mut stmt = match conn.prepare(
            "SELECT id, site_name, finding_id, reason, expires_at, created_at
             FROM muted_findings
             WHERE (?1 IS NULL OR site_name = ?1)
             ORDER BY id DESC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = match stmt.query_map(params![site], |r| {
            Ok(MutedFindingRow {
                id: r.get(0)?,
                site_name: r.get(1)?,
                finding_id: r.get(2)?,
                reason: r.get(3)?,
                expires_at: r.get(4)?,
                created_at: r.get(5)?,
            })
        }) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };

        rows.filter_map(Result::ok).collect()
    }

    pub fn active_mutes_map(&self, site_name: &str) -> HashMap<String, MutedFindingRow> {
        self.list_active_mutes(Some(site_name))
            .into_iter()
            .map(|row| (row.finding_id.clone(), row))
            .collect()
    }

    pub fn recent_tx_retries(&self, site_name: &str, limit: usize) -> Vec<f64> {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        let mut stmt = match conn.prepare(
            "SELECT max_tx_retries
             FROM audit_snapshots
             WHERE site_name = ?1 AND max_tx_retries IS NOT NULL
             ORDER BY id DESC
             LIMIT ?2",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = match stmt.query_map(params![site_name, limit as i64], |r| r.get::<_, f64>(0)) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };

        rows.filter_map(Result::ok).collect()
    }

    pub fn save_blueprint(&self, input: &BlueprintInput, plan: &BlueprintPlan) {
        if let (Ok(in_json), Ok(pl_json)) =
            (serde_json::to_string(input), serde_json::to_string(plan))
        {
            let conn = self.conn.lock().expect("mutex SQLite verrouillé");
            let _ = conn.execute(
                "INSERT INTO blueprints (input_json, plan_json) VALUES (?1, ?2)",
                params![in_json, pl_json],
            );
        }
    }

    pub fn latest_blueprint(&self) -> Option<(BlueprintInput, BlueprintPlan)> {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        let row: Result<(String, String), SqlError> = conn.query_row(
            "SELECT input_json, plan_json FROM blueprints ORDER BY id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        );

        match row {
            Ok((in_json, pl_json)) => {
                let input: BlueprintInput = serde_json::from_str(&in_json).ok()?;
                let mut plan: BlueprintPlan = serde_json::from_str(&pl_json).ok()?;
                if plan.checklist.is_empty() {
                    plan = compute_blueprint(&input);
                }
                Some((input, plan))
            }
            Err(_) => None,
        }
    }

    pub fn save_audit_snapshot(&self, report: &AuditReport, allow_change_detection: bool) {
        if let Ok(report_json) = serde_json::to_string(report) {
            let conn = self.conn.lock().expect("mutex SQLite verrouillé");

            if allow_change_detection && !report.config_hash.is_empty() {
                let prev: Result<(String, i64, Option<f64>, Option<f64>), SqlError> = conn
                    .query_row(
                        "SELECT config_hash, health_score, max_tx_retries, avg_signal_dbm
                         FROM audit_snapshots
                         WHERE site_name = ?1 AND config_hash != ''
                         ORDER BY id DESC LIMIT 1",
                        params![report.site_name],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    );

                if let Ok((prev_hash, prev_score, prev_retries, prev_signal)) = prev {
                    if prev_hash != report.config_hash {
                        let _ = conn.execute(
                            "INSERT INTO config_changes (
                                site_name, prev_hash, new_hash, change_summary,
                                score_before, retries_before, signal_before
                             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                            params![
                                report.site_name,
                                prev_hash,
                                report.config_hash,
                                report.config_summary,
                                prev_score,
                                prev_retries,
                                prev_signal
                            ],
                        );
                    }
                }
            }

            let _ = conn.execute(
                "INSERT INTO audit_snapshots (
                    site_name, health_score, devices_total, aps_count,
                    clients_count, critical_count, warning_count, report_json,
                    max_tx_retries, avg_signal_dbm, avg_channel_util, sticky_clients, config_hash
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    report.site_name,
                    i64::from(report.health_score),
                    report.summary.devices_total as i64,
                    report.summary.aps_count as i64,
                    report.summary.clients_count as i64,
                    report.summary.critical_count as i64,
                    report.summary.warning_count as i64,
                    report_json,
                    report.summary.max_tx_retries_pct,
                    report.summary.avg_signal_dbm,
                    report.summary.avg_channel_util_pct,
                    report.summary.sticky_clients_count as i64,
                    report.config_hash
                ],
            );

            let _ = conn.execute(
                "DELETE FROM audit_snapshots WHERE created_at < datetime('now', '-30 days')",
                [],
            );
            let _ = conn.execute(
                "DELETE FROM config_changes WHERE created_at < datetime('now', '-60 days')",
                [],
            );
        }
    }

    pub fn save_realtime_event(
        &self,
        site_name: &str,
        kind: &str,
        severity: &str,
        title: &str,
        detail: &str,
        mac: Option<&str>,
    ) {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        let _ = conn.execute(
            "INSERT INTO realtime_events (site_name, kind, severity, title, detail, mac)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![site_name, kind, severity, title, detail, mac],
        );
        let _ = conn.execute(
            "DELETE FROM realtime_events WHERE created_at < datetime('now', '-14 days')",
            [],
        );
    }

    pub fn recent_events(&self, limit: usize, site: Option<&str>) -> Vec<RealtimeEventRow> {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        let mut stmt = match conn.prepare(
            "SELECT id, created_at, site_name, kind, severity, title, detail, mac
             FROM realtime_events
             WHERE (?1 IS NULL OR site_name = ?1)
             ORDER BY id DESC
             LIMIT ?2",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = match stmt.query_map(params![site, limit as i64], |r| {
            Ok(RealtimeEventRow {
                id: r.get(0)?,
                created_at: r.get(1)?,
                site_name: r.get(2)?,
                kind: r.get(3)?,
                severity: r.get(4)?,
                title: r.get(5)?,
                detail: r.get(6)?,
                mac: r.get(7)?,
            })
        }) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };

        rows.filter_map(Result::ok).collect()
    }

    pub fn event_counts_by_kind(&self) -> Vec<(String, i64)> {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        let mut stmt = match conn
            .prepare("SELECT kind, COUNT(*) FROM realtime_events GROUP BY kind ORDER BY kind ASC")
        {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = match stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };

        rows.filter_map(Result::ok).collect()
    }

    pub fn recent_history(&self, limit: usize, site: Option<&str>) -> Vec<HistoryPoint> {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        let mut stmt = match conn.prepare(
            "SELECT id, created_at, site_name, health_score, devices_total,
                    aps_count, clients_count, critical_count, warning_count,
                    max_tx_retries, avg_signal_dbm, avg_channel_util, sticky_clients
             FROM audit_snapshots
             WHERE (?1 IS NULL OR site_name = ?1)
             ORDER BY id DESC
             LIMIT ?2",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = match stmt.query_map(params![site, limit as i64], map_history_row) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };

        rows.filter_map(Result::ok).collect()
    }

    pub fn snapshots_last_days_asc(&self, days: i64, site: Option<&str>) -> Vec<HistoryPoint> {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        let modifier = format!("-{} days", days.max(1));
        let mut stmt = match conn.prepare(
            "SELECT id, created_at, site_name, health_score, devices_total,
                    aps_count, clients_count, critical_count, warning_count,
                    max_tx_retries, avg_signal_dbm, avg_channel_util, sticky_clients
             FROM audit_snapshots
             WHERE created_at >= datetime('now', ?1)
               AND (?2 IS NULL OR site_name = ?2)
             ORDER BY id ASC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = match stmt.query_map(params![modifier, site], map_history_row) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };

        rows.filter_map(Result::ok).collect()
    }

    pub fn latest_snapshot_per_site(&self) -> Vec<HistoryPoint> {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        let mut stmt = match conn.prepare(
            "SELECT a.id, a.created_at, a.site_name, a.health_score, a.devices_total,
                    a.aps_count, a.clients_count, a.critical_count, a.warning_count,
                    a.max_tx_retries, a.avg_signal_dbm, a.avg_channel_util, a.sticky_clients
             FROM audit_snapshots a
             INNER JOIN (
                 SELECT site_name, MAX(id) AS max_id
                 FROM audit_snapshots
                 GROUP BY site_name
             ) latest ON a.id = latest.max_id
             ORDER BY a.site_name ASC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = match stmt.query_map([], map_history_row) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };

        rows.filter_map(Result::ok).collect()
    }

    pub fn recent_config_changes(&self, limit: usize, site: Option<&str>) -> Vec<ConfigChangeRow> {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        let mut stmt = match conn.prepare(
            "SELECT id, created_at, site_name, prev_hash, new_hash,
                    change_summary, score_before, retries_before, signal_before
             FROM config_changes
             WHERE (?1 IS NULL OR site_name = ?1)
             ORDER BY id DESC
             LIMIT ?2",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = match stmt.query_map(params![site, limit as i64], |r| {
            Ok(ConfigChangeRow {
                id: r.get(0)?,
                created_at: r.get(1)?,
                site_name: r.get(2)?,
                prev_hash: r.get(3)?,
                new_hash: r.get(4)?,
                change_summary: r.get(5)?,
                score_before: r.get(6)?,
                retries_before: r.get(7)?,
                signal_before: r.get(8)?,
            })
        }) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };

        rows.filter_map(Result::ok).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_and_reads_blueprints_events_and_mutes() {
        let db = Db::open_in_memory();
        assert_eq!(db.count_blueprints(), 0);

        let input = BlueprintInput {
            surface_m2: 105,
            floors: 1,
            wall_material: "brique".to_string(),
            clients_total: 30,
            iot_devices: 8,
            guest_wifi: true,
            camera_count: 0,
            work_vlan: false,
            has_poe_wiring: true,
            isp_bridge_mode: true,
        };
        let plan = compute_blueprint(&input);
        db.save_blueprint(&input, &plan);
        assert_eq!(db.count_blueprints(), 1);

        db.save_realtime_event(
            "Default",
            "dfs_radar",
            "warning",
            "Radar DFS",
            "Canal 52 -> 36",
            Some("aa:bb:cc:dd:ee:ff"),
        );
        assert_eq!(db.count_events(Some("Default")), 1);

        db.upsert_mute("Default", "bp-aps-gap", "Un seul AP assumé", Some(30));
        assert_eq!(db.count_active_mutes(), 1);
        let map = db.active_mutes_map("Default");
        assert!(map.contains_key("bp-aps-gap"));
        assert!(map["bp-aps-gap"].expires_at.is_some());

        assert_eq!(db.delete_mute(Some("Default"), "bp-aps-gap"), 1);
        assert_eq!(db.count_active_mutes(), 0);
    }
}
