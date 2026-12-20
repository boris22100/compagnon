use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, Error as SqlError};
use serde::Serialize;

use crate::audit::AuditReport;
use crate::blueprint::{BlueprintInput, BlueprintPlan};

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
             );",
        )
        .expect("Échec d'initialisation du schéma SQLite");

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
                let input = serde_json::from_str(&in_json).ok()?;
                let plan = serde_json::from_str(&pl_json).ok()?;
                Some((input, plan))
            }
            Err(_) => None,
        }
    }

    pub fn save_audit_snapshot(&self, report: &AuditReport) {
        if let Ok(report_json) = serde_json::to_string(report) {
            let conn = self.conn.lock().expect("mutex SQLite verrouillé");
            let _ = conn.execute(
                "INSERT INTO audit_snapshots (
                    site_name, health_score, devices_total, aps_count,
                    clients_count, critical_count, warning_count, report_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    report.site_name,
                    i64::from(report.health_score),
                    report.summary.devices_total as i64,
                    report.summary.aps_count as i64,
                    report.summary.clients_count as i64,
                    report.summary.critical_count as i64,
                    report.summary.warning_count as i64,
                    report_json
                ],
            );
            // Rétention automatique : 30 jours
            let _ = conn.execute(
                "DELETE FROM audit_snapshots WHERE created_at < datetime('now', '-30 days')",
                [],
            );
        }
    }

    pub fn recent_history(&self, limit: usize) -> Vec<HistoryPoint> {
        let conn = self.conn.lock().expect("mutex SQLite verrouillé");
        let mut stmt = match conn.prepare(
            "SELECT id, created_at, site_name, health_score, devices_total,
                    aps_count, clients_count, critical_count, warning_count
             FROM audit_snapshots
             ORDER BY id DESC
             LIMIT ?1",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = match stmt.query_map(params![limit as i64], |r| {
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
    use crate::blueprint::compute_blueprint;

    #[test]
    fn saves_and_reads_latest_blueprint() {
        let db = Db::open_in_memory();
        assert_eq!(db.count_blueprints(), 0);

        let input = BlueprintInput {
            surface_m2: 105,
            wall_material: "brique".to_string(),
            clients_total: 30,
            iot_devices: 8,
            guest_wifi: true,
        };
        let plan = compute_blueprint(&input);
        db.save_blueprint(&input, &plan);

        assert_eq!(db.count_blueprints(), 1);
        let (loaded_in, loaded_plan) = db.latest_blueprint().expect("blueprint attendu");
        assert_eq!(loaded_in.surface_m2, 105);
        assert_eq!(loaded_plan.recommended_aps, plan.recommended_aps);
    }
}
