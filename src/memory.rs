use anyhow::Context;
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const COOLDOWNS: TableDefinition<&str, u64> = TableDefinition::new("cooldowns");
const INCIDENTS: TableDefinition<u64, &str> = TableDefinition::new("incidents");
const RESTART_LOG: TableDefinition<u64, &str> = TableDefinition::new("restart_log");

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IncidentRecord {
    pub timestamp: u64,
    pub trigger: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    pub action_taken: String,
}

pub struct MemoryStore {
    db: Mutex<Database>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl MemoryStore {
    pub fn open(path: &str) -> anyhow::Result<Self> {
        if let Some(parent) = Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).ok();
        }
        let db = Database::create(path)
            .with_context(|| format!("failed opening redb state database at {path}"))?;
        {
            let write_txn = db.begin_write()?;
            let _ = write_txn.open_table(COOLDOWNS)?;
            let _ = write_txn.open_table(INCIDENTS)?;
            let _ = write_txn.open_table(RESTART_LOG)?;
            write_txn.commit()?;
        }
        Ok(Self { db: Mutex::new(db) })
    }

    /// Undo a claim (investigation failed): the next heartbeat retries instead of a silent hour.
    pub fn release_cooldown(&self, key: &str) {
        let Ok(db) = self.db.lock() else {
            return;
        };
        let Ok(write_txn) = db.begin_write() else {
            return;
        };
        if let Ok(mut table) = write_txn.open_table(COOLDOWNS) {
            let _ = table.remove(key);
        }
        let _ = write_txn.commit();
    }

    /// Returns true if `key` is NOT in cooldown, and atomically records the current timestamp.
    pub fn try_claim_cooldown(&self, key: &str, cooldown_secs: u64) -> bool {
        let now = now_secs();
        let Ok(db) = self.db.lock() else {
            return false;
        };
        let Ok(write_txn) = db.begin_write() else {
            return false;
        };
        let allowed = {
            let Ok(mut table) = write_txn.open_table(COOLDOWNS) else {
                return false;
            };
            let expired = match table.get(key) {
                Ok(Some(prev)) => now.saturating_sub(prev.value()) >= cooldown_secs,
                _ => true,
            };
            if expired {
                let _ = table.insert(key, now);
            }
            expired
        };
        if allowed {
            let _ = write_txn.commit();
        }
        allowed
    }

    /// Check global restart rate limit (e.g. max 3 restarts across the cluster per hour).
    pub fn check_and_record_global_restart(&self, target: &str, max_per_hour: usize) -> bool {
        let now = now_secs();
        let cutoff = now.saturating_sub(3600);
        let Ok(db) = self.db.lock() else {
            return false;
        };
        let Ok(write_txn) = db.begin_write() else {
            return false;
        };
        let allowed = {
            let Ok(mut table) = write_txn.open_table(RESTART_LOG) else {
                return false;
            };
            let mut recent = 0usize;
            let mut old_keys = Vec::new();
            if let Ok(iter) = table.iter() {
                for entry in iter.flatten() {
                    let ts = entry.0.value();
                    if ts >= cutoff {
                        recent += 1;
                    } else {
                        old_keys.push(ts);
                    }
                }
            }
            for k in old_keys {
                let _ = table.remove(k);
            }
            if recent < max_per_hour {
                // Ensure unique key even within same second
                let mut key = now;
                while matches!(table.get(key), Ok(Some(_))) {
                    key += 1;
                }
                let _ = table.insert(key, target);
                true
            } else {
                false
            }
        };
        if allowed {
            let _ = write_txn.commit();
        }
        allowed
    }

    pub fn record_incident(&self, rec: &IncidentRecord) {
        let Ok(db) = self.db.lock() else {
            return;
        };
        let Ok(json) = serde_json::to_string(rec) else {
            return;
        };
        let Ok(write_txn) = db.begin_write() else {
            return;
        };
        {
            if let Ok(mut table) = write_txn.open_table(INCIDENTS) {
                let mut key = rec.timestamp;
                while matches!(table.get(key), Ok(Some(_))) {
                    key += 1;
                }
                let _ = table.insert(key, json.as_str());
                // Retain only last 50 incidents
                let keys: Vec<u64> = table
                    .iter()
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|(k, _)| k.value())
                    .collect();
                if keys.len() > 50 {
                    for old_k in &keys[..keys.len() - 50] {
                        let _ = table.remove(*old_k);
                    }
                }
            }
        }
        let _ = write_txn.commit();
    }

    pub fn recent_incidents(&self, limit: usize) -> Vec<IncidentRecord> {
        let Ok(db) = self.db.lock() else {
            return Vec::new();
        };
        let Ok(read_txn) = db.begin_read() else {
            return Vec::new();
        };
        let Ok(table) = read_txn.open_table(INCIDENTS) else {
            return Vec::new();
        };
        let mut out: Vec<IncidentRecord> = table
            .iter()
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|(_, v)| serde_json::from_str::<IncidentRecord>(v.value()).ok())
            .collect();
        out.reverse();
        out.truncate(limit);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_cooldown_and_global_restart_cap() {
        let tmp = std::env::temp_dir().join(format!("homelab_sre_test_{}.redb", now_secs()));
        let store = MemoryStore::open(tmp.to_str().unwrap()).unwrap();
        assert!(store.try_claim_cooldown("restart:media/foo", 3600));
        assert!(!store.try_claim_cooldown("restart:media/foo", 3600));
        store.release_cooldown("restart:media/foo");
        assert!(store.try_claim_cooldown("restart:media/foo", 3600));
        assert!(store.check_and_record_global_restart("media/a", 2));
        assert!(store.check_and_record_global_restart("media/b", 2));
        assert!(!store.check_and_record_global_restart("media/c", 2));
        let _ = std::fs::remove_file(tmp);
    }
}
