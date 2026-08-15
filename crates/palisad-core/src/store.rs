use crate::audit::ChainedAuditRecord;
use crate::auth::Scope;
use crate::crypto::hash_secret;
use crate::types::ThreatShard;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("audit chain integrity failure on load")]
    CorruptAudit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantRecord {
    pub id: String,
    pub name: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub id: String,
    pub tenant_id: String,
    pub prefix: String,
    pub hash: String,
    pub scopes: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetAgentRecord {
    pub id: String,
    pub tenant_id: String,
    pub hostname: String,
    pub status: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub id: String,
    pub tenant_id: String,
    pub invocation: serde_json::Value,
    pub status: String,
    pub reason: String,
    pub created_at: String,
}

pub struct GuardStore {
    conn: Mutex<Connection>,
}

impl GuardStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;
            PRAGMA busy_timeout=5000;
            ",
        )?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS tenants (
              id TEXT PRIMARY KEY,
              name TEXT NOT NULL,
              created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS api_keys (
              id TEXT PRIMARY KEY,
              tenant_id TEXT NOT NULL,
              prefix TEXT NOT NULL,
              hash TEXT NOT NULL UNIQUE,
              scopes TEXT NOT NULL,
              created_at TEXT NOT NULL,
              FOREIGN KEY (tenant_id) REFERENCES tenants(id)
            );
            CREATE TABLE IF NOT EXISTS fleet_agents (
              id TEXT PRIMARY KEY,
              tenant_id TEXT NOT NULL,
              hostname TEXT NOT NULL,
              status TEXT NOT NULL,
              last_seen TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS approvals (
              id TEXT PRIMARY KEY,
              tenant_id TEXT NOT NULL,
              invocation TEXT NOT NULL,
              status TEXT NOT NULL,
              reason TEXT NOT NULL,
              created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS shards (
              id TEXT PRIMARY KEY,
              tenant_id TEXT,
              body TEXT NOT NULL,
              created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_records (
              seq INTEGER PRIMARY KEY,
              hash TEXT NOT NULL,
              prev_hash TEXT NOT NULL,
              tenant_id TEXT,
              body TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS mesh_peers (
              url TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS kv (
              key TEXT PRIMARY KEY,
              value TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_shards_tenant ON shards(tenant_id);
            CREATE INDEX IF NOT EXISTS idx_fleet_tenant ON fleet_agents(tenant_id);
            CREATE INDEX IF NOT EXISTS idx_approvals_tenant ON approvals(tenant_id);
            CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_records(tenant_id);
            CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys(tenant_id);
            CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(hash);
            ",
        )?;
        Ok(())
    }

    pub fn ensure_tenant(&self, id: &str, name: &str) -> Result<TenantRecord, StoreError> {
        if let Some(t) = self.get_tenant(id)? {
            return Ok(t);
        }
        let rec = TenantRecord {
            id: id.to_string(),
            name: name.to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        let conn = self.conn.lock().expect("store poisoned");
        conn.execute(
            "INSERT INTO tenants (id, name, created_at) VALUES (?1, ?2, ?3)",
            params![rec.id, rec.name, rec.created_at],
        )?;
        Ok(rec)
    }

    pub fn create_tenant(&self, name: &str) -> Result<TenantRecord, StoreError> {
        let rec = TenantRecord {
            id: format!("tenant-{}", Uuid::new_v4()),
            name: name.to_string(),
            created_at: Utc::now().to_rfc3339(),
        };
        let conn = self.conn.lock().expect("store poisoned");
        conn.execute(
            "INSERT INTO tenants (id, name, created_at) VALUES (?1, ?2, ?3)",
            params![rec.id, rec.name, rec.created_at],
        )?;
        Ok(rec)
    }

    pub fn get_tenant(&self, id: &str) -> Result<Option<TenantRecord>, StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        let rec = conn
            .query_row(
                "SELECT id, name, created_at FROM tenants WHERE id = ?1",
                params![id],
                |row| {
                    Ok(TenantRecord {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        created_at: row.get(2)?,
                    })
                },
            )
            .optional()?;
        Ok(rec)
    }

    pub fn list_tenants(&self) -> Result<Vec<TenantRecord>, StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        let mut stmt =
            conn.prepare("SELECT id, name, created_at FROM tenants ORDER BY created_at")?;
        let rows = stmt.query_map([], |row| {
            Ok(TenantRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                created_at: row.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn create_api_key(
        &self,
        tenant_id: &str,
        scopes: &[Scope],
    ) -> Result<(ApiKeyRecord, String), StoreError> {
        let plaintext = format!("pgk_{}", hex::encode(Uuid::new_v4().as_bytes()));
        let rec = ApiKeyRecord {
            id: Uuid::new_v4().to_string(),
            tenant_id: tenant_id.to_string(),
            prefix: plaintext.chars().take(12).collect(),
            hash: hash_secret(&plaintext),
            scopes: scopes.iter().map(|s| s.as_str().to_string()).collect(),
            created_at: Utc::now().to_rfc3339(),
        };
        let scopes_json = serde_json::to_string(&rec.scopes)?;
        let conn = self.conn.lock().expect("store poisoned");
        conn.execute(
            "INSERT INTO api_keys (id, tenant_id, prefix, hash, scopes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rec.id,
                rec.tenant_id,
                rec.prefix,
                rec.hash,
                scopes_json,
                rec.created_at
            ],
        )?;
        Ok((rec, plaintext))
    }

    pub fn lookup_api_key(&self, plaintext: &str) -> Result<Option<ApiKeyRecord>, StoreError> {
        let hash = hash_secret(plaintext);
        let conn = self.conn.lock().expect("store poisoned");
        let rec = conn
            .query_row(
                "SELECT id, tenant_id, prefix, hash, scopes, created_at FROM api_keys WHERE hash = ?1",
                params![hash],
                |row| {
                    let scopes_raw: String = row.get(4)?;
                    Ok(ApiKeyRecord {
                        id: row.get(0)?,
                        tenant_id: row.get(1)?,
                        prefix: row.get(2)?,
                        hash: row.get(3)?,
                        scopes: serde_json::from_str(&scopes_raw).unwrap_or_default(),
                        created_at: row.get(5)?,
                    })
                },
            )
            .optional()?;
        Ok(rec)
    }

    pub fn count_api_keys(&self) -> Result<usize, StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM api_keys", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    pub fn upsert_fleet(&self, agent: &FleetAgentRecord) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        conn.execute(
            "INSERT INTO fleet_agents (id, tenant_id, hostname, status, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               hostname=excluded.hostname, status=excluded.status, last_seen=excluded.last_seen",
            params![
                agent.id,
                agent.tenant_id,
                agent.hostname,
                agent.status,
                agent.last_seen
            ],
        )?;
        Ok(())
    }

    pub fn list_fleet(&self, tenant_id: Option<&str>) -> Result<Vec<FleetAgentRecord>, StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        if let Some(tid) = tenant_id {
            let mut stmt = conn.prepare(
                "SELECT id, tenant_id, hostname, status, last_seen FROM fleet_agents WHERE tenant_id = ?1",
            )?;
            let rows = stmt.query_map(params![tid], fleet_row)?;
            return Ok(rows.collect::<Result<Vec<_>, _>>()?);
        }
        let mut stmt =
            conn.prepare("SELECT id, tenant_id, hostname, status, last_seen FROM fleet_agents")?;
        let rows = stmt.query_map([], fleet_row)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn create_approval(&self, rec: &ApprovalRecord) -> Result<(), StoreError> {
        let inv = serde_json::to_string(&rec.invocation)?;
        let conn = self.conn.lock().expect("store poisoned");
        conn.execute(
            "INSERT INTO approvals (id, tenant_id, invocation, status, reason, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rec.id,
                rec.tenant_id,
                inv,
                rec.status,
                rec.reason,
                rec.created_at
            ],
        )?;
        Ok(())
    }

    pub fn list_approvals(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<ApprovalRecord>, StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        let sql = if tenant_id.is_some() {
            "SELECT id, tenant_id, invocation, status, reason, created_at FROM approvals WHERE tenant_id = ?1"
        } else {
            "SELECT id, tenant_id, invocation, status, reason, created_at FROM approvals"
        };
        let mut stmt = conn.prepare(sql)?;
        let map = |row: &rusqlite::Row| -> rusqlite::Result<ApprovalRecord> {
            let inv: String = row.get(2)?;
            Ok(ApprovalRecord {
                id: row.get(0)?,
                tenant_id: row.get(1)?,
                invocation: serde_json::from_str(&inv).unwrap_or(serde_json::Value::Null),
                status: row.get(3)?,
                reason: row.get(4)?,
                created_at: row.get(5)?,
            })
        };
        if let Some(tid) = tenant_id {
            let rows = stmt.query_map(params![tid], map)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        } else {
            let rows = stmt.query_map([], map)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        }
    }

    pub fn upsert_shard(
        &self,
        tenant_id: Option<&str>,
        shard: &ThreatShard,
    ) -> Result<(), StoreError> {
        let body = serde_json::to_string(shard)?;
        let conn = self.conn.lock().expect("store poisoned");
        conn.execute(
            "INSERT INTO shards (id, tenant_id, body, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET body=excluded.body",
            params![shard.id, tenant_id, body, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn list_shards(&self, tenant_id: Option<&str>) -> Result<Vec<ThreatShard>, StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        let sql = if tenant_id.is_some() {
            "SELECT body FROM shards WHERE tenant_id IS NULL OR tenant_id = ?1"
        } else {
            "SELECT body FROM shards"
        };
        let mut stmt = conn.prepare(sql)?;
        let parse = |row: &rusqlite::Row| -> rusqlite::Result<ThreatShard> {
            let body: String = row.get(0)?;
            serde_json::from_str(&body).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })
        };
        if let Some(tid) = tenant_id {
            let rows = stmt.query_map(params![tid], parse)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        } else {
            let rows = stmt.query_map([], parse)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        }
    }

    pub fn append_audit(
        &self,
        tenant_id: Option<&str>,
        rec: &ChainedAuditRecord,
    ) -> Result<(), StoreError> {
        let body = serde_json::to_string(rec)?;
        let conn = self.conn.lock().expect("store poisoned");
        conn.execute(
            "INSERT OR REPLACE INTO audit_records (seq, hash, prev_hash, tenant_id, body)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![rec.seq as i64, rec.hash, rec.prev_hash, tenant_id, body],
        )?;
        Ok(())
    }

    pub fn load_audit(&self) -> Result<Vec<ChainedAuditRecord>, StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        let mut stmt = conn.prepare("SELECT body FROM audit_records ORDER BY seq ASC")?;
        let rows = stmt.query_map([], |row| {
            let body: String = row.get(0)?;
            serde_json::from_str(&body).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn count_shards(&self) -> Result<usize, StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM shards", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    pub fn count_fleet(&self) -> Result<usize, StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM fleet_agents", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    pub fn count_tenants(&self) -> Result<usize, StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM tenants", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    pub fn audit_count(&self) -> Result<usize, StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM audit_records", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    pub fn list_peers(&self) -> Result<Vec<String>, StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        let mut stmt = conn.prepare("SELECT url FROM mesh_peers")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn add_peer(&self, url: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        conn.execute(
            "INSERT OR IGNORE INTO mesh_peers (url) VALUES (?1)",
            params![url],
        )?;
        Ok(())
    }

    pub fn kv_get(&self, key: &str) -> Result<Option<String>, StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        let v = conn
            .query_row("SELECT value FROM kv WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(v)
    }

    pub fn kv_set(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store poisoned");
        conn.execute(
            "INSERT INTO kv (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value],
        )?;
        Ok(())
    }
}

fn fleet_row(row: &rusqlite::Row) -> rusqlite::Result<FleetAgentRecord> {
    Ok(FleetAgentRecord {
        id: row.get(0)?,
        tenant_id: row.get(1)?,
        hostname: row.get(2)?,
        status: row.get(3)?,
        last_seen: row.get(4)?,
    })
}
