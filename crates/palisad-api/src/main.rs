use axum::{
    extract::{DefaultBodyLimit, FromRequestParts, State},
    http::{request::Parts, StatusCode},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use palisad_core::auth::{extract_bearer, Identity, Scope};
use palisad_core::crypto::SigningIdentity;
use palisad_core::store::{ApprovalRecord, FleetAgentRecord, GuardStore};
use palisad_core::{require_auth_enabled, ThreatShard, ToolInvocation};
use palisad_server::{bind_addr, cors_layer, data_dir, env_first, serve};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone)]
struct AppState {
    store: Arc<GuardStore>,
    require_auth: bool,
}

struct Authz(Identity);

impl FromRequestParts<Arc<AppState>> for Authz {
    type Rejection = (StatusCode, Json<Value>);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let bearer = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        let xkey = parts.headers.get("x-api-key").and_then(|v| v.to_str().ok());
        if let Some(token) = extract_bearer(bearer, xkey) {
            return match state.store.lookup_api_key(&token) {
                Ok(Some(rec)) => Ok(Authz(Identity {
                    key_id: rec.id,
                    tenant_id: rec.tenant_id,
                    scopes: Scope::parse_list(&rec.scopes),
                })),
                Ok(None) => Err((
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error": "invalid_api_key"})),
                )),
                Err(e) => Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": e.to_string()})),
                )),
            };
        }
        if state.require_auth {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "missing_api_key"})),
            ));
        }
        Ok(Authz(Identity {
            key_id: "dev".into(),
            tenant_id: "tenant-demo".into(),
            scopes: vec![Scope::Admin],
        }))
    }
}

fn forbidden() -> (StatusCode, Json<Value>) {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": "insufficient_scope"})),
    )
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "palisad_api=info,info".into()),
        )
        .init();

    let dir = data_dir();
    std::fs::create_dir_all(&dir)?;
    let store = GuardStore::open(dir.join("api.db"))?;
    store.ensure_tenant("tenant-demo", "Palisad Demo")?;

    let require_auth = require_auth_enabled();
    if store.count_api_keys()? == 0 {
        let (rec, plaintext) = store.create_api_key(
            "tenant-demo",
            &[Scope::Admin, Scope::Read, Scope::Write, Scope::Approve],
        )?;
        let bootstrap = dir.join("bootstrap.key");
        std::fs::write(&bootstrap, format!("{plaintext}\n"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&bootstrap)?.permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(&bootstrap, perms)?;
        }
        tracing::warn!(
            prefix = %rec.prefix,
            path = %bootstrap.display(),
            "Palisad bootstrap admin API key written (save it; plaintext is not stored in the DB)"
        );
        eprintln!(
            "PALISAD BOOTSTRAP ADMIN KEY (also in {}): {plaintext}",
            bootstrap.display()
        );
    }

    let _signing = SigningIdentity::load_or_create(dir.join("keys"))?;

    let port: u16 = env_first(&["PALISAD_API_PORT", "GUARD_API_PORT"], "8080")
        .parse()
        .unwrap_or(8080);
    let addr = bind_addr("0.0.0.0", port);

    let state = Arc::new(AppState {
        store: Arc::new(store),
        require_auth,
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/v1/tenants", get(list_tenants).post(create_tenant))
        .route("/v1/api-keys", post(create_key))
        .route("/v1/fleet/agents", get(list_fleet).post(register_agent))
        .route("/api/v1/fleet/summary", get(fleet_summary))
        .route("/v1/approvals", get(list_approvals).post(create_approval))
        .route("/v1/shards", get(list_shards).post(ingest_shard))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(cors_layer())
        .with_state(state);

    tracing::info!(%addr, version = VERSION, require_auth, "Palisad Guard API");
    serve(app, addr).await?;
    Ok(())
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "palisad-api",
        "version": VERSION,
        "product": "Palisad Guard",
        "persist": true,
        "auth": require_auth_enabled(),
    }))
}

async fn list_tenants(
    State(state): State<Arc<AppState>>,
    Authz(id): Authz,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !id.allow(Scope::Read) {
        return Err(forbidden());
    }
    let tenants = state.store.list_tenants().map_err(internal)?;
    let tenants = if id.is_admin() {
        tenants
    } else {
        tenants
            .into_iter()
            .filter(|t| t.id == id.tenant_id)
            .collect()
    };
    Ok(Json(json!({ "tenants": tenants })))
}

#[derive(Deserialize)]
struct CreateTenant {
    name: String,
}

async fn create_tenant(
    State(state): State<Arc<AppState>>,
    Authz(id): Authz,
    Json(body): Json<CreateTenant>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !id.allow(Scope::Admin) {
        return Err(forbidden());
    }
    let tenant = state.store.create_tenant(&body.name).map_err(internal)?;
    Ok(Json(json!(tenant)))
}

#[derive(Deserialize)]
struct CreateKey {
    tenant_id: String,
    #[serde(default)]
    scopes: Vec<String>,
}

async fn create_key(
    State(state): State<Arc<AppState>>,
    Authz(id): Authz,
    Json(body): Json<CreateKey>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !id.allow(Scope::Admin) {
        return Err(forbidden());
    }
    let scopes = if body.scopes.is_empty() {
        vec![Scope::Read, Scope::Write]
    } else {
        Scope::parse_list(&body.scopes)
    };
    if scopes.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_scopes"})),
        ));
    }
    let (rec, plaintext) = state
        .store
        .create_api_key(&body.tenant_id, &scopes)
        .map_err(internal)?;
    Ok(Json(json!({
        "id": rec.id,
        "tenant_id": rec.tenant_id,
        "prefix": rec.prefix,
        "scopes": rec.scopes,
        "key": plaintext,
    })))
}

async fn list_fleet(
    State(state): State<Arc<AppState>>,
    Authz(id): Authz,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !id.allow(Scope::Read) {
        return Err(forbidden());
    }
    let agents = state
        .store
        .list_fleet(id.tenant_scope())
        .map_err(internal)?;
    Ok(Json(json!({ "agents": agents })))
}

async fn fleet_summary(
    State(state): State<Arc<AppState>>,
    Authz(id): Authz,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !id.allow(Scope::Read) {
        return Err(forbidden());
    }
    let agents = state
        .store
        .list_fleet(id.tenant_scope())
        .map_err(internal)?;
    Ok(Json(json!({
        "agents": agents,
        "count": agents.len(),
        "online": agents.iter().filter(|a| a.status == "online").count(),
    })))
}

#[derive(Deserialize)]
struct RegisterAgent {
    id: String,
    #[serde(default)]
    tenant_id: Option<String>,
    hostname: String,
    #[serde(default)]
    status: Option<String>,
}

async fn register_agent(
    State(state): State<Arc<AppState>>,
    Authz(id): Authz,
    Json(body): Json<RegisterAgent>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !id.allow(Scope::Write) {
        return Err(forbidden());
    }
    let tenant_id = body.tenant_id.unwrap_or_else(|| id.tenant_id.clone());
    if !id.is_admin() && tenant_id != id.tenant_id {
        return Err(forbidden());
    }
    let rec = FleetAgentRecord {
        id: body.id,
        tenant_id,
        hostname: body.hostname,
        status: body.status.unwrap_or_else(|| "online".into()),
        last_seen: Utc::now().to_rfc3339(),
    };
    state.store.upsert_fleet(&rec).map_err(internal)?;
    Ok(Json(json!(rec)))
}

async fn list_approvals(
    State(state): State<Arc<AppState>>,
    Authz(id): Authz,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !id.allow(Scope::Read) {
        return Err(forbidden());
    }
    let approvals = state
        .store
        .list_approvals(id.tenant_scope())
        .map_err(internal)?;
    Ok(Json(json!({ "approvals": approvals })))
}

#[derive(Deserialize)]
struct CreateApproval {
    #[serde(default)]
    tenant_id: Option<String>,
    invocation: ToolInvocation,
    #[serde(default)]
    reason: Option<String>,
}

async fn create_approval(
    State(state): State<Arc<AppState>>,
    Authz(id): Authz,
    Json(body): Json<CreateApproval>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !id.allow(Scope::Write) {
        return Err(forbidden());
    }
    let tenant_id = body.tenant_id.unwrap_or_else(|| id.tenant_id.clone());
    if !id.is_admin() && tenant_id != id.tenant_id {
        return Err(forbidden());
    }
    let rec = ApprovalRecord {
        id: Uuid::new_v4().to_string(),
        tenant_id,
        invocation: serde_json::to_value(&body.invocation).unwrap_or(json!({})),
        status: "pending".into(),
        reason: body.reason.unwrap_or_else(|| "HITL".into()),
        created_at: Utc::now().to_rfc3339(),
    };
    state.store.create_approval(&rec).map_err(internal)?;
    Ok(Json(json!(rec)))
}

async fn list_shards(
    State(state): State<Arc<AppState>>,
    Authz(id): Authz,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !id.allow(Scope::Read) {
        return Err(forbidden());
    }
    let shards = state
        .store
        .list_shards(id.tenant_scope())
        .map_err(internal)?;
    Ok(Json(json!({ "shards": shards })))
}

async fn ingest_shard(
    State(state): State<Arc<AppState>>,
    Authz(id): Authz,
    Json(shard): Json<ThreatShard>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !id.allow(Scope::Write) {
        return Err(forbidden());
    }
    let tenant = if id.is_admin() {
        None
    } else {
        Some(id.tenant_id.as_str())
    };
    state.store.upsert_shard(tenant, &shard).map_err(internal)?;
    Ok(Json(json!(shard)))
}

async fn metrics(State(state): State<Arc<AppState>>) -> String {
    let tenants = state.store.count_tenants().unwrap_or(0);
    let agents = state.store.count_fleet().unwrap_or(0);
    let shards = state.store.count_shards().unwrap_or(0);
    format!(
        "# HELP palisad_tenants Tenant count\n\
         # TYPE palisad_tenants gauge\n\
         palisad_tenants {tenants}\n\
         # TYPE palisad_fleet_agents gauge\n\
         palisad_fleet_agents {agents}\n\
         # TYPE palisad_shards gauge\n\
         palisad_shards {shards}\n"
    )
}

fn internal(err: impl std::fmt::Display) -> (StatusCode, Json<Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": err.to_string()})),
    )
}
