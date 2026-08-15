use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use palisad_core::crypto::SigningIdentity;
use palisad_core::{
    load_policy_from_file, AuditChain, DetectionCascade, GuardStore, LockdownMode, McpServerRecord,
    ToolInvocation,
};
use palisad_server::{bind_addr, cors_layer, data_dir, env_first, serve};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_BODY: usize = 256 * 1024;

struct AppState {
    cascade: Mutex<DetectionCascade>,
    store: GuardStore,
    signing: SigningIdentity,
    http: reqwest::Client,
    mesh_url: Option<String>,
    mesh_token: Option<String>,
    tenant_id: String,
    agent_id: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "palisad_agent=info,info".into()),
        )
        .init();

    let dir = data_dir();
    std::fs::create_dir_all(&dir)?;
    let store = GuardStore::open(dir.join("agent.db"))?;
    let signing = SigningIdentity::load_or_create(dir.join("keys"))?;

    let policy_path = env_first(
        &["PALISAD_POLICY", "GUARD_POLICY_PATH"],
        "policies/default/agent-security.yaml",
    );
    let policy = load_policy_from_file(&policy_path)
        .unwrap_or_else(|e| panic!("failed to load policy {policy_path}: {e}"));
    let mut cascade = DetectionCascade::try_new(policy)
        .unwrap_or_else(|e| panic!("failed to compile policy {policy_path}: {e}"));
    cascade.register_mcp(McpServerRecord {
        name: "filesystem".into(),
        pinned_hash: None,
        allowed_tools: vec!["read_file".into(), "list_dir".into()],
        trust_level: "trusted".into(),
        enabled: true,
    });
    cascade.load_shards(store.list_shards(None)?);
    if let Ok(records) = store.load_audit() {
        if !records.is_empty() {
            match AuditChain::from_records(records) {
                Ok(chain) => cascade.restore_audit(chain),
                Err(e) => tracing::error!("refusing to load corrupt audit chain: {e}"),
            }
        }
    }

    let mesh_url = match env_first(&["PALISAD_MESH_URL", "GUARD_MESH_URL"], "") {
        s if s.is_empty() => None,
        s => Some(s),
    };
    let mesh_token = match env_first(&["PALISAD_MESH_TOKEN", "GUARD_MESH_TOKEN"], "") {
        s if s.is_empty() => None,
        s => Some(s),
    };
    let agent_id = env_first(&["PALISAD_AGENT_ID", "GUARD_AGENT_ID"], "agent-local");
    let tenant_id = env_first(&["PALISAD_TENANT_ID"], "tenant-demo");
    let port: u16 = env_first(&["PALISAD_AGENT_PORT", "GUARD_AGENT_PORT"], "9090")
        .parse()
        .unwrap_or(9090);
    let addr = bind_addr("127.0.0.1", port);

    let http = reqwest::Client::builder()
        .timeout(Duration::from_millis(800))
        .build()?;

    let state = Arc::new(AppState {
        cascade: Mutex::new(cascade),
        store,
        signing,
        http,
        mesh_url,
        mesh_token,
        tenant_id,
        agent_id,
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/v1/health", get(health))
        .route("/v1/ready", get(ready))
        .route("/v1/invoke", post(invoke))
        .route("/v1/inspect-result", post(inspect_result))
        .route("/v1/lockdown", post(lockdown))
        .route("/v1/audit", get(audit))
        .route("/v1/audit/verify", get(audit_verify))
        .route("/v1/shards", get(shards))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(cors_layer())
        .with_state(state);

    tracing::info!(%addr, version = VERSION, "Palisad Guard agent");
    serve(app, addr).await?;
    Ok(())
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok", "service": "palisad-agent", "version": VERSION }))
}

async fn metrics(State(state): State<Arc<AppState>>) -> String {
    let cascade = state.cascade.lock().await;
    cascade.prometheus()
}

async fn ready(State(state): State<Arc<AppState>>) -> Json<Value> {
    let cascade = state.cascade.lock().await;
    Json(json!({
        "ready": true,
        "service": "palisad-agent",
        "version": VERSION,
        "agent_id": state.agent_id,
        "lockdown": cascade.lockdown_state(),
        "audit_tip": cascade.audit_tip(),
        "persist": true,
        "shards": cascade.shard_count(),
        "stats": cascade.stats(),
    }))
}

async fn invoke(
    State(state): State<Arc<AppState>>,
    Json(inv): Json<ToolInvocation>,
) -> (StatusCode, Json<Value>) {
    let (result, last_audit, gossip) = {
        let mut cascade = state.cascade.lock().await;
        let result = cascade.evaluate(inv);
        let last_audit = cascade.last_audit_record();
        let gossip = match (&result.new_shard, &state.mesh_url) {
            (Some(shard), Some(url)) => state
                .signing
                .sign(shard)
                .ok()
                .map(|envelope| (url.clone(), envelope)),
            _ => None,
        };
        (result, last_audit, gossip)
    };

    if let Some(rec) = last_audit {
        if let Err(e) = state.store.append_audit(Some(&state.tenant_id), &rec) {
            tracing::error!("audit persist failed: {e}");
        }
    }
    if let Some(shard) = &result.new_shard {
        if let Err(e) = state.store.upsert_shard(Some(&state.tenant_id), shard) {
            tracing::error!("shard persist failed: {e}");
        }
    }
    if let Some((url, envelope)) = gossip {
        let client = state.http.clone();
        let token = state.mesh_token.clone();
        tokio::spawn(async move {
            let mut req = client.post(format!("{url}/v1/gossip")).json(&envelope);
            if let Some(token) = token {
                req = req.bearer_auth(token);
            }
            if let Err(e) = req.send().await {
                tracing::warn!("mesh gossip failed: {e}");
            }
        });
    }

    let status = if result.allowed {
        StatusCode::OK
    } else {
        StatusCode::FORBIDDEN
    };
    (
        status,
        Json(serde_json::to_value(result).unwrap_or(json!({}))),
    )
}

#[derive(Deserialize)]
struct InspectBody {
    output: String,
}

async fn inspect_result(
    State(state): State<Arc<AppState>>,
    Json(body): Json<InspectBody>,
) -> (StatusCode, Json<Value>) {
    let cascade = state.cascade.lock().await;
    let inspection = cascade.inspect_output(&body.output);
    let status = if inspection.allowed {
        StatusCode::OK
    } else {
        StatusCode::FORBIDDEN
    };
    (
        status,
        Json(serde_json::to_value(inspection).unwrap_or(json!({}))),
    )
}

#[derive(Deserialize)]
struct LockdownBody {
    mode: LockdownMode,
    #[serde(default)]
    reason: Option<String>,
}

async fn lockdown(
    State(state): State<Arc<AppState>>,
    Json(body): Json<LockdownBody>,
) -> Json<Value> {
    let mut cascade = state.cascade.lock().await;
    cascade.set_lockdown(body.mode, body.reason.unwrap_or_else(|| "operator".into()));
    Json(serde_json::to_value(cascade.lockdown_state()).unwrap_or(json!({})))
}

async fn audit(State(state): State<Arc<AppState>>) -> Json<Value> {
    let cascade = state.cascade.lock().await;
    Json(json!({
        "tip": cascade.audit_tip(),
        "verified": cascade.audit_verify(),
        "records": cascade.audit_records(50),
    }))
}

async fn audit_verify(State(state): State<Arc<AppState>>) -> Json<Value> {
    let cascade = state.cascade.lock().await;
    Json(json!({
        "ok": cascade.audit_verify(),
        "tip": cascade.audit_tip(),
    }))
}

async fn shards(State(state): State<Arc<AppState>>) -> Json<Value> {
    let cascade = state.cascade.lock().await;
    Json(json!({ "shards": cascade.shards() }))
}
