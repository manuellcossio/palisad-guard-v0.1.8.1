use axum::{
    extract::{DefaultBodyLimit, FromRequestParts, State},
    http::{request::Parts, StatusCode},
    routing::{get, post},
    Json, Router,
};
use palisad_core::auth::{extract_bearer, require_auth_enabled};
use palisad_core::crypto::{load_trusted_keys, verify_envelope, SignedEnvelope};
use palisad_core::{GuardStore, SigningIdentity, ThreatShard};
use palisad_server::{bind_addr, cors_layer, data_dir, env_first, serve};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_BODY: usize = 256 * 1024;
const MAX_SEEN: usize = 50_000;

struct AppState {
    store: GuardStore,
    trusted: HashMap<String, ed25519_dalek::VerifyingKey>,
    mesh_token_hash: Option<String>,
    require_auth: bool,
    peers: Mutex<Vec<String>>,
    seen: Mutex<HashSet<String>>,
    http: reqwest::Client,
}

struct MeshAuth;

impl FromRequestParts<Arc<AppState>> for MeshAuth {
    type Rejection = (StatusCode, Json<Value>);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let need_token = state.require_auth || state.mesh_token_hash.is_some();
        if !need_token {
            return Ok(MeshAuth);
        }
        let bearer = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        let xkey = parts.headers.get("x-api-key").and_then(|v| v.to_str().ok());
        let Some(token) = extract_bearer(bearer, xkey) else {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "missing_mesh_token"})),
            ));
        };
        let Some(expected) = &state.mesh_token_hash else {
            return Ok(MeshAuth);
        };
        if palisad_core::crypto::hash_secret(&token) != *expected {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "invalid_mesh_token"})),
            ));
        }
        Ok(MeshAuth)
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "palisad_mesh=info,info".into()),
        )
        .init();

    let dir = data_dir();
    std::fs::create_dir_all(dir.join("keys"))?;
    let store = GuardStore::open(dir.join("mesh.db"))?;
    let _ = SigningIdentity::load_or_create(dir.join("keys"))?;
    let trusted = load_trusted_keys(dir.join("keys"))?;

    let env_peers: Vec<String> = env_first(&["PALISAD_MESH_PEERS", "GUARD_MESH_PEERS"], "")
        .split(',')
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();
    for p in &env_peers {
        let _ = store.add_peer(p);
    }
    let mut peers = store.list_peers().unwrap_or_default();
    for p in env_peers {
        if !peers.contains(&p) {
            peers.push(p);
        }
    }

    let mesh_token = match env_first(&["PALISAD_MESH_TOKEN", "GUARD_MESH_TOKEN"], "") {
        s if s.is_empty() => None,
        s => Some(palisad_core::crypto::hash_secret(&s)),
    };

    let port: u16 = env_first(&["PALISAD_MESH_PORT", "GUARD_MESH_PORT"], "8081")
        .parse()
        .unwrap_or(8081);
    let addr = bind_addr("0.0.0.0", port);

    let http = reqwest::Client::builder()
        .timeout(Duration::from_millis(800))
        .build()?;

    let state = Arc::new(AppState {
        store,
        trusted,
        mesh_token_hash: mesh_token,
        require_auth: require_auth_enabled(),
        peers: Mutex::new(peers),
        seen: Mutex::new(HashSet::new()),
        http,
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/gossip", post(gossip))
        .route("/v1/shards", get(list_shards))
        .route("/v1/peers", get(list_peers).post(add_peer))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(cors_layer())
        .with_state(state);

    tracing::info!(%addr, version = VERSION, "Palisad GuardMesh");
    serve(app, addr).await?;
    Ok(())
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "palisad-mesh",
        "version": VERSION,
        "signed_gossip": true,
    }))
}

async fn gossip(
    State(state): State<Arc<AppState>>,
    MeshAuth: MeshAuth,
    Json(raw): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let envelope: SignedEnvelope<ThreatShard> = serde_json::from_value(raw).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unsigned_or_malformed_envelope"})),
        )
    })?;
    if state.trusted.is_empty() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "no_trusted_signing_keys"})),
        ));
    }
    if let Err(e) = verify_envelope(&envelope, &state.trusted) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_shard_signature", "detail": e.to_string()})),
        ));
    }
    let shard = envelope.payload;

    {
        let mut seen = state.seen.lock().await;
        if !seen.insert(shard.id.clone()) {
            return Ok(Json(json!({
                "ok": true,
                "id": shard.id,
                "verified": true,
                "duplicate": true,
            })));
        }
        if seen.len() > MAX_SEEN {
            seen.clear();
            seen.insert(shard.id.clone());
        }
    }

    state.store.upsert_shard(None, &shard).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;

    let peers = state.peers.lock().await.clone();
    let token = env_first(&["PALISAD_MESH_TOKEN", "GUARD_MESH_TOKEN"], "");
    for peer in peers {
        let client = state.http.clone();
        let env = SignedEnvelope {
            payload: shard.clone(),
            key_id: envelope.key_id.clone(),
            signature: envelope.signature.clone(),
            signed_at: envelope.signed_at,
        };
        let token = token.clone();
        tokio::spawn(async move {
            let mut req = client.post(format!("{peer}/v1/gossip")).json(&env);
            if !token.is_empty() {
                req = req.bearer_auth(&token);
            }
            let _ = req.send().await;
        });
    }
    Ok(Json(
        json!({ "ok": true, "id": shard.id, "verified": true }),
    ))
}

async fn list_shards(
    State(state): State<Arc<AppState>>,
    MeshAuth: MeshAuth,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let shards = state.store.list_shards(None).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;
    Ok(Json(json!({ "shards": shards })))
}

async fn list_peers(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({ "peers": *state.peers.lock().await }))
}

#[derive(serde::Deserialize)]
struct AddPeer {
    url: String,
}

async fn add_peer(
    State(state): State<Arc<AppState>>,
    MeshAuth: MeshAuth,
    Json(body): Json<AddPeer>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state.store.add_peer(&body.url).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
    })?;
    let mut peers = state.peers.lock().await;
    if !peers.contains(&body.url) {
        peers.push(body.url.clone());
    }
    Ok(Json(json!({ "ok": true, "url": body.url })))
}
