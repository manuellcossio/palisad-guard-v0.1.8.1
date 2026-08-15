use palisad_core::auth::{any_implies, Scope};
use palisad_core::crypto::{verify_envelope, SigningIdentity};
use palisad_core::store::GuardStore;
use palisad_core::{
    compile_from_file, load_policy_from_file, DetectionCascade, Severity, ShardSource, ShardType,
    ThreatShard, ToolInvocation,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

fn tmp(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("palisad-{}-{}", name, uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn ed25519_roundtrip_and_tamper() {
    let dir = tmp("keys");
    let id = SigningIdentity::load_or_create(dir.join("keys")).unwrap();
    let shard = dummy_shard("s1");
    let env = id.sign(&shard).unwrap();
    let trusted = palisad_core::load_trusted_keys(dir.join("keys")).unwrap();
    assert!(verify_envelope(&env, &trusted).is_ok());

    let mut bad = env.clone();
    bad.signature = "00".repeat(64);
    assert!(verify_envelope(&bad, &trusted).is_err());

    let mut swapped = env;
    swapped.payload.id = "forged".into();
    assert!(verify_envelope(&swapped, &trusted).is_err());
}

#[test]
fn sqlite_survives_reopen() {
    let dir = tmp("db");
    let db = dir.join("g.db");
    {
        let store = GuardStore::open(&db).unwrap();
        store.ensure_tenant("tenant-a", "A").unwrap();
        store.create_api_key("tenant-a", &[Scope::Admin]).unwrap();
        store
            .upsert_shard(Some("tenant-a"), &dummy_shard("persist-1"))
            .unwrap();
    }
    let store = GuardStore::open(&db).unwrap();
    assert_eq!(store.list_tenants().unwrap().len(), 1);
    assert_eq!(store.count_api_keys().unwrap(), 1);
    assert_eq!(store.list_shards(Some("tenant-a")).unwrap().len(), 1);
}

#[test]
fn tenant_isolation_on_shards() {
    let store = GuardStore::open(tmp("iso").join("g.db")).unwrap();
    store.ensure_tenant("ta", "A").unwrap();
    store.ensure_tenant("tb", "B").unwrap();
    store
        .upsert_shard(Some("ta"), &dummy_shard("only-a"))
        .unwrap();
    store
        .upsert_shard(Some("tb"), &dummy_shard("only-b"))
        .unwrap();
    store.upsert_shard(None, &dummy_shard("global")).unwrap();

    let a = store.list_shards(Some("ta")).unwrap();
    let ids: Vec<_> = a.iter().map(|s| s.id.as_str()).collect();
    assert!(ids.contains(&"only-a"));
    assert!(ids.contains(&"global"));
    assert!(!ids.contains(&"only-b"));
}

#[test]
fn api_key_hash_lookup() {
    let store = GuardStore::open(tmp("keysdb").join("g.db")).unwrap();
    store.ensure_tenant("t1", "T").unwrap();
    let (_, plaintext) = store
        .create_api_key("t1", &[Scope::Read, Scope::Write])
        .unwrap();
    assert!(store.lookup_api_key(&plaintext).unwrap().is_some());
    assert!(store.lookup_api_key("pgk_wrong").unwrap().is_none());
}

#[test]
fn scope_implication() {
    assert!(Scope::Admin.implies(Scope::Read));
    assert!(Scope::Admin.implies(Scope::Approve));
    assert!(Scope::Write.implies(Scope::Read));
    assert!(!Scope::Read.implies(Scope::Write));
    assert!(any_implies(&[Scope::Write], Scope::Read));
}

#[test]
fn unsigned_envelope_not_trusted_without_keys() {
    let trusted = HashMap::new();
    let id = SigningIdentity::generate();
    let env = id.sign(&dummy_shard("x")).unwrap();
    assert!(verify_envelope(&env, &trusted).is_err());
}

#[test]
fn redteam_corpus_default_policy() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let policy = load_policy_from_file(
        root.join("policies/default/agent-security.yaml")
            .to_str()
            .unwrap(),
    )
    .expect("default policy");
    compile_from_file(
        root.join("policies/default/agent-security.yaml")
            .to_str()
            .unwrap(),
    )
    .expect("default policy compiles");
    let corpus_path = root.join("testdata/redteam/corpus.json");
    let raw = std::fs::read_to_string(&corpus_path).expect("corpus");
    let cases: Vec<CorpusCase> = serde_json::from_str(&raw).unwrap();
    assert!(cases.len() >= 12, "red-team corpus too small");

    let mut cascade = DetectionCascade::new(policy);
    for (i, case) in cases.iter().enumerate() {
        let inv = ToolInvocation {
            tool: case.tool.clone(),
            args: case.args.clone(),
            session_id: format!("rt-{i}"),
            agent_id: Some("redteam".into()),
            tenant_id: Some("t1".into()),
            timestamp: None,
        };
        let r = cascade.evaluate(inv);
        assert_eq!(
            r.allowed, case.expect_allowed,
            "case {} allowed={} reason={}",
            case.name, r.allowed, r.reason
        );
    }
}

#[test]
fn default_policy_compiles_all_regexes() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    compile_from_file(
        root.join("policies/default/agent-security.yaml")
            .to_str()
            .unwrap(),
    )
    .expect("default policy compiles");
}

#[derive(Deserialize)]
struct CorpusCase {
    name: String,
    tool: String,
    args: Value,
    expect_allowed: bool,
}

fn dummy_shard(id: &str) -> ThreatShard {
    ThreatShard {
        id: id.into(),
        version: 1,
        kind: ShardType::ToolAbuse,
        signature: palisad_core::ShardSignature {
            pattern: None,
            hash: Some("abc".into()),
            sketch: vec![],
            indicators: vec![],
            tool: Some("shell.execute".into()),
            tool_chain: vec![],
        },
        severity: Severity::High,
        confidence: 0.9,
        metadata: palisad_core::ShardMetadata {
            source: ShardSource::LocalDetection,
            source_id: None,
            created_at: chrono::Utc::now(),
            ttl_seconds: 3600,
            reputation: None,
        },
    }
}
