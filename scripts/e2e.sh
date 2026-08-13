#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

export PATH="$HOME/.cargo/bin:$PATH"

echo "== build (Rust) =="
cargo build --workspace --quiet

for p in 8080 8081 9090; do
  lsof -tiTCP:$p -sTCP:LISTEN | xargs kill -9 2>/dev/null || true
done
sleep 1

export PALISAD_DATA_DIR="$ROOT/.e2e-data"
rm -rf "$PALISAD_DATA_DIR"
mkdir -p "$PALISAD_DATA_DIR"
export PALISAD_POLICY="$ROOT/policies/default/agent-security.yaml"
export GUARD_POLICY_PATH="$PALISAD_POLICY"
export PALISAD_MESH_URL="http://127.0.0.1:8081"
export PALISAD_BIND="127.0.0.1"
export RUST_LOG=warn

cargo run -q -p palisad-api > /tmp/pg-api.log 2>&1 &
cargo run -q -p palisad-mesh > /tmp/pg-mesh.log 2>&1 &
# mesh must see the same signing pubkey; start agent after a brief key init
sleep 0.8
cargo run -q -p palisad-agent > /tmp/pg-agent.log 2>&1 &

for i in $(seq 1 40); do
  if curl -sf http://127.0.0.1:9090/v1/ready >/dev/null 2>&1 \
     && curl -sf http://127.0.0.1:8080/health >/dev/null 2>&1 \
     && curl -sf http://127.0.0.1:8081/health >/dev/null 2>&1; then
    break
  fi
  sleep 0.4
done

python3 "$ROOT/scripts/e2e_check.py"
STATUS=$?

echo "== persistence restart =="
lsof -tiTCP:9090 -sTCP:LISTEN | xargs kill -9 2>/dev/null || true
sleep 1
cargo run -q -p palisad-agent > /tmp/pg-agent.log 2>&1 &
for i in $(seq 1 30); do
  curl -sf http://127.0.0.1:9090/v1/ready >/dev/null 2>&1 && break
  sleep 0.4
done
READY=$(curl -sf http://127.0.0.1:9090/v1/ready || true)
VERIFY=$(curl -sf http://127.0.0.1:9090/v1/audit/verify || true)
echo "  after restart ready=$READY"
echo "  after restart audit=$VERIFY"
python3 - <<'PY'
import json, urllib.request, sys
raw = urllib.request.urlopen("http://127.0.0.1:9090/v1/audit/verify", timeout=5).read()
d = json.loads(raw)
ok = d.get("ok") is True and d.get("tip") not in (None, "", "GENESIS")
print("  PASS  audit survives restart" if ok else f"  FAIL  audit survives restart — {d}")
sys.exit(0 if ok else 1)
PY
RESTART=$?
if [ "$STATUS" -eq 0 ] && [ "$RESTART" -eq 0 ]; then
  STATUS=0
else
  STATUS=1
fi

echo "== teardown =="
for p in 8080 8081 9090; do
  lsof -tiTCP:$p -sTCP:LISTEN | xargs kill -9 2>/dev/null || true
done
exit $STATUS
