#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "== build =="
npm run build --silent

for p in 8080 8081 9090; do
  lsof -tiTCP:$p -sTCP:LISTEN | xargs kill -9 2>/dev/null || true
done
sleep 1

export GUARD_POLICY_PATH="$ROOT/policies/default/agent-security.yaml"
node packages/api/dist/index.js > /tmp/pg-api.log 2>&1 &
node packages/mesh/dist/index.js > /tmp/pg-mesh.log 2>&1 &
node packages/agent-node/dist/index.js > /tmp/pg-agent.log 2>&1 &
sleep 2

python3 "$ROOT/scripts/e2e_check.py"
STATUS=$?

echo "== teardown =="
for p in 8080 8081 9090; do
  lsof -tiTCP:$p -sTCP:LISTEN | xargs kill -9 2>/dev/null || true
done
exit $STATUS
