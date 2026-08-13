# Developer Guide

## Integrate an agent in 5 minutes

### Python

```bash
pip install -e packages/sdk-python
```

```python
from palisad_guard import GuardClient, GuardBlockedError, guarded

client = GuardClient("http://localhost:9090", session_id="job-42")

@guarded(client, tool_name="shell.execute")
def run(command: str) -> str:
    import subprocess
    return subprocess.check_output(command, shell=True, text=True)

try:
    run("ls -la")          # allowed if policy permits
    run("rm -rf /")        # raises GuardBlockedError
except GuardBlockedError as e:
    print(e.reason, e.severity, e.risk_score)
```

### Raw HTTP

```bash
curl -X POST localhost:9090/v1/invoke \
  -H 'Content-Type: application/json' \
  -d '{"tool":"file.read","args":{"path":"/tmp/a"},"session_id":"dev"}'
```

## Writing policies

Policies live in `policies/**/*.yaml`.

Rules are evaluated such that **any matching deny wins** over allows.  
`default_action: deny` is the enterprise default.

Tips:

- Prefer narrow `allow` rules for known-good tools.
- Use `shard_on_match: true` on high-confidence denies to feed GuardMesh.
- Keep patterns specific — overbroad regexes create FP storms.
- Version bumps (`version: field`) invalidate agent caches.

## Extending detection

Core modules (TypeScript):

| Path | Extend when you need… |
|------|------------------------|
| `behavior/monitor.ts` | New tool-chain patterns |
| `heuristic/index.ts` | New structural signals |
| `mcp/gateway.ts` | MCP registry semantics |
| `cascade/index.ts` | New layer ordering / gates |

Keep detectors pure when possible; emit `Evidence` with stable `code` strings.

## Running tests

```bash
npm run test -w packages/core
```

Add fixtures under `packages/core/src/__tests__/`.

## Monorepo layout

```
packages/core        DetectionCascade + enterprise libs
packages/agent-node  Dev runtime agent
packages/agent       Go runtime (prod path)
packages/api         Control plane
packages/mesh        GuardMesh relay
packages/sdk-python  Agent SDK
policies/            Policy packs
docs/                This documentation set
examples/            End-to-end demos
```

## Code standards

- No secrets in repo
- Prefer explicit types on public APIs
- Every deny path should be explainable via `evidence`
- Do not vendor third-party copyleft code into this proprietary tree
