# Developer Guide

**Palisad Guard v0.2.0** — Rust workspace. Requires [rustup](https://rustup.rs) (stable).

## Integrate an agent in 5 minutes

### Python

```bash
pip install -e packages/sdk-python
```

```python
from palisad_guard import GuardClient, GuardBlockedError, guarded

client = GuardClient("http://localhost:9090", session_id="job-42")
# Default: timeout 2s, fail-closed — unreachable agent blocks the tool.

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
- Invalid regexes fail at **policy load**, not at evaluate time.
- Version bumps (`version: field`) invalidate agent caches.

## Extending detection

Core modules (Rust, `crates/palisad-core/src`):

| Path | Extend when you need… |
|------|------------------------|
| `behavior.rs` | New tool-chain patterns |
| `heuristic.rs` | New structural signals |
| `mcp.rs` | MCP registry semantics |
| `cascade.rs` | New layer ordering / gates |

Keep detectors pure when possible; emit `Evidence` with stable `code` strings.

## Running tests

```bash
make test
make e2e
```

Add unit tests in `crates/palisad-core/src/lib.rs` or `crates/palisad-core/src/*.rs` `#[cfg(test)]` modules.

## Workspace layout

```
crates/palisad-core    DetectionCascade engine
crates/palisad-agent   Runtime sidecar
crates/palisad-api     Control plane
crates/palisad-mesh    GuardMesh relay
crates/palisad-server  TLS / CORS helpers
packages/sdk-python    Agent SDK (HTTP client)
policies/              Policy packs
docs/                  This documentation set
examples/              End-to-end demos
testdata/redteam       Attack corpus
```

## Code standards

- No secrets in repo
- Prefer explicit types on public APIs
- Every deny path should be explainable via `evidence`
- Do not vendor third-party copyleft code into this proprietary tree
