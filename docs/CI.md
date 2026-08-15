# GitHub Actions (v0.2.0)

CI lives in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml):

- `rust` — `cargo fmt`, clippy (`-D warnings`), `cargo test --workspace --locked`, release build
- `e2e` — `bash scripts/e2e.sh` against the local stack

If the first push of a workflow file is rejected, grant the `workflow` OAuth scope (`gh auth refresh -s workflow`) and push again.
