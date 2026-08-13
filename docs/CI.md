# GitHub Actions (v0.2.0)

Copy this file to `.github/workflows/ci.yml` after authorizing the `workflow` OAuth scope (`gh auth refresh -s workflow`).

```yaml
name: ci

on:
  push:
    branches: [master, main]
  pull_request:

jobs:
  rust:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - name: Unit + integration + red-team corpus
        run: cargo test --workspace --locked
      - name: Release build
        run: cargo build --workspace --release --locked

  e2e:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - name: End-to-end stack
        run: bash scripts/e2e.sh
```
