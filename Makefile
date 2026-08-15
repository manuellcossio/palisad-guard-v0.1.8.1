.PHONY: install build release dev test e2e loadtest agent clean example lint fmt

CARGO ?= cargo
POLICY ?= $(CURDIR)/policies/default/agent-security.yaml

install:
	@command -v rustc >/dev/null 2>&1 || { echo "Install Rust: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"; exit 1; }
	$(CARGO) fetch
	@python3 -m pip install -e packages/sdk-python >/dev/null 2>&1 || true

build:
	$(CARGO) build --workspace

release:
	$(CARGO) build --workspace --release

fmt:
	$(CARGO) fmt --all

lint:
	$(CARGO) clippy --workspace --all-targets -- -D warnings

dev: build
	@mkdir -p data
	@echo "Starting Palisad Guard (Rust)..."
	@echo "  API:   http://localhost:8080"
	@echo "  Mesh:  http://localhost:8081"
	@echo "  Agent: http://localhost:9090"
	@trap 'kill 0' EXIT; \
		PALISAD_DATA_DIR="$(CURDIR)/data" PALISAD_API_PORT=8080 $(CARGO) run -q -p palisad-api & \
		PALISAD_DATA_DIR="$(CURDIR)/data" PALISAD_MESH_PORT=8081 $(CARGO) run -q -p palisad-mesh & \
		sleep 1 && \
		PALISAD_DATA_DIR="$(CURDIR)/data" PALISAD_POLICY="$(POLICY)" PALISAD_MESH_URL=http://127.0.0.1:8081 PALISAD_AGENT_PORT=9090 \
			$(CARGO) run -q -p palisad-agent & \
		wait

test:
	$(CARGO) test --workspace

e2e: build
	bash scripts/e2e.sh

loadtest:
	python3 scripts/load_test.py

agent:
	PALISAD_POLICY="$(POLICY)" $(CARGO) run -p palisad-agent

clean:
	$(CARGO) clean
	rm -rf bin/

example:
	cd examples/python-agent && pip install -e ../../packages/sdk-python && python main.py
