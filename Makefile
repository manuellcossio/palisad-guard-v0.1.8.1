.PHONY: install build dev test agent clean example e2e

install:
	npm install
	@if command -v go >/dev/null 2>&1; then cd packages/agent && go mod tidy; fi

build:
	npm run build
	@if command -v go >/dev/null 2>&1; then cd packages/agent && go build -o ../../bin/guard-agent ./cmd/agent; fi

dev:
	@echo "Starting Palisad Guard stack..."
	@echo "  API:   http://localhost:8080"
	@echo "  Mesh:  http://localhost:8081"
	@echo "  Agent: http://localhost:9090"
	@trap 'kill 0' EXIT; \
		GUARD_POLICY_PATH="$(CURDIR)/policies/default/agent-security.yaml" npm run dev -w packages/api & \
		npm run dev -w packages/mesh & \
		sleep 2 && \
		GUARD_POLICY_PATH="$(CURDIR)/policies/default/agent-security.yaml" npm run dev -w packages/agent-node & \
		wait

test:
	npm run test -w packages/core

e2e:
	bash scripts/e2e.sh

agent:
	@if command -v go >/dev/null 2>&1; then \
		cd packages/agent && go run ./cmd/agent; \
	else \
		GUARD_POLICY_PATH="$(CURDIR)/policies/default/agent-security.yaml" npm run dev -w packages/agent-node; \
	fi

clean:
	rm -rf bin/ node_modules/ packages/*/dist packages/*/node_modules

example:
	cd examples/python-agent && pip install -e ../../packages/sdk-python && python main.py
