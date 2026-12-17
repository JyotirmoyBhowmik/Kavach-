BINARY_NAME := kavach-agent
BIN_DIR := bin
VERSION := $(shell awk -F'"' '/AgentVersion[[:space:]]*=/{print $$2}' internal/protocol/types.go)
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "dev")
BUILD_DATE := $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS := -s -w -X main.buildCommit=$(COMMIT) -X main.buildDate=$(BUILD_DATE)

.PHONY: all build-static test test-race vet test-integration verify-static clean install

all: build-static

build-static:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY_NAME) ./cmd/kavach-agent

verify-static: build-static
	@echo "Checking binary ELF linkage and CLI flags..."
	@file $(BIN_DIR)/$(BINARY_NAME)
	@(ldd $(BIN_DIR)/$(BINARY_NAME) 2>&1 || true) | grep -E "not a dynamic executable|statically linked"
	./$(BIN_DIR)/$(BINARY_NAME) --version

vet:
	go vet ./...

test:
	go test -v ./...

test-race:
	go test -race -v ./...

test-integration:
	KAVACH_INTEGRATION_API_URL=$${KAVACH_INTEGRATION_API_URL:-http://localhost:8000} \
	go test -tags=integration -v ./tests/integration/...

install: build-static
	install -d -m 0750 /etc/kavach-agent
	install -d -m 0700 /var/lib/kavach-agent /var/lib/kavach-agent/spool
	install -m 0755 $(BIN_DIR)/$(BINARY_NAME) /usr/local/bin/$(BINARY_NAME)
	@if [ ! -f /etc/kavach-agent/agent.conf ]; then \
		install -m 0600 packaging/agent.conf.example /etc/kavach-agent/agent.conf; \
	fi
	install -m 0644 packaging/kavach-agent.service /etc/systemd/system/kavach-agent.service

clean:
	rm -rf $(BIN_DIR)
