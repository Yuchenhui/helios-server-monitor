GO ?= go
BIN ?= bin

.PHONY: build test vet fmt check clean agent server web

build: agent server

agent:
	$(GO) build -trimpath -o $(BIN)/helios-agent ./cmd/agent

server:
	$(GO) build -trimpath -o $(BIN)/helios-server ./cmd/server

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

check: vet test

web:
	npm --prefix web ci
	npm --prefix web run build

clean:
	rm -rf $(BIN)
