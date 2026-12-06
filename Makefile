GO ?= go
PNPM ?= pnpm
WEB_DIR := web
GO_FILES := $(shell find cmd internal -type f -name '*.go')

.PHONY: all build build-go build-web fmt fmt-go fmt-web lint lint-go lint-web test test-go test-web verify clean dev-daemon dev-web

all: verify build

build: build-go build-web

build-go:
	mkdir -p bin
	$(GO) build -o bin/nginx-guard ./cmd/nginx-guard
	$(GO) build -o bin/nginx-guardd ./cmd/nginx-guardd
	$(GO) build -o bin/nginx-guard-web ./cmd/nginx-guard-web

build-web:
	$(PNPM) --dir $(WEB_DIR) build

fmt: fmt-go fmt-web

fmt-go:
	gofmt -w $(GO_FILES)

fmt-web:
	$(PNPM) --dir $(WEB_DIR) format

lint: lint-go lint-web

lint-go:
	$(GO) vet ./...

lint-web:
	$(PNPM) --dir $(WEB_DIR) lint

test: test-go test-web

test-go:
	$(GO) test ./...

test-web:
	$(PNPM) --dir $(WEB_DIR) test

verify: lint test

clean:
	rm -rf bin $(WEB_DIR)/dist $(WEB_DIR)/coverage

dev-daemon:
	$(GO) run ./cmd/nginx-guardd --config ./configs/config.example.yaml

dev-web:
	$(PNPM) --dir $(WEB_DIR) dev