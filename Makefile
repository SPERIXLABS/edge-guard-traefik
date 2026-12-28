.PHONY: test race vet fmt fmt-check sync-rules smoke-up smoke-down

EDGE_GUARD_CTL ?= ../edge-guard/bin/edge-guard-ctl

test:
	go test -v -count=1 ./...

race:
	go test -v -race -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

fmt-check:
	test -z "$$(gofmt -l .)"

sync-rules:
	python3 $(EDGE_GUARD_CTL) compile --traefik-out .
	gofmt -w rules_gen.go

smoke-up:
	docker compose -f examples/docker-compose.yml up -d

smoke-down:
	docker compose -f examples/docker-compose.yml down -v
