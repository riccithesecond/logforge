# Unix-ish convenience targets. On Windows use scripts/*.ps1.
.PHONY: ui build test dev-api

ui:
	cd web && npm ci && npm run build

build: ui
	go build -trimpath -tags embedui -o bin/logforge ./cmd/logforge

test:
	go vet ./...
	go test ./...
	cd web && npm run typecheck && npm test && npm audit

dev-api:
	LOGFORGE_ALLOWED_ORIGINS=http://localhost:5173,http://127.0.0.1:5173 go run ./cmd/logforge
