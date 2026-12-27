VERSION ?= dev
LDFLAGS := -s -w -X github.com/pantech-dynamics/pantech-tunnel/internal/version.Version=$(VERSION)

.PHONY: build test race vet fmt fmt-check vuln cross notices check

build: ## Build both programs for this machine
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o pantech-tunnel ./cmd/pantech-tunnel
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o pantech-tunnel-edge ./cmd/pantech-tunnel-edge

test: ## Unit and end-to-end tests
	go test ./...

race: ## Tests with the race detector
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vuln: ## Known vulnerabilities in the code paths used
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

cross: ## Build every released target
	@for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
		echo "pantech-tunnel $$t"; GOOS=$${t%/*} GOARCH=$${t#*/} CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/pantech-tunnel || exit 1; \
	done
	@for a in amd64 arm64; do \
		echo "pantech-tunnel-edge linux/$$a"; GOOS=linux GOARCH=$$a CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/pantech-tunnel-edge || exit 1; \
	done

notices: ## Regenerate THIRD_PARTY_NOTICES
	./scripts/third-party-notices.sh > THIRD_PARTY_NOTICES

check: fmt-check vet race cross ## What CI runs
