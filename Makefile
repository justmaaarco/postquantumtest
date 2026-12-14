VERSION ?= 0.3.0
DIST_DIR ?= dist
LDFLAGS := -s -w -X main.toolVersion=$(VERSION)

.PHONY: test vet fmt-check vuln build build-all clean

vet:
	go vet ./...

fmt-check:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run: gofmt -w ." && exit 1)

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

test:
	go test -race -v ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o postquantumtestio ./cmd/postquantumtestio

build-all: clean
	@mkdir -p $(DIST_DIR)
	@for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
		os=$${target%/*}; \
		arch=$${target#*/}; \
		ext=""; \
		if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		stage="$(DIST_DIR)/stage_$${os}_$${arch}"; \
		mkdir -p "$$stage"; \
		echo "Building postquantumtestio $(VERSION) for $$os/$$arch..."; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o "$$stage/postquantumtestio$$ext" ./cmd/postquantumtestio; \
		cp LICENSE README.md "$$stage/"; \
		base="postquantumtestio_$(VERSION)_$${os}_$${arch}"; \
		if [ "$$os" = "windows" ]; then \
			(cd "$$stage" && zip -q "../$$base.zip" "postquantumtestio$$ext" LICENSE README.md); \
		else \
			tar -czf "$(DIST_DIR)/$$base.tar.gz" -C "$$stage" postquantumtestio LICENSE README.md; \
		fi; \
		rm -rf "$$stage"; \
	done
	@(cd $(DIST_DIR) && (sha256sum *.tar.gz *.zip 2>/dev/null || shasum -a 256 *.tar.gz *.zip) > checksums.txt)
	@ls -lh $(DIST_DIR)

clean:
	rm -rf $(DIST_DIR) postquantumtestio postquantumtestio.exe
