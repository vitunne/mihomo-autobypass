BINARY := mihomo-autobypass
PKG := ./cmd/mihomo-autobypass
VERSION ?= 0.1.0
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

.PHONY: test vet fmt build build-keenetic clean

fmt:
	gofmt -s -w .

test:
	go test -race ./...

vet:
	go vet ./...

build:
	mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY) $(PKG)

# Build static binaries for Keenetic routers (Entware):
# - mipsle (KN-1010, KN-1810, KN-1910, KN-1710, Speedster, Viva, Giga, Ultra on MT7621/MT7628)
# - mips   (big-endian MIPS models, e.g. AR9344/QCA9558)
# - arm64  (KN-1811 Hopper, KN-1012, KN-2710 Peak, Titan, and other ARM64 models)
# - armv7  (32-bit ARMv7 models)
build-keenetic:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-mipsle $(PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=mips GOMIPS=softfloat go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-mips $(PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 $(PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-armv7 $(PKG)

clean:
	rm -rf dist
