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

# Сборка статических бинарников для роутеров Keenetic (Entware):
# - mipsle (KN-1010, KN-1810, KN-1910, KN-1710, Speedster, Viva, Giga, Ultra на MT7621/MT7628)
# - mips   (модели на big-endian MIPS, например AR9344/QCA9558)
# - arm64  (KN-1811 Hopper, KN-1012, KN-2710 Peak, Titan и др. ARM64 модели)
# - armv7  (32-битные ARMv7 модели)
build-keenetic:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-mipsle $(PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=mips GOMIPS=softfloat go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-mips $(PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 $(PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-armv7 $(PKG)

clean:
	rm -rf dist
