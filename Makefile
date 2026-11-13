VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: test build e2e clean

test:
	go vet ./...
	go test ./...
	bash test/install_test.sh

build:
	mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/awg-panel-linux-amd64 ./cmd/awg-panel
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/awg-panel-linux-arm64 ./cmd/awg-panel
	cp scripts/install.sh dist/

e2e:
	bash test/e2e.sh go-fork
	bash test/e2e.sh go

clean:
	rm -rf dist
