.PHONY: all build test vet bench demo clean

GO ?= go

all: vet test build

build:
	$(GO) build -o bin/sealstore ./cmd/sealstore
	$(GO) build -o bin/sealstore-cli ./cmd/sealstore-cli

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

# Timings, wire sizes, then the in-process end-to-end payment.
bench:
	$(GO) test ./internal/tx -bench . -benchtime 200x -run '^$$' -benchmem
	$(GO) test ./internal/tx -run TestWireSizes -v
	$(GO) run ./cmd/sealstore-demo

# The 30-second version: one wallet pays another through the real ABCI path.
demo:
	$(GO) run ./cmd/sealstore-demo

clean:
	rm -rf bin
