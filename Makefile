CARGO ?= cargo
CONFIG ?= examples/Gungnirfile.local
PID ?= ./gungnir.pid
BIN := ./target/release/gungnir

.PHONY: all build test lint validate fmt run reload bench clean

all: lint test build

build:
	$(CARGO) build --release

test:
	$(CARGO) test --all-targets

lint:
	$(CARGO) fmt --all --check
	$(CARGO) clippy --all-targets --all-features -- -D warnings

fmt:
	$(CARGO) fmt --all

validate:
	$(CARGO) run --quiet -- validate -c $(CONFIG)

run: build
	$(BIN) run -c $(CONFIG) --pid $(PID)

reload:
	$(BIN) reload --pid $(PID)

bench:
	./bench/run_bench.sh

clean:
	$(CARGO) clean
