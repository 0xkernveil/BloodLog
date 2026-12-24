BLOOD_VERSION := 0.0.22
BLOOD ?= $(if $(wildcard .local/toolchain/blood),.local/toolchain/blood,blood)
PYTHON ?= python3
TEST_PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,$(PYTHON))
BLOODDB ?= ../blooddb/build/blooddb
.PHONY: all verify-mcp bootstrap formats parquet evtx verify-evtx vrl verify-vrl verify-blooddb verify-embed bench-deps test integration check verify bench clean
# The Blood commands share one project store. Serialise even under make -j.
.NOTPARALLEL:

all: build/bloodlog

bootstrap:
	./scripts/bootstrap.sh $(BLOOD_VERSION)

build/bloodlog: scripts/bootstrap.sh workspace.blood package.blood package.lock vrl/loader.c evtx/loader.c $(wildcard src/*.blood)
	mkdir -p build
	$(BLOOD) build bloodlog.main -o $@

test:
	$(BLOOD) test

integration: build/bloodlog
	$(TEST_PYTHON) tests/test_cli.py

check:
	$(BLOOD) check
	$(BLOOD) lint

verify: test check integration verify-mcp

verify-mcp: build/bloodlog
	$(PYTHON) -m unittest tests/test_mcp.py

vrl: build/bloodlog build/libbloodlog_vrl

build/libbloodlog_vrl: vrl/Cargo.toml vrl/Cargo.lock $(wildcard vrl/src/*.rs) scripts/cargo.sh
	./scripts/cargo.sh build --release --locked
	@case "$$(uname -s)" in Darwin) ext=dylib ;; Linux) ext=so ;; *) exit 1 ;; esac; \
	    cp "build/vrl-target/release/libbloodlog_vrl.$$ext" "$@.tmp" && mv -f "$@.tmp" "$@"

verify-vrl: vrl
	./scripts/cargo.sh test --release --locked
	$(TEST_PYTHON) tests/test_vrl.py

evtx: build/bloodlog build/libbloodlog_evtx

build/libbloodlog_evtx: evtx/Cargo.toml evtx/Cargo.lock $(wildcard evtx/src/*.rs) scripts/cargo.sh
	BLOODLOG_CRATE=evtx ./scripts/cargo.sh build --release --locked
	@case "$$(uname -s)" in Darwin) ext=dylib ;; Linux) ext=so ;; *) exit 1 ;; esac; \
	    cp "build/evtx-target/release/libbloodlog_evtx.$$ext" "$@.tmp" && mv -f "$@.tmp" "$@"

verify-evtx: evtx
	BLOODLOG_CRATE=evtx ./scripts/cargo.sh test --release --locked
	$(TEST_PYTHON) tests/test_evtx.py

verify-blooddb: vrl
	$(TEST_PYTHON) bench/blooddb_diff.py --blooddb "$(BLOODDB)" --vrl

verify-embed: vrl
	$(BLOOD) build embed.main -o build/embed
	./build/embed
	./build/embed "$(CURDIR)"

clean:
	rm -f build/bloodlog build/libbloodlog_vrl build/libbloodlog_evtx build/embed

.venv/bin/python:
	$(PYTHON) -m venv .venv

formats: evtx parquet

parquet: .venv/bin/python
	.venv/bin/python -m pip install --only-binary=:all: -r requirements-formats.txt

bench-deps: .venv/bin/python
	.venv/bin/python -m pip install --only-binary=:all: -r requirements-bench.txt

bench: build/bloodlog
	$(TEST_PYTHON) bench/compare.py --rows 1000000 --runs 5
	$(TEST_PYTHON) bench/compare.py --rows 1000000 --runs 5 --workload group
