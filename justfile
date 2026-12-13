default: check

unit:
    cargo test --locked --manifest-path filter/Cargo.toml
    python3 -B -m unittest discover -s scripts -p 'test_geth_fixture.py'

build:
    cargo build --locked --manifest-path filter/Cargo.toml --target wasm32-wasip1 --release

check: unit build
    cargo fmt --manifest-path filter/Cargo.toml --check
    docker compose config --quiet

test: check
    python3 scripts/run-smoke.py

geth-conformance:
    python3 -B scripts/run-geth-conformance.py --preflight
    CARGO_NET_OFFLINE=true just build
    python3 -B scripts/run-geth-conformance.py
