default: check

unit:
    cargo test --locked --manifest-path filter/Cargo.toml

build:
    cargo build --locked --manifest-path filter/Cargo.toml --target wasm32-wasip1 --release

check: unit build
    cargo fmt --manifest-path filter/Cargo.toml --check
    docker compose config --quiet

test: check
    python3 scripts/run-smoke.py
