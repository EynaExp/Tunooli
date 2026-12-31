.PHONY: build release test fmt lint clean

build:
	cargo build --workspace

release:
	cargo build --workspace --release

test:
	cargo test --workspace

fmt:
	cargo fmt --all

lint:
	cargo clippy --workspace --all-targets -- -D warnings
	cargo fmt --all -- --check

clean:
	cargo clean
