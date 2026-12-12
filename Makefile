# Packages and releases are built by .github/workflows/build.yaml: push a
# v<version> tag matching Cargo.toml to publish one.

all: build
.PHONY: all

build:
	@cargo build --all-targets --target x86_64-unknown-linux-musl
.PHONY: build

release:
	@cargo build --release --all-targets --target x86_64-unknown-linux-musl
.PHONY: release

test:
	@RUST_BACKTRACE=1 cargo test --target x86_64-unknown-linux-musl
.PHONY: test

check:
	@cargo check --all-targets --target x86_64-unknown-linux-musl
.PHONY: check

doc:
	@cargo doc --workspace
.PHONY: doc

clean:
	@rm -rf *.log pkg
.PHONY: clean

cleanall: clean
	@cargo clean
.PHONY: cleanall

completion: release
	@mkdir -p target/x86_64-unknown-linux-musl/release/completion
	@./target/x86_64-unknown-linux-musl/release/rbw gen-completions bash > target/x86_64-unknown-linux-musl/release/completion/bash
	@./target/x86_64-unknown-linux-musl/release/rbw gen-completions zsh > target/x86_64-unknown-linux-musl/release/completion/zsh
	@./target/x86_64-unknown-linux-musl/release/rbw gen-completions fish > target/x86_64-unknown-linux-musl/release/completion/fish
.PHONY: completion
