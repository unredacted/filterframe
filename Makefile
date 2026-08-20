CARGO ?= cargo
TARGETS := aarch64-unknown-linux-musl x86_64-unknown-linux-musl aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu

.PHONY: help build release release-all test lint fmt clean

help:
	@echo "filterframe — make targets"
	@echo ""
	@echo "  build        debug build of the whole workspace"
	@echo "  release      release build for the host"
	@echo "  release-all  release build for every cross target"
	@echo "  test         cargo test --workspace"
	@echo "  lint         fmt --check, then clippy with warnings denied"
	@echo "  fmt          rewrite sources with rustfmt"
	@echo "  clean        remove target/"

build:
	$(CARGO) build --workspace

release:
	$(CARGO) build --workspace --release

release-all:
	@for t in $(TARGETS); do \
		echo "==> $$t"; \
		cross build --workspace --release --target $$t || exit 1; \
	done

test:
	$(CARGO) test --workspace

lint:
	$(CARGO) fmt --all --check
	$(CARGO) clippy --workspace --all-targets --all-features -- -D warnings

fmt:
	$(CARGO) fmt --all

clean:
	$(CARGO) clean
