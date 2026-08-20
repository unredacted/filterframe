CARGO ?= cargo
TARGETS := aarch64-unknown-linux-musl x86_64-unknown-linux-musl aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu

.PHONY: help build release release-all test lint fmt clean deb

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
	@echo "  deb          build a .deb for the host architecture"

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

# cargo-deb reads [package.metadata.deb] in crates/cli/Cargo.toml. The
# binary must already exist, hence the release dependency and --no-build:
# letting cargo-deb drive the build would bypass the workspace profile.
#
# SOURCE_DATE_EPOCH comes from the HEAD commit so that building the same
# tree twice produces byte-identical packages.
deb: release
	SOURCE_DATE_EPOCH=$$(git log -1 --pretty=%ct HEAD) \
		cargo deb -p filterframe-cli --no-build --no-strip
