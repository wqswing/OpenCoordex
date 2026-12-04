# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Build stage
# ---------------------------------------------------------------------------
# Pinned to the crate's MSRV (`rust-version = "1.92"`). The official `rust`
# image is published for linux/amd64 and linux/arm64, so this one file builds
# both architectures (docker buildx --platform linux/arm64 ...).
FROM rust:1.92-bookworm AS builder

WORKDIR /src

# Dependency layer: resolve and fetch before the sources are copied, so edits
# to src/ do not re-download the registry.
#
# `crates/spec/Cargo.lock` is listed in .gitignore, so a clean checkout has no
# lock file; `cargo fetch` generates one inside the image. Copying a lock file
# that may not exist would make the build fail on a fresh clone.
COPY crates/spec/Cargo.toml ./crates/spec/
RUN cargo fetch --manifest-path crates/spec/Cargo.toml

COPY crates/spec ./crates/spec

# `crates/spec` is self-contained by design: the `demo` subcommand embeds
# `testdata/vendor-onboarding.yaml` with `include_str!`, and that path lives
# inside the crate. Nothing under docs/ is a compile input, so the image does
# not copy it. If an include ever starts reaching outside this directory, the
# build fails here rather than at runtime — which is the behaviour we want.
RUN cargo build --release --manifest-path crates/spec/Cargo.toml --bin ocx-spec \
    && strip crates/spec/target/release/ocx-spec

# ---------------------------------------------------------------------------
# Runtime stage
# ---------------------------------------------------------------------------
# distroless/cc carries glibc and libgcc (everything a Rust binary linked
# against bookworm needs) and nothing else: no shell, no package manager, and
# it defaults to a non-root user. `cc-debian12` is Debian 12, matching the
# builder's glibc.
FROM gcr.io/distroless/cc-debian12:nonroot

# Override at build time to match the release: --build-arg VERSION=0.3.0
ARG VERSION=0.3.0

LABEL org.opencontainers.image.title="ocx-spec" \
      org.opencontainers.image.description="opencoordex/v1 workflow checker, planner, mock runner and audit toolchain" \
      org.opencontainers.image.source="https://github.com/wqswing/OpenCoordex" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"

COPY --from=builder --chown=65532:65532 /src/crates/spec/target/release/ocx-spec /usr/local/bin/ocx-spec

# Apache-2.0 redistribution requires the licence and NOTICE to travel with the
# binary; /licenses mirrors where distroless images usually keep them.
COPY --chown=65532:65532 LICENSE NOTICE LICENSING.md /licenses/

# 65532 is distroless's `nonroot` user. Spelled out so the guarantee does not
# silently depend on the base tag being the `nonroot` variant.
USER 65532:65532

# Mount evidence bundles here; the binary itself never writes outside the
# paths it is given on the command line.
WORKDIR /work

ENTRYPOINT ["/usr/local/bin/ocx-spec"]
CMD ["--help"]
