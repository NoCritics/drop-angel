# syntax=docker/dockerfile:1.7
# Multi-stage Linux x86_64 release image for `drop-angel` (optimized for AWS us-east-1 --turbo deployment)
# Build from repo root (requires BuildKit, default in Docker >= 23):
#   docker build -t drop-angel:latest .
# Run interactively (--init ensures clean Ctrl-C handling; volume persists your saved public setup):
#   docker run --rm -it --init -v drop-angel-data:/home/dropangel drop-angel:latest

FROM rust:1.85-bookworm AS builder

WORKDIR /src

# Copy embedded config + frozen compiled contracts + mandatory lockfile for reproducible builds
COPY config/networks.toml ./config/networks.toml
COPY contracts/out/SafeWrapper.json ./contracts/out/SafeWrapper.json
COPY contracts/out/DropAngelDelegate.json ./contracts/out/DropAngelDelegate.json
COPY cli/Cargo.toml cli/Cargo.lock ./cli/
COPY cli/src ./cli/src

WORKDIR /src/cli
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/cli/target \
    cargo build --release --locked \
    && strip /src/cli/target/release/drop-angel -o /drop-angel

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 dropangel

COPY --from=builder /drop-angel /usr/local/bin/drop-angel

USER dropangel
WORKDIR /home/dropangel

ENTRYPOINT ["drop-angel"]
