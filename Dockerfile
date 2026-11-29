FROM rust:1.99-slim-bookworm AS builder

WORKDIR /src

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs && cargo build --release

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /src/target/release/homelab-sre /usr/local/bin/homelab-sre

EXPOSE 8080
USER 1000:1000

ENTRYPOINT ["/usr/local/bin/homelab-sre"]
