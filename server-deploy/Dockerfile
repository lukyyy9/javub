# Lightweight container for the Jam Kyber Room Code Rendezvous & UDP Relay server.
# Build from the `jam-kyber/` directory:
#   docker build -f server-deploy/Dockerfile -t jam-kyber-server .
# Run:
#   docker run -p 4444:4444/udp jam-kyber-server

FROM rust:1-bookworm AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libasound2-dev clang libclang-dev && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --bin jam-kyber-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/jam-kyber-server /usr/local/bin/jam-kyber-server
ENV PORT=4444
EXPOSE 4444/udp
ENTRYPOINT ["/usr/local/bin/jam-kyber-server"]
