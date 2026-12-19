# syntax=docker/dockerfile:1
# Build with gateway/ as the context.
FROM rust:1-bookworm@sha256:9181b56c2a21ab1d5e73cffe04fc762426d30aa7fac3c91141dd033f49a7fc8b AS build
ARG TARGETARCH
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
# Cargo discovers targets for every workspace member, but only builds the API.
COPY core/Cargo.toml core/
COPY mailgw/Cargo.toml mailgw/
COPY api/Cargo.toml api/
RUN mkdir -p core/src mailgw/src api/src \
    && touch core/src/lib.rs \
    && printf 'fn main() {}\n' > mailgw/src/main.rs \
    && printf 'fn main() {}\n' > api/src/main.rs
RUN --mount=type=cache,id=nightmail-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=nightmail-api-target-${TARGETARCH},target=/src/target \
    cargo build --release --locked --package nightmail-api --bin nightmail-api
COPY api/src api/src
COPY api/fixtures/send api/fixtures/send
COPY api/fixtures/hosted api/fixtures/hosted
RUN --mount=type=cache,id=nightmail-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=nightmail-api-target-${TARGETARCH},target=/src/target \
    rm -rf target/release/nightmail-api target/release/deps/nightmail_api* target/release/.fingerprint/nightmail-api-* \
    && touch api/src/main.rs \
    && cargo build --release --locked --package nightmail-api --bin nightmail-api \
    && mkdir -p /out \
    && cp target/release/nightmail-api /out/nightmail-api \
    && strip /out/nightmail-api

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /out/nightmail-api /nightmail-api
USER 65532:65532
ENTRYPOINT ["/nightmail-api"]
