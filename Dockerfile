FROM rust:1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS build
RUN apk add --no-cache musl-dev openssl-dev openssl-libs-static pkgconf
ENV OPENSSL_STATIC=1
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
COPY docs/ docs/
COPY web/ web/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target,sharing=locked \
    cargo clean --release -p trassir_mcp --locked && \
    cargo build --release --locked && cp target/release/trassir_mcp /usr/local/bin/trassir_mcp

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS app
RUN --mount=type=bind,source=docker/identities.sh,target=/tmp/identities.sh sh /tmp/identities.sh
COPY --from=build /usr/local/bin/trassir_mcp /usr/local/bin/trassir_mcp
USER trassir_mcp
ENTRYPOINT ["/usr/local/bin/trassir_mcp"]
CMD ["--socket-dir", "/var/run/postgresql"]

FROM postgres:16-alpine@sha256:0cefaabd882e42bcb2a2f3dc56d3ce4770560ba62fd7f197f1a2e008fd5731ab AS database
RUN --mount=type=bind,source=docker/identities.sh,target=/tmp/identities.sh sh /tmp/identities.sh
COPY migrations/ /opt/trassir/migrations/
COPY docker/pg_hba.conf docker/bootstrap.sql /opt/trassir/
COPY --chmod=755 docker/pg-start.sh /usr/local/bin/trassir-pg-start
ENTRYPOINT ["/usr/local/bin/trassir-pg-start"]
CMD []
