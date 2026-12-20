# Customer image, published as ghcr.io/datahashi/query-runner.
# WHY: DuckDB's prebuilt shared library needs glibc; it does not run on musl (Alpine).

ARG RUST_VERSION=1.98.1
ARG DUCKDB_VERSION=v1.4.1
ARG DUCKDB_SHA256_AMD64=ce859962fe96ca952d53571964dafa0168644283a76a2c669b3f73120d710edb
ARG DUCKDB_SHA256_ARM64=4aa05a74956b1d57f05a139623943231caeee36286c9f42ff10dc278b6df0b6e

FROM rust:${RUST_VERSION}-slim-bookworm AS rust-build
ARG DUCKDB_VERSION
ARG DUCKDB_SHA256_AMD64
ARG DUCKDB_SHA256_ARM64
ARG TARGETARCH
# WHY: pg_query runs bindgen (libclang) and prost-build (protoc) during cargo build.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl unzip libclang-dev clang protobuf-compiler \
 && rm -rf /var/lib/apt/lists/*
# WHY: link DuckDB's official prebuilt library verified by SHA-256 instead of compiling C++ source.
RUN case "$TARGETARCH" in \
      amd64) arch=amd64; sha256="$DUCKDB_SHA256_AMD64" ;; \
      arm64) arch=arm64; sha256="$DUCKDB_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && mkdir -p /opt/duckdb \
 && curl -fsSL -o /tmp/duckdb.zip \
      "https://github.com/duckdb/duckdb/releases/download/${DUCKDB_VERSION}/libduckdb-linux-${arch}.zip" \
 && echo "${sha256}  /tmp/duckdb.zip" | sha256sum -c - \
 && unzip -q /tmp/duckdb.zip -d /opt/duckdb \
 && rm /tmp/duckdb.zip
ENV DUCKDB_LIB_DIR=/opt/duckdb DUCKDB_INCLUDE_DIR=/opt/duckdb LD_LIBRARY_PATH=/opt/duckdb
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p query-runner --bin query-runner \
 && mkdir -p /out \
 && cp target/release/query-runner /out/query-runner \
 && strip /out/query-runner

FROM golang:1.26-bookworm AS sidecar-build
WORKDIR /src/sidecar
COPY sidecar/go.mod sidecar/go.sum ./
RUN go mod download
COPY sidecar/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/query-runner-sidecar .

FROM debian:bookworm-slim
# WHY: wget backs the compose and smoke healthchecks; libstdc++6 backs libduckdb.so.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates wget libstdc++6 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 65532 runner \
 && useradd --system --uid 65532 --gid runner --no-create-home --shell /usr/sbin/nologin runner \
 && mkdir -p /var/lib/query-runner/files /var/lib/query-runner/state /var/log/query-runner \
 && chown -R runner:runner /var/lib/query-runner /var/log/query-runner
COPY --from=rust-build /opt/duckdb/libduckdb.so /usr/local/lib/libduckdb.so
RUN ldconfig
COPY --from=rust-build /out/query-runner /usr/local/bin/query-runner
COPY --from=sidecar-build /out/query-runner-sidecar /usr/local/bin/query-runner-sidecar
# Note: For duckdb file sources, mount a persistent volume at QUERY_RUNNER_FILES_ROOT
# (e.g. -v /path/to/files:/var/lib/query-runner/files -e QUERY_RUNNER_FILES_ROOT=/var/lib/query-runner/files).
# A mounted volume must be writable by uid 65532.
# WHY: a pause written here survives a restart. Mount a volume to keep it when the container is
# recreated too.
ENV QUERY_RUNNER_STATE_DIR=/var/lib/query-runner/state
# WHY: `docker exec <container> query-runner status` finds the same file the server reads.
ENV QUERY_RUNNER_CONFIG=/etc/query-runner/config.yaml
USER 65532:65532
EXPOSE 8443
HEALTHCHECK --interval=10s --timeout=3s --retries=5 --start-period=5s \
  CMD wget -qO- http://127.0.0.1:8443/healthz >/dev/null || exit 1
ENTRYPOINT ["/usr/local/bin/query-runner"]
CMD ["-config", "/etc/query-runner/config.yaml"]
