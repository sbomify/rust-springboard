# rusty-springboard container image.
#
# Built by .github/workflows/image.yml (the image) and release.yml (the `binary` stage, for the
# release tarballs); both base images are pinned by digest. Reproducible: built with BuildKit,
# SOURCE_DATE_EPOCH set to the commit time and `rewrite-timestamp=true`, the same commit gives the
# same image digest and the same binary, and image.yml checks that by building twice. The runtime is
# distroless cc (glibc, libstdc++ for DuckDB, CA certificates, tzdata; no shell), run as the
# non-root user 65532. State lives in the /data volume: springboard.duckdb and sboms/.
#
#   docker run -d -p 8000:8000 -v springboard:/data \
#     -e SPRINGBOARD_SERVER_ROOT_URL=https://tea.example.com ghcr.io/sbomify/rusty-springboard:VERSION

# Rust 1.89 (the MSRV) on Debian 12, the same glibc as the runtime image.
ARG BUILD_IMAGE=rust:1.89-bookworm@sha256:948f9b08a66e7fe01b03a98ef1c7568292e07ec2e4fe90d88c07bb14563c84ff
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

FROM ${BUILD_IMAGE} AS build
# The commit time: no timestamp of the build itself ends up in the binary or the image.
ARG SOURCE_DATE_EPOCH=0
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    CARGO_INCREMENTAL=0 \
    CARGO_TERM_COLOR=never
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY assets assets
COPY schemas schemas
# DuckDB is C++ compiled from source: this is the slow step.
RUN cargo build --release --locked \
    && strip target/release/rusty-springboard \
    && install -d -o 65532 -g 65532 -m 0750 /data

# The binary alone, for the release tarballs: `docker buildx build --target binary --output type=local,...`.
FROM scratch AS binary
COPY --from=build /src/target/release/rusty-springboard /rusty-springboard

FROM ${RUNTIME_IMAGE}
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="rusty-springboard" \
      org.opencontainers.image.description="Transparency Exchange API (TEA) server for the SBOMs Spring Boot embeds in its jars" \
      org.opencontainers.image.source="https://github.com/sbomify/rusty-springboard" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /src/target/release/rusty-springboard /usr/local/bin/rusty-springboard
# Owned by the runtime user, so a new named volume mounted here is writable.
COPY --from=build --chown=65532:65532 /data /data
ENV SPRINGBOARD_DATABASE_PATH=/data/springboard.duckdb \
    SPRINGBOARD_SBOM_DIR=/data/sboms \
    SPRINGBOARD_BIND=0.0.0.0:8000 \
    SPRINGBOARD_ADMIN_BIND=127.0.0.1:8001 \
    SPRINGBOARD_OSV_SCANNER_PATH=
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8000
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=6s --start-period=20s CMD ["/usr/local/bin/rusty-springboard", "health"]
ENTRYPOINT ["/usr/local/bin/rusty-springboard"]
CMD ["serve"]
