# Build from the root of the repository:
#   docker build -f server/Dockerfile -t vault-server .

FROM rust:1.99-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY core core
COPY key-server key-server
COPY relay relay
COPY server server
COPY cli cli
RUN cargo build --release --locked --package vault-server --package vault-key-server \
        --package vault-relay \
    && mkdir -p /out/data /out/backups \
    && cp target/release/vault-server target/release/vault-key-server \
        target/release/vault-relay /out/

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /out/vault-server /out/vault-key-server /out/vault-relay /usr/local/bin/
COPY --from=build --chown=nonroot:nonroot /out/data /data
COPY --from=build --chown=nonroot:nonroot /out/backups /backups
ENV VAULT_DATA=/data \
    VAULT_BACKUP_DIR=/backups \
    VAULT_LISTEN=0.0.0.0:8080
VOLUME ["/data", "/backups"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD ["vault-server", "health"]
ENTRYPOINT ["vault-server"]
CMD ["serve"]
