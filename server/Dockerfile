# Build from the root of the repository:
#   docker build -f server/Dockerfile -t vault-server .

FROM rust:1.99-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY core core
COPY key-server key-server
COPY server server
COPY cli cli
RUN cargo build --release --locked --package vault-server --package vault-key-server \
    && mkdir -p /out/data /out/backups \
    && cp target/release/vault-server target/release/vault-key-server /out/

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/vault-server /out/vault-key-server /usr/local/bin/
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
