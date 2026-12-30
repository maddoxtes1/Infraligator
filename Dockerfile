# syntax=docker/dockerfile:1
# Image du dashboard : un binaire statique, l'interface et les autorités de
# certification, rien d'autre (ni shell, ni gestionnaire de paquets).
FROM rust:1.100.1-alpine AS build
WORKDIR /src
COPY rust-toolchain.toml ./
RUN rustup show active-toolchain >/dev/null
RUN cargo install --locked --root /tools wasm-bindgen-cli --version 0.2.131
COPY . .
# Clé publique de publication, compilée dans l'agent : sans elle, il refuse les
# mises à jour à distance.
ARG INFRA_RELEASE_PUBKEY=
RUN PATH="$PATH:/tools/bin" scripts/build-ui.sh \
 && cargo build --locked --release -p infra-dash \
 && if [ -z "$INFRA_RELEASE_PUBKEY" ]; then unset INFRA_RELEASE_PUBKEY; fi \
 && cargo build --locked --release -p infra-agent \
 && install -D target/release/infra-dash /out/usr/local/bin/infra-dash \
 && mkdir -p /out/usr/share/infra-dash /out/etc/ssl/certs /out/data \
 && cp target/release/infra-agent /out/usr/share/infra-dash/infra-agent \
 && cp -R dist/ui /out/usr/share/infra-dash/ui \
 && cp /etc/ssl/certs/ca-certificates.crt /out/etc/ssl/certs/

FROM scratch
COPY --from=build --chown=0:0 /out/usr /usr
COPY --from=build --chown=0:0 /out/etc /etc
COPY --from=build --chown=10001:10001 --chmod=700 /out/data /data
USER 10001:10001
ENV INFRA_DASH_DATA=/data INFRA_DASH_UI=/usr/share/infra-dash/ui INFRA_DASH_LISTEN=0.0.0.0:8140
EXPOSE 8140
ENTRYPOINT ["/usr/local/bin/infra-dash"]
CMD ["run"]
