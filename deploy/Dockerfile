# Multi-arch image for selfchat-server (x86-64 and ARM64).
# Build from the repo root: docker build -f deploy/Dockerfile .

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p selfchat-server --locked

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libcap2-bin \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --home /var/lib/selfchat --create-home selfchat  && install -d -m 0700 -o selfchat -g selfchat /etc/selfchat /var/lib/selfchat-backups
COPY --from=build /src/target/release/selfchat-server /usr/local/bin/selfchat-server
# The built-in relay listens on ports 80 and 443, which a user other than
# root may only open with this capability.
RUN setcap cap_net_bind_service=+ep /usr/local/bin/selfchat-server
# From Phase 5 (Spaces) the image also carries the web client bundle released by the
# client repo, at a pinned version, under /usr/share/selfchat/web.
USER selfchat
ENV SELFCHAT_DATA_DIR=/var/lib/selfchat
# The storage key is made in /etc/selfchat on first start: keep it on its
# own volume (or pass SELFCHAT_STORAGE_KEY), never inside the data volume.
VOLUME /var/lib/selfchat
VOLUME /etc/selfchat
# Scheduled backups, daily by default. Point [[backup.to]] elsewhere in
# the config file to keep them off this machine.
VOLUME /var/lib/selfchat-backups
EXPOSE 7480
ENTRYPOINT ["selfchat-server"]
CMD ["run"]
