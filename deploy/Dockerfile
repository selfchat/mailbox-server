# syntax=docker/dockerfile:1
# Multi-arch image for selfchat-server (x86-64 and ARM64).
# Build from the repo root: docker build --ssh default -f deploy/Dockerfile .
# selfchat-proto and selfchat-gifs come from selfchat/proto and
# selfchat/gif-relay, private for now, so the build borrows your SSH
# agent (--ssh default) to fetch them. Nothing of the key
# stays in the image.

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
ENV CARGO_NET_GIT_FETCH_WITH_CLI=true
# GitHub's published SSH host key, and https rewritten to SSH for both.
RUN mkdir -p -m 0700 /root/.ssh  && echo 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' > /root/.ssh/known_hosts  && git config --global url."git@github.com:selfchat/proto".insteadOf "https://github.com/selfchat/proto"  && git config --global url."git@github.com:selfchat/gif-relay".insteadOf "https://github.com/selfchat/gif-relay"
RUN --mount=type=ssh cargo build --release -p selfchat-server --locked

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
