# Multi-arch image for selfchat-server (x86-64 and ARM64).
# Build from the repo root: docker build -f deploy/Dockerfile .

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p selfchat-server --locked

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --home /var/lib/selfchat --create-home selfchat
COPY --from=build /src/target/release/selfchat-server /usr/local/bin/selfchat-server
# From phase 2 the image also carries the web client bundle released by the
# client repo, at a pinned version, under /usr/share/selfchat/web.
USER selfchat
ENV SELFCHAT_DATA_DIR=/var/lib/selfchat
VOLUME /var/lib/selfchat
EXPOSE 7480
ENTRYPOINT ["selfchat-server"]
CMD ["run"]
