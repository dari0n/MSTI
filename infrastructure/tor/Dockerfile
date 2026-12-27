FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends tor ca-certificates \
    && install -d -m 0700 -o debian-tor -g debian-tor /var/lib/tor \
    && rm -rf /var/lib/apt/lists/*
USER debian-tor
ENTRYPOINT ["tor","--ClientOnly","1","--SocksPort","0.0.0.0:9050","--SafeSocks","1","--DataDirectory","/var/lib/tor","--Log","notice stdout"]
