# The sandbox's base image: OpenCode's server and the tools it runs. The
# version is pinned with npm's integrity hash; the launcher adds the proxy's
# CA on top (internal/launch).
FROM debian:bookworm-slim AS fetch
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl openssl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /fetch
RUN set -e; \
    case "$TARGETARCH" in \
      amd64|"") pkg=cli-linux-x64; sum='wk/DPHxr4maiW+FmQp8ztoXlo/vC5qsmEIHsLNaNLZL2iaIYfhyqFRe6CRsCVxy+ib0sfK07X2IepFw7ZSKqNQ==' ;; \
      arm64) pkg=cli-linux-arm64; sum='AgxoB3IxewSilPpWjU6GrdyJ/dSBnjncpHoZRK7Kul96bgVSEUKuPwC8nUYjTTXgLHqM+tqImwMLOlwCulzSxw==' ;; \
      *) echo "unsupported arch $TARGETARCH"; exit 1 ;; \
    esac; \
    curl -fsSL --http1.1 --retry 5 --retry-all-errors -o p.tgz "https://registry.npmjs.org/@opencode/$pkg/-/$pkg-2.2.7.tgz"; \
    [ "$(openssl dgst -sha512 -binary p.tgz | base64 -w0)" = "$sum" ] || { echo "integrity mismatch"; exit 1; }; \
    tar xzf p.tgz; ls -R package | head -20

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git ripgrep \
    && rm -rf /var/lib/apt/lists/*
COPY --from=fetch /fetch/package/ /opt/opencode/
RUN set -e; b=$(find /opt/opencode -type f -name opencode | head -1); chmod 755 "$b"; ln -s "$b" /usr/local/bin/opencode; opencode --version
WORKDIR /workspace
