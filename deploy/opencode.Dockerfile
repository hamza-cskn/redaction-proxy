# The sandbox's base image: OpenCode's server, Claude Code for OpenCode's
# Claude Agent provider, Node.js, kubectl and the common build tools the
# agent runs. OpenCode and Claude Code are pinned with npm's integrity hash,
# Node.js and kubectl with their publishers' SHA-256; the launcher adds the proxy's CA on top
# (internal/launch).
FROM debian:bookworm-slim AS fetch
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl openssl xz-utils \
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
RUN set -e; \
    case "$TARGETARCH" in \
      amd64|"") pkg=claude-code-linux-x64; sum='cUAH9W7KrcfM5v7hWjvv1rurvAAgvOe+BVfOlk17sXH3Vqh9V+tVj0WZin6RiJ8MiZ7RpEtVfaVKPcgrY3x6Vw==' ;; \
      arm64) pkg=claude-code-linux-arm64; sum='7Bq+2p46Utor4m4T5f+RLdmTSjP6I/isQYQTGqVDJKAuhDE6dxEBFw/0yzO/PGqcmYRi45mJeN/Ln1XQqHFhcg==' ;; \
    esac; \
    curl -fsSL --http1.1 --retry 5 --retry-all-errors -o c.tgz "https://registry.npmjs.org/@anthropic-ai/$pkg/-/$pkg-2.1.323.tgz"; \
    [ "$(openssl dgst -sha512 -binary c.tgz | base64 -w0)" = "$sum" ] || { echo "integrity mismatch"; exit 1; }; \
    mkdir claude && tar xzf c.tgz -C claude
RUN set -e; \
    case "$TARGETARCH" in \
      amd64|"") arch=x64; sum=4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb ;; \
      arm64) arch=arm64; sum=6e51a2ada00f0011cc266f65d98922b403d7ad88f809ca2aa615a5fe1ce6e86c ;; \
    esac; \
    curl -fsSL --http1.1 --retry 5 --retry-all-errors -o node.tar.xz "https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-$arch.tar.xz"; \
    echo "$sum  node.tar.xz" | sha256sum -c -; \
    mkdir node && tar xJf node.tar.xz -C node --strip-components=1 && rm -rf node/CHANGELOG.md node/README.md node/LICENSE
RUN set -e; \
    case "$TARGETARCH" in \
      amd64|"") arch=amd64; sum=c04487523e7aa7d1493f7808174c899db93d7a9cf57531420cd76b9bd415f8f4 ;; \
      arm64) arch=arm64; sum=fcc16f63186659d9722014b7e02d5fdd2d4e669cb8c0ab66365d7d3b8ba03509 ;; \
    esac; \
    curl -fsSL --http1.1 --retry 5 --retry-all-errors -o kubectl "https://dl.k8s.io/release/v1.37.2/bin/linux/$arch/kubectl"; \
    echo "$sum  kubectl" | sha256sum -c -; chmod 755 kubectl

FROM debian:bookworm-slim
# Git here is for repositories outside the workspace (a clone in /tmp): in
# the workspace, git is the proxy's (internal/gitexec).
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl wget git openssh-client ripgrep \
      build-essential python3 python3-pip python3-venv jq unzip zip xz-utils file less procps \
    && rm -rf /var/lib/apt/lists/*
COPY --from=fetch /fetch/node/ /usr/local/
COPY --from=fetch /fetch/package/ /opt/opencode/
COPY --from=fetch /fetch/claude/package/claude /usr/local/bin/claude
COPY --from=fetch /fetch/kubectl /usr/local/bin/kubectl
RUN set -e; b=$(find /opt/opencode -type f -name opencode | head -1); chmod 755 "$b"; ln -s "$b" /usr/local/bin/opencode; opencode --version; \
    chmod 755 /usr/local/bin/claude; claude --version; node --version; npm --version; kubectl version --client
WORKDIR /workspace
