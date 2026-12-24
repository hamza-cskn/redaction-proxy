# The sandbox's base image: OpenCode's server, Claude Code for OpenCode's
# Claude Agent provider, Node.js, kubectl and the common build tools the
# agent runs. OpenCode and Claude Code are pinned with npm's integrity hash,
# Node.js and kubectl with their publishers' SHA-256; the launcher adds the proxy's CA on top
# (internal/launch). helm, gh, uv and the AWS CLI are pinned the same way; the
# AWS CLI publishes only a PGP signature, so its hashes are those of zips whose
# signature (key FB5D B77F D5C1 18B8 0511 ADA8 A631 0ACC 4672 475C, from the
# AWS docs) was verified. More tools (terraform, az, gcloud, dotnet) go on top with
# "redactproxy launch -sandbox-dockerfile".
FROM debian:bookworm-slim AS fetch
ARG TARGETARCH
# This stage trusts the CAs of the network it is built in (network-ca.pem,
# empty in most); nothing of that is in the image.
RUN --mount=type=bind,source=network-ca.pem,target=/tmp/network-ca.pem \
    apt-get update && apt-get install -y --no-install-recommends ca-certificates curl openssl xz-utils unzip \
    && cat /tmp/network-ca.pem >> /etc/ssl/certs/ca-certificates.crt \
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
# helm: get.helm.sh/<file>.sha256sum; gh: the release's checksums.txt.
RUN set -e; mkdir -p tools; \
    case "$TARGETARCH" in \
      amd64|"") arch=amd64; sum=9adafecab4d406853bba163a70e9f104f47dbbf65ce24b7653bae7e36150bcb6 ;; \
      arm64) arch=arm64; sum=78803142087a0069fa4b50d3f32a84d3ef25c14d1ee8a40fbccf86a6216d2f36 ;; \
    esac; \
    curl -fsSL --http1.1 --retry 5 --retry-all-errors -o helm.tgz "https://get.helm.sh/helm-v4.2.2-linux-$arch.tar.gz"; \
    echo "$sum  helm.tgz" | sha256sum -c -; \
    tar xzf helm.tgz; mv "linux-$arch/helm" tools/helm; chmod 755 tools/helm
RUN set -e; \
    case "$TARGETARCH" in \
      amd64|"") arch=amd64; sum=25d1e4729e8808c9ed3d613e96ebd3f3e44446f2d368c89d878a71a36ddb3d8c ;; \
      arm64) arch=arm64; sum=d41e0b3b6218e5741c8bb4db39b16e53a59e0e06299a8489bd38f623ef7ebaae ;; \
    esac; \
    curl -fsSL --http1.1 --retry 5 --retry-all-errors -o gh.tgz "https://github.com/cli/cli/releases/download/v2.95.0/gh_2.95.0_linux_$arch.tar.gz"; \
    echo "$sum  gh.tgz" | sha256sum -c -; \
    tar xzf gh.tgz; mv "gh_2.95.0_linux_$arch/bin/gh" tools/gh; chmod 755 tools/gh
# uv, from PyPI's wheels: their hashes are in https://pypi.org/pypi/uv/json.
RUN set -e; \
    case "$TARGETARCH" in \
      amd64|"") whl=7d/8e/9a205ae3201d5fcb6665900ed9b5ff0b02938787ce88668c40cf5b8800c4/uv-0.13.17-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl; sum=e7e1c02b0855c86a7c13c35eaf41392b81d94de407e325d34a3e1ab733edfc32 ;; \
      arm64) whl=de/a9/296abc4db18b4989eea2dbfa5469107d9fc68b8b0465ceb75c847aeff05a/uv-0.13.17-py3-none-manylinux2014_aarch64.manylinux_2_17_aarch64.musllinux_1_1_aarch64.whl; sum=478d36339b19e62d829293b4fd46d3b8668108e0bc2316a34ab1f00da186750a ;; \
    esac; \
    curl -fsSL --http1.1 --retry 5 --retry-all-errors -o uv.whl "https://files.pythonhosted.org/packages/$whl"; \
    echo "$sum  uv.whl" | sha256sum -c -; \
    unzip -q -j uv.whl '*/scripts/uv' '*/scripts/uvx' -d tools; chmod 755 tools/uv tools/uvx
# The AWS CLI v2 is installed where the image has it, so its links hold.
RUN set -e; mkdir -p /usr/local/aws-cli; ver=2.42.5; \
    case "$TARGETARCH" in \
      amd64|"") arch=x86_64; sum=7694a5b0bdd31ddccdbe9c103849cfe1a2aa4b4768e803a50ae94610aa970800 ;; \
      arm64) arch=aarch64; sum=57cb17bdd0327a5685a12d3255b7a3b223f639f566e934ef3d2fa4557bd71675 ;; \
    esac; \
    curl -fsSL --http1.1 --retry 5 --retry-all-errors -o aws.zip "https://awscli.amazonaws.com/awscli-exe-linux-$arch-$ver.zip"; \
    echo "$sum  aws.zip" | sha256sum -c -; \
    unzip -q aws.zip; ./aws/install -i /usr/local/aws-cli -b /fetch/aws-bin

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
COPY --from=fetch /fetch/tools/ /usr/local/bin/
COPY --from=fetch /usr/local/aws-cli/ /usr/local/aws-cli/
# Only links and first starts: a step that changes a file of the ones above, if
# only its mode, puts the whole file into the image once more.
RUN set -e; b=$(find /opt/opencode -type f -name opencode | head -1); ln -s "$b" /usr/local/bin/opencode; opencode --version; \
    claude --version; node --version; npm --version; kubectl version --client; \
    if [ -x /usr/local/aws-cli/v2/current/bin/aws ]; then ln -s /usr/local/aws-cli/v2/current/bin/aws /usr/local/bin/aws; aws --version; fi; \
    if command -v helm >/dev/null; then helm version --short; fi; if command -v gh >/dev/null; then gh --version; fi; uv --version
# pnpm and yarn are Corepack's, which comes with Node.js. At its first use it
# fetches the version that the project's package.json names (packageManager)
# and checks the hash that stands there, or npm's signature. For a project
# that names none it has a version and hash of its own, where it would
# otherwise ask for the newest. It asks no question before it fetches, and
# takes Yarn 4 from npm's registry too: one host less to allow.
ENV COREPACK_DEFAULT_TO_LATEST=0 \
    COREPACK_ENABLE_DOWNLOAD_PROMPT=0 \
    COREPACK_NPM_REGISTRY=https://registry.npmjs.org
# uv's cache is in the home, which is another volume than the workspace: it
# would try to link from there, and warn each time.
ENV UV_LINK_MODE=copy
RUN corepack enable && command -v pnpm && command -v yarn
WORKDIR /workspace
