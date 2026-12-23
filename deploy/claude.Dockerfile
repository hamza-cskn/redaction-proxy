# The sandbox's base image for "redactproxy launch -agent claude": the
# OpenCode base (its tools, Node.js) plus claude-agent-acp, the adapter that
# speaks ACP for Claude Code (docs/acp.md). The adapter and everything it
# depends on are fixed by claude/package-lock.json, versions and integrity
# hashes; no install script runs, and npm checks the registry's signatures.
# The lock file was written in a container:
#   docker run --rm -v "$PWD/deploy/claude":/w -w /w node:22-bookworm-slim \
#     npm install --package-lock-only --ignore-scripts
FROM redactproxy-opencode-base:2.2.7
COPY claude/package.json claude/package-lock.json /opt/acp/
# One Claude Code in the image: the one the adapter's SDK brings and was
# tested with, in place of the base's older one. npm also brings the build
# for musl, which Debian can't run.
ARG TARGETARCH
RUN --mount=type=bind,source=network-ca.pem,target=/tmp/network-ca.pem \
    if [ -s /tmp/network-ca.pem ]; then export NODE_EXTRA_CA_CERTS=/tmp/network-ca.pem; fi \
 && cd /opt/acp && npm ci --ignore-scripts --no-fund --no-audit --update-notifier=false \
 && npm audit signatures \
 && ln -s /opt/acp/node_modules/.bin/claude-agent-acp /usr/local/bin/claude-agent-acp \
 && rm -rf /root/.npm \
 && sdk=/opt/acp/node_modules/@anthropic-ai/claude-agent-sdk-linux \
 && case "$TARGETARCH" in amd64|"") arch=x64 ;; *) arch=$TARGETARCH ;; esac \
 && rm -rf "$sdk"-*-musl && chmod 755 "$sdk-$arch/claude" \
 && rm /usr/local/bin/claude && ln -s "$sdk-$arch/claude" /usr/local/bin/claude && claude --version
