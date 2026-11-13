# An agent base image with opencode and kubectl, on top of the default one.
# The launcher adds the proxy CA on top (redactproxy launch -agent-base).
# opencode's Claude Agent provider runs the image's own claude (Claude Code),
# which reaches the proxy like it does on its own (ANTHROPIC_BASE_URL).
FROM redactproxy-agent-base:latest
ARG TARGETARCH
USER root
RUN npm install -g @opencode/cli@2.2.7
RUN curl -fsSLo /usr/local/bin/kubectl https://dl.k8s.io/release/v1.34.1/bin/linux/${TARGETARCH}/kubectl \
    && chmod +x /usr/local/bin/kubectl
USER node
# The launcher prints this command. Connecting the Claude Agent provider
# only once: each login stores another credential.
LABEL redactproxy.agent.command="sh -c 'opencode auth list | grep -q \"Claude Agent\" || opencode auth login claude-agent; exec opencode'"
