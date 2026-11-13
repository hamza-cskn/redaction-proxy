# The agent's base image: Claude Code and the tools a coding session needs.
# The launcher adds the proxy CA on top (redactproxy launch).
FROM node:22.23.4-bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl wget git openssh-client python3 \
    && rm -rf /var/lib/apt/lists/*
RUN npm install -g @anthropic-ai/claude-code@2.1.311
USER node
WORKDIR /workspace
LABEL redactproxy.agent.command="claude"
