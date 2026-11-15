# A small agent base image for the end-to-end test: the tools whose CA
# trust the self-test checks, git, Go (whose builds call git) and the
# ssh-agent client, run as a non-root user like Claude Code's image.
FROM alpine:3.22
RUN apk add --no-cache ca-certificates curl wget nodejs python3 git openssh-client go \
    && adduser -D -u 1000 agent
USER agent
