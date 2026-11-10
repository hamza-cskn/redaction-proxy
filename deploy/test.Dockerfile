# Runs the Go test suite on Linux (make test-linux): the SO_MARK and
# SO_ORIGINAL_DST paths only exist there. A non-root user, so permission
# checks behave as in the proxy.
FROM golang:1.26.4-alpine3.22
RUN apk add --no-cache git git-daemon openssh-client iptables ip6tables && adduser -D -u 1000 tester
USER tester
ENV GOCACHE=/home/tester/.cache/go-build GOPROXY=off
