# The proxy image. It installs the iptables rules of its own network
# namespace and the routes of the agent's (docs/network.md), so it carries
# iptables. Under the launcher it starts as root with NET_ADMIN, SETUID and
# SETGID, and the entrypoint goes on as the launcher's user with no
# capabilities. Git is for the filesystem face, which asks the real
# repository which files it tracks and ignores (internal/fsproj).
FROM golang:1.26.4-alpine3.22 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY deploy ./deploy
RUN CGO_ENABLED=0 go build -trimpath -o /out/redactproxy ./cmd/redactproxy

FROM alpine:3.22
RUN --mount=type=bind,source=deploy/network-ca.pem,target=/tmp/network-ca.pem \
    cat /etc/ssl/certs/ca-certificates.crt /tmp/network-ca.pem > /tmp/ca.pem \
    && SSL_CERT_FILE=/tmp/ca.pem apk add --no-cache iptables ip6tables setpriv git \
    && rm /tmp/ca.pem \
    # The ssh-agent socket volume starts as a copy of this directory: the
    # proxy creates the socket in it as the launcher's user.
    && mkdir -m 1777 /run/redactproxy-ssh
COPY --from=build /out/redactproxy /usr/local/bin/redactproxy
COPY deploy/proxy-entrypoint.sh /usr/local/bin/redactproxy-entrypoint
ENTRYPOINT ["/usr/local/bin/redactproxy-entrypoint"]
