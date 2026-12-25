# The proxy's image as the launcher builds it: ../Dockerfile without its Go
# stage, since the program is there already (internal/linuxbuild). A test
# keeps the two alike.
FROM alpine:3.22
RUN --mount=type=bind,source=network-ca.pem,target=/tmp/network-ca.pem \
    cat /etc/ssl/certs/ca-certificates.crt /tmp/network-ca.pem > /tmp/ca.pem \
    && SSL_CERT_FILE=/tmp/ca.pem apk add --no-cache iptables ip6tables setpriv git \
    && rm /tmp/ca.pem \
    && mkdir -m 1777 /run/redactproxy-ssh
COPY redactproxy /usr/local/bin/redactproxy
COPY proxy-entrypoint.sh /usr/local/bin/redactproxy-entrypoint
ENTRYPOINT ["/usr/local/bin/redactproxy-entrypoint"]
