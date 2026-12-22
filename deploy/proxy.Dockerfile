# The proxy's image as the launcher builds it: ../Dockerfile without its Go
# stage, since the program is there already (internal/linuxbuild). A test
# keeps the two alike.
FROM alpine:3.22
RUN apk add --no-cache iptables ip6tables setpriv git \
    && mkdir -m 1777 /run/redactproxy-ssh
COPY redactproxy /usr/local/bin/redactproxy
COPY proxy-entrypoint.sh /usr/local/bin/redactproxy-entrypoint
ENTRYPOINT ["/usr/local/bin/redactproxy-entrypoint"]
