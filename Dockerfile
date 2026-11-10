# The proxy image. It installs the iptables rules of the namespace it
# shares with the agent (-firewall), so it carries iptables; it runs as
# root with only NET_ADMIN (the generated compose file drops the rest).
FROM golang:1.26.4-alpine3.22 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /out/redactproxy ./cmd/redactproxy

FROM alpine:3.22
RUN apk add --no-cache iptables ip6tables
COPY --from=build /out/redactproxy /usr/local/bin/redactproxy
ENTRYPOINT ["/usr/local/bin/redactproxy"]
