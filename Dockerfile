FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /out/redactproxy ./cmd/redactproxy && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/redactproxy /redactproxy
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENTRYPOINT ["/redactproxy"]
