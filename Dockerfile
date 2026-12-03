# syntax=docker/dockerfile:1
FROM golang:1.27.4-alpine3.24 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY web/ web/
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -o /out/grant ./cmd/grant
COPY scripts/third-party-notices.sh scripts/
RUN --mount=type=cache,target=/go/pkg/mod \
    sh scripts/third-party-notices.sh > /out/THIRD-PARTY-NOTICES

# One non-root process serves management and, when configured, the
# selfservice pages on separate listeners. It reads its settings from
# /etc/grant/grant.yaml; mount yours there. A health check depends on the
# port and TLS settings in that file, so it belongs with the deployment, for
# example GET /api/v1/health on the management listener.
FROM alpine:3.24
RUN apk add --no-cache ca-certificates curl \
    && addgroup -S -g 65532 grant \
    && adduser -S -D -H -u 65532 -G grant grant
COPY --from=build /out/grant /usr/local/bin/grant
COPY LICENSE NOTICE /usr/share/doc/grant/
COPY --from=build /out/THIRD-PARTY-NOTICES /usr/share/doc/grant/
USER 65532:65532
EXPOSE 8080 8081
ENTRYPOINT ["grant"]
CMD ["serve"]
