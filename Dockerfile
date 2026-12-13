# syntax=docker/dockerfile:1
FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM golang:1.27.5-bookworm AS build
# FIPS 140-3 validated Go Cryptographic Module v1.26.0 (CMVP #5581).
ENV GOFIPS140=v1.26.0
RUN apt-get update -q && apt-get install -y -q --no-install-recommends rpm && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /web/dist/ ./web/dist/
# The VERSION file sets the server, agent and package version; a build arg
# overrides it.
ARG VERSION=
RUN v=${VERSION:-$(cat VERSION)} && \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/mr-mish/linux-mdm/internal/version.Version=$v" -o /out/ ./cmd/mdm-server ./cmd/mdmctl && \
    make deb rpm VERSION=$v && mkdir -p /out/downloads /out/data && cp dist/packages/* /out/downloads/

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mdm-server /out/mdmctl /usr/bin/
COPY --from=build /out/downloads/ /usr/share/linux-mdm/downloads/
# /data must belong to the container user so a fresh volume is writable.
COPY --from=build --chown=65532:65532 /out/data /data
ENV MDM_DOWNLOADS_DIR=/usr/share/linux-mdm/downloads
USER nonroot
EXPOSE 8443
ENTRYPOINT ["/usr/bin/mdm-server"]
