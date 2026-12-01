# syntax=docker/dockerfile:1
FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /web/dist/ ./web/dist/
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/mr-mish/linux-mdm/internal/version.Version=${VERSION}" -o /out/ ./cmd/mdm-server ./cmd/mdmctl

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mdm-server /out/mdmctl /usr/bin/
USER nonroot
EXPOSE 8443
ENTRYPOINT ["/usr/bin/mdm-server"]
