# syntax=docker/dockerfile:1
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/mr-mish/linux-mdm/internal/version.Version=${VERSION}" -o /out/ ./cmd/mdm-server ./cmd/mdmctl

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mdm-server /out/mdmctl /usr/bin/
USER nonroot
EXPOSE 8443
ENTRYPOINT ["/usr/bin/mdm-server"]
