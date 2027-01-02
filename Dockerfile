# syntax=docker/dockerfile:1
# CrowdSec Manager: one static program in an image with nothing else in it.
#
# SQLite needs cgo, so the program is built with the C compiler of the Go image and linked statically.
# Each architecture is built on its own machine (amd64 and arm64 runners), never by emulation. Base
# images are pinned by the digest of their multi-platform index; a dependency update changes them by
# pull request.
#
#   docker build -t crowdsec-manager .                 the image
#   docker build --target program --output dist .      only the program, in dist/
#
# Behind a proxy that inspects TLS, pass its CA file as a secret, and the build trusts it:
#   docker build --secret id=ca,src=/path/to/ca.crt --build-arg HTTPS_PROXY ...

# Go 1.27.5 on Debian 13, which has gcc and the C library the static link needs.
FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build

WORKDIR /src

# The modules go.sum names, checked against it. The build never changes go.mod or go.sum.
COPY go.mod go.sum ./
RUN --mount=type=secret,id=ca,required=false,target=/run/secrets/ca \
    if [ -s /run/secrets/ca ]; then export SSL_CERT_FILE=/run/secrets/ca; fi; \
    go mod download && go mod verify

COPY api ./api
COPY cmd ./cmd
COPY internal ./internal

# Only the version and the commit are written into the program, so two builds of one commit match.
# netgo and osusergo keep the C library's name lookups out: the static program needs no file of the
# machine it runs on. timetzdata puts the time zones into the program.
ARG VERSION=dev
ARG REVISION=unknown
RUN CGO_ENABLED=1 go build -trimpath -mod=readonly -buildvcs=false \
      -tags 'netgo osusergo timetzdata sqlite_omit_load_extension' \
      -ldflags "-s -w -linkmode external -extldflags -static \
        -X main.version=${VERSION} -X main.commit=${REVISION}" \
      -o /out/crowdsec-manager ./cmd/crowdsec-manager \
  && mkdir /out/data

# The program alone, for `--output`: the static files people can run without Docker.
FROM scratch AS program
COPY --from=build /out/crowdsec-manager /crowdsec-manager

# The image: the program, CA certificates for calls to CrowdSec's and other services over TLS, and an
# empty data folder. No shell, no package manager. It starts as root, so that it can take the Docker
# socket's group and switch to PUID and PGID when they are set; without them it stays root and says so.
FROM scratch

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="CrowdSec Manager" \
      org.opencontainers.image.description="Runs CrowdSec for people: many sites, many proxies, one page" \
      org.opencontainers.image.source="https://github.com/hhftechnology/crowdsec_manager" \
      org.opencontainers.image.url="https://github.com/hhftechnology/crowdsec_manager" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/crowdsec-manager /usr/local/bin/crowdsec-manager
COPY --from=build /out/data /data

ENV CSM_DATA=/data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --start-interval=2s --retries=3 \
  CMD ["/usr/local/bin/crowdsec-manager", "health"]
ENTRYPOINT ["/usr/local/bin/crowdsec-manager"]
CMD ["serve"]
