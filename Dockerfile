# Base images are pinned by digest; Dependabot proposes new ones.
# The build stage runs on the builder's own platform and cross-compiles, so a multi-platform build needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
# setcap gives the binary the one capability it needs, binding ports below 1024, so it can run as an unprivileged user.
RUN apt-get update && apt-get install -y --no-install-recommends libcap2-bin && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /silencio ./cmd/silencio \
    && setcap cap_net_bind_service=+ep /silencio
# An empty /data for the final image, so a new volume mounted there belongs to the unprivileged user.
RUN mkdir /data

# The static image has the CA roots silencio needs to verify real servers, and nothing else; its nonroot variant runs as uid 65532.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /silencio /silencio
COPY --from=build --chown=65532:65532 /data /data
ENV SILENCIO_DATA=/data SILENCIO_RULESETS=/rulesets
VOLUME /data
USER 65532:65532
# Serves unless given another command, such as hash-password.
ENTRYPOINT ["/silencio"]
CMD ["serve"]
