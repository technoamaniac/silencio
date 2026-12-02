# Base images are pinned by digest; Dependabot proposes new ones.
FROM golang:1.27@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /silencio ./cmd/silencio

# The static image has the CA roots silencio needs to verify real servers, and nothing else.
FROM gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=build /silencio /silencio
ENV SILENCIO_DATA=/data SILENCIO_RULESETS=/rulesets
VOLUME /data
ENTRYPOINT ["/silencio", "serve"]
