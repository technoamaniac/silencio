FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /silencio ./cmd/silencio

# The static image has the CA roots silencio needs to verify real servers, and nothing else.
FROM gcr.io/distroless/static-debian12
COPY --from=build /silencio /silencio
ENV SILENCIO_DATA=/data SILENCIO_RULESETS=/rulesets
VOLUME /data
ENTRYPOINT ["/silencio", "serve"]
