# silencio

A TLS content filter. silencio intercepts HTTPS for the domains you choose,
decrypts it with its own CA, and blocks requests or rewrites response bodies
(JSON, protobuf) according to declarative rulesets.

- **Standalone:** point a device's DNS at silencio. It answers for ruleset hosts and passes every other lookup to your usual DNS, so only those hosts reach its proxy and nothing on the router changes.
- **Declarative:** what to block or strip lives in Adblock Plus–style rulesets, not code; existing filter lists work as they are.
- **Safe:** if a rewrite fails, the original response is forwarded.
- **Ships as** a single static binary and a container image.

> Status: early development. The proxy, DNS server and web UI work; packaging is still to come.

## How it works

1. Open `https://<silencio's IP>:8443/` on each device and accept the browser's warning about the self-signed certificate once (or give silencio your own with `SILENCIO_WEB_CERT` and `SILENCIO_WEB_KEY`; `SILENCIO_WEB_HOSTS` makes it answer only to the names you list, for use behind a reverse proxy; by default it refuses every name; `SILENCIO_WEB_PROXIES` names the proxies whose `X-Forwarded-For` is believed, so sign-in limits count each visitor, not the proxy): it has the root certificate with install steps, how to set the device's DNS to silencio, and a check that tells you when it works.
2. Set the device's DNS server to silencio's IP, removing every other server (IPv6 ones included).
3. Write or add rulesets, or subscribe to ones others publish with `SILENCIO_SUBSCRIPTIONS`. See [docs/RULESETS.md](docs/RULESETS.md).

## Running

silencio is configured entirely with `SILENCIO_*` variables, usually in a `.env` file next to the binary. Copy [examples/silencio.env](examples/silencio.env) to `.env`, edit it, then:

```sh
silencio serve
```

`silencio help` lists every setting. Variables in the real environment win over the file, and `SILENCIO_ENV_FILE` points at a different file. By default silencio listens on 443 (intercepted HTTPS), 53 (DNS) and 8443 (web UI), answers DNS with the address of its default route, and sends every other lookup to the host's own DNS servers (`SILENCIO_UPSTREAM_DNS` overrides them). It serves only devices with local addresses (private, link-local and loopback ranges, and the IPv6 /64 of `SILENCIO_IPV6`), so a port opened to the internet by mistake serves no one there; `SILENCIO_ALLOWED_CLIENTS` lists other ranges instead. It never connects to local addresses on a device's behalf either. Set `SILENCIO_ADMIN_PASSWORD` to turn on the admin pages (live feed, devices, top hosts); everyone on the network can still see the overview, rulesets and setup. Subscribed rulesets (`SILENCIO_SUBSCRIPTIONS`, HTTPS URLs) are downloaded into the data directory and checked daily. The admin sees each URL's last check and any error on the Rulesets page, and can check them all with "Check now"; everyone else sees only which rulesets came from a subscription, never the URL. `kill -HUP` reloads the rulesets without a restart, and an invalid change keeps the old ones. Counts, device names and learned hosts live in `silencio.db` in the data directory; silencio never stores a history of what was requested. To find what a ruleset should match, set `SILENCIO_CAPTURE_DIR` to save intercepted response bodies for a while; they hold account data, so keep the directory private and delete the files afterwards.

### Docker

`make docker` builds the image, and [deploy/compose.yaml](deploy/compose.yaml) runs it: `docker compose -f deploy/compose.yaml up -d --build` reads `.env`, mounts `rulesets/` read-only and keeps the data directory in a volume. It uses host networking so silencio sees each device's real address and answers DNS with the host's own; that works on Linux hosts, not Docker Desktop.

### Behind a proxy

silencio needs port 443 on the address its DNS answers with. The simplest setup is a host where nothing else uses 443. If a proxy must own 443 there, it has to pass TLS through unopened, because silencio presents its own certificates:

- Route connections by server name (SNI) without terminating TLS: the server names your proxy serves stay with it, and everything else goes to silencio's `SILENCIO_LISTEN_HTTPS` port.
- Send the PROXY protocol (version 1 or 2) on those connections, and list the proxy's address in `SILENCIO_HTTPS_PROXIES`, so silencio sees each device's address. Connections from a listed address must start with the header; others must not.
- DNS (port 53) can't go through such a proxy without losing device addresses, so point devices at silencio's own address for DNS.

The web UI can sit behind an ordinary HTTPS reverse proxy: list its names in `SILENCIO_WEB_HOSTS` and its address in `SILENCIO_WEB_PROXIES`. `SILENCIO_ALLOWED_CLIENTS` is then checked against the visitor's address from `X-Forwarded-For`. `SILENCIO_WEB_CERT` and `SILENCIO_WEB_KEY` replace the self-signed certificate; they are read at startup.

## Limits

- **Pinned apps:** apps that pin their certificates reject silencio's, so they break for any host a ruleset names; leave those hosts out of your rulesets.
- **Platforms:** many mobile apps ignore user-installed certificates, so they can only be filtered on platforms where the user's CA is trusted.
- **Ads inside media:** ads stitched into a media stream on the server can't be told apart from content.
- **Bypass:** clients with hardcoded DNS-over-HTTPS or IP addresses, or with private or encrypted DNS turned on, never reach silencio.
- **Availability:** a device pointed at silencio can't look up any name while silencio is down.

## Docs

- [Rulesets](docs/RULESETS.md): the rule file format.
- [CLAUDE.md](CLAUDE.md): architecture, decisions and contributor rules.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md); report security problems as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)

## Development

```sh
make test   # go test -race ./...
make lint   # go vet, gofmt, go mod tidy and prettier checks
make build  # bin/silencio
```
