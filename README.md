# <img src="internal/webui/static/favicon.svg" alt="" width="40" height="40" align="absmiddle"> silencio

A TLS content filter. silencio intercepts HTTPS for the domains you choose, decrypts it with its own CA, and blocks requests or rewrites response bodies (JSON, protobuf) according to rulesets.

- **Standalone:** devices use silencio as their DNS server. Only ruleset hosts reach its proxy; every other lookup goes to your usual DNS. Nothing on the router changes.
- **Declarative:** rules are adblock-style filter lists, so existing lists work as they are.
- **Safe:** if a rewrite fails, the original response goes through.
- **Small:** one static binary, or a container image.

![silencio's web UI: the overview, live feed, rulesets and devices pages, and the setup page on a phone](docs/images/screenshots.png)

## How it differs from DNS ad blockers

A DNS ad blocker answers lookups for ad domains with nothing, so devices never connect to them. It's cheap and covers every app, but a lookup names only a host, so it blocks a whole host or nothing:

- An ad served by the same host as the content, inside an API response or a feed, can't be blocked without breaking the app.
- One endpoint, such as telemetry on an API host the app needs, can't be blocked alone.
- A response can't be changed.

silencio blocks whole hosts at DNS too, and steers the other hosts in its rulesets to itself, then decrypts that traffic and nothing else. It blocks single requests by URL and method and removes ad items from JSON and protobuf responses. In exchange, devices must trust its root certificate, apps that pin certificates can't be filtered (see [Limits](#limits)), and rulesets need updating when apps change.

|                 | DNS ad blocker        | silencio                                          |
| --------------- | --------------------- | ------------------------------------------------- |
| Blocks          | whole host names      | whole hosts, or single requests by URL and method |
| Edits responses | no                    | yes: JSON and protobuf                            |
| Sees            | the names looked up   | decrypted HTTPS, for ruleset hosts only           |
| Device setup    | DNS server            | DNS server and root certificate                   |
| Rules           | lists of domain names | adblock-style filter lists, with body edits       |

### Using both

The two work well together: the blocker drops whole ad domains, and silencio handles the hosts it can't block. Chain them so every lookup passes through both:

- **silencio first (simplest):** point devices at silencio and set `SILENCIO_UPSTREAM_DNS` to the blocker. silencio answers for its ruleset hosts and sends every other lookup to the blocker, caching the answers. The blocker then sees every lookup as coming from silencio, so it shows one device.
- **Blocker first:** keep devices on the blocker, have it forward to silencio, and set `SILENCIO_UPSTREAM_DNS` to the resolver the blocker used before, never the blocker itself, or lookups go round in a loop. silencio then sees the blocker as its only device, so its device list and `SILENCIO_ALLOWED_CLIENTS` see the blocker's address.
- **The blocker wins.** When the blocker answers a ruleset host with `0.0.0.0`, `::` or no such name, silencio gives devices that answer instead of its own address, so they never connect; allow in the blocker every host silencio should rewrite.

## Quick start

1. Copy [examples/silencio.env](examples/silencio.env) to `.env` and edit it. For the admin password, run `read -rs PASSWORD; printf '%s\n' "$PASSWORD" | silencio hash-password` and put the hash it prints in single quotes as `SILENCIO_ADMIN_PASSWORD_HASH`.
2. Add rulesets to `rulesets/`, or add remote ones by URL. See [docs/RULESETS.md](docs/RULESETS.md).
3. Run `silencio serve`.
4. On each device, open `https://<silencio's IP>:8443/` and accept the certificate warning once. The page walks you through:
   - installing silencio's root certificate,
   - setting the device's DNS to silencio (remove every other server, IPv6 included),
   - a check that tells you when it works.

## Performance

DNS is the part of browsing you notice when it's slow, so silencio is built to add almost nothing. Measured with `make bench` on a Mac, over loopback:

| What                                      | Time                                                                                        |
| ----------------------------------------- | ------------------------------------------------------------------------------------------- |
| DNS answer for an intercepted host        | about 6 µs more than asking the upstream directly                                           |
| Repeat lookup of any other name           | answered from silencio's cache, as fast as an intercepted host, with no upstream round trip |
| Deciding what to do with a request        | 0.25–0.65 µs, the same with 20 rules or 20,000                                              |
| A request through the proxy               | about 80 µs more than asking the server directly                                            |
| A dead upstream DNS server or lost packet | about 0.25 s instead of a 2 s timeout                                                       |
| An unreachable server address             | 0.3 s before the next is tried, instead of a 5 s timeout                                    |

Under load, on a 12-core Linux server with silencio held to some of its cores, it answers up to about 140,000 DNS lookups a second on two cores and 250,000 on six, far more than a home network asks.

- **Answers come from memory.** Forwarded answers are cached for their TTL and refreshed before they expire, so popular names never wait on the upstream. If every upstream is down, recently expired answers keep working.
- **Identical lookups share one question.** When several devices ask for the same uncached name at once, silencio asks the upstream once and answers them all.
- **Cores don't wait for each other.** Counting, rate limiting, naming devices and the live feed take no lock that every request shares, and on Linux every two cores read their own DNS socket.
- **Rules are indexed by host.** A request runs only the rules for its own host, so large filter lists cost nothing extra.
- **Slow paths are raced, not waited on.** A silent upstream or server address gets a short head start before the next is tried too, and the first answer wins.
- **The next step starts early.** When a device looks up an intercepted host, silencio finds the real server before answering, so the first request doesn't wait for it, and a host the upstream blocks stays blocked.

## Configuration

Settings are `SILENCIO_*` variables, read from the environment or a `.env` file. The environment wins. `silencio help` lists them all.

| Setting                                  | Default                    | What it does                                                         |
| ---------------------------------------- | -------------------------- | -------------------------------------------------------------------- |
| `SILENCIO_RULESETS`                      | `rulesets`                 | Directory of ruleset files (`*.txt`)                                 |
| `SILENCIO_REMOTE_RULESETS`               | none                       | HTTPS URLs of lists of sites to block, kept up to date               |
| `SILENCIO_REMOTE_REFRESH_INTERVAL`       | `24h`                      | How often remote rulesets are downloaded                             |
| `SILENCIO_DATA`                          | `data`                     | Root CA and database                                                 |
| `SILENCIO_CA_NAME`                       | this host's name           | Name in a new root certificate; anyone can read it                   |
| `SILENCIO_LISTEN_HTTPS`                  | `:443`                     | Intercepted HTTPS                                                    |
| `SILENCIO_LISTEN_DNS`                    | `:53`                      | DNS, UDP and TCP                                                     |
| `SILENCIO_LISTEN_WEB`                    | `:8443`                    | Web UI                                                               |
| `SILENCIO_IPV4` / `SILENCIO_IPV6`        | default route's IPv4 / off | The address DNS answers point to                                     |
| `SILENCIO_UPSTREAM_DNS`                  | `/etc/resolv.conf`         | Where every other lookup goes                                        |
| `SILENCIO_ALLOWED_CLIENTS`               | local addresses            | Which devices silencio serves (see [Security](#security))            |
| `SILENCIO_ADMIN_USERNAME`                | `admin`                    | The admin's username                                                 |
| `SILENCIO_ADMIN_PASSWORD_HASH`           | required                   | The admin password's hash, from `silencio hash-password`             |
| `SILENCIO_WEB_CERT` / `SILENCIO_WEB_KEY` | self-signed                | Your own certificate for the web UI, read at startup                 |
| `SILENCIO_WEB_HOSTS`                     | IPs and `localhost`        | The only names the web UI answers to                                 |
| `SILENCIO_WEB_PROXIES`                   | none                       | Reverse proxies whose `X-Forwarded-For` is trusted                   |
| `SILENCIO_HTTPS_PROXIES`                 | none                       | Proxies in front of port 443 (see [Behind a proxy](#behind-a-proxy)) |
| `SILENCIO_CAPTURE_DIR`                   | off                        | Saves intercepted response bodies, for writing rulesets              |
| `SILENCIO_LOG_LEVEL`                     | `info`                     | `debug`, `info`, `warn` or `error`                                   |
| `SILENCIO_DNS_RATE`                      | `200`                      | DNS queries a second per client; over it, no reply (`0`: no limit)   |
| `SILENCIO_HTTPS_RATE`                    | `100`                      | New HTTPS connections a second per client (`0`: no limit)            |
| `SILENCIO_API_RATE`                      | `50`                       | API requests a second per client; over it, 429                       |
| `SILENCIO_ENV_FILE`                      | `.env`                     | A different settings file                                            |

## Web UI

Each page has a guide in [docs/pages/](docs/pages/): [Overview](docs/pages/overview.md), [Live](docs/pages/live.md), [Rulesets](docs/pages/rulesets.md), [Devices](docs/pages/devices.md) and [Setup](docs/pages/setup.md), which also explains why devices accept silencio's answers.

- **Everyone on the network** sees the setup page and can download the certificate.
- **The admin** signs in with `SILENCIO_ADMIN_USERNAME` and the password hashed in `SILENCIO_ADMIN_PASSWORD_HASH` to see everything else: the overview with its top hosts, devices and rules, the live feed, devices, rulesets and remote ruleset URLs, and can update rulesets now.
- **Rules that stopped working:** flagged on the rulesets page.
- **Bypass:** the admin can have every device, or one, bypass silencio for 5 minutes, an hour or until ended, from the overview or the devices page; a note on every page says while every device does.
- Remote ruleset URLs can hold access tokens, so nobody else ever sees them.

## Rulesets

- Write them by hand, or use `SILENCIO_REMOTE_RULESETS`. Format: [docs/RULESETS.md](docs/RULESETS.md).
- A changed file loads within 30 seconds, with no restart; **Update rulesets** on the rulesets page or `kill -HUP` loads it now. An invalid change keeps the old rules, and the rulesets page says why.
- `silencio validate [file or directory…]` checks rulesets without starting silencio, and exits 1 on any problem. With no arguments it checks the settings and `SILENCIO_RULESETS`.
- `$dnsrewrite` sends a site to another name or address at DNS, such as a search site's safe version, without decrypting it.
- Remote rulesets are lists of sites to block at DNS: hosts files, plain domains and `||domain^`, with `@@||domain^` exceptions. Other lines are skipped. They never make silencio decrypt a site, and millions of sites are fine.
- Remote rulesets are saved in `rulesets/remote/`, and how each check went in the database; removing one deletes its saved copy at the next start.
- At most 100 remote rulesets of 256 MiB each, listing 10 million sites in all; the one that passes that, and those after it in `SILENCIO_REMOTE_RULESETS`, aren't loaded, and the rulesets page says so. Local rulesets hold at most 50,000 rules in all, or they don't load.
- To find what a rule should match, set `SILENCIO_CAPTURE_DIR` for a while. Each start saves into its own folder, named for when it started, and deletes folders older than a week. The saved bodies hold account data: keep the directory private and delete them when you're done.

## Security

- **Local devices only:** by default silencio serves only private, link-local and loopback addresses, plus the IPv6 /64 of `SILENCIO_IPV6`. A port opened to the internet by mistake serves no one there. `SILENCIO_ALLOWED_CLIENTS` replaces this list.
- **No reaching into your network:** silencio never connects to local addresses on a device's behalf.
- **No open relay:** HTTPS for a host silencio doesn't intercept is closed. Only a host a reload stopped intercepting in the last hour is passed through unopened, for devices that still have silencio's address for it.
- **Only local rulesets choose what is decrypted or redirected.** A remote list can only block sites at DNS; each reload logs the hosts it starts intercepting or redirecting.
- **Storage a device can't fill:** each hour stores at most 1,000 blocked hosts, 1,000 devices and 1,000 rules, silencio keeps at most 10,000 devices, and the live feed holds the last 2,000 events with long text cut.
- **No device can take everyone's share:** the proxy holds at most 10,000 connections, 1,000 from one device, and DNS over TCP 1,000, 100 from one device; new ones past that are closed. Responses being edited hold at most 256 MiB, 64 MiB for one device; one past that is sent on unedited.
- **No history:** only counts, and each device's hostname and when it was last seen, are stored, in `silencio.db`. The live feed stays in memory.
- **Root key:** `data/ca-key.pem` can decrypt traffic for every device that trusts it. Keep it private.

## Docker

Each release publishes an image for amd64 and arm64 to `ghcr.io/technoamaniac/silencio`, tagged with its version and, for stable versions, `latest`.

```sh
read -rs PASSWORD; printf '%s\n' "$PASSWORD" | docker run --rm -i ghcr.io/technoamaniac/silencio hash-password   # the admin password's hash, for .env
docker compose -f deploy/compose.yaml up -d           # run the published image
docker compose -f deploy/compose.yaml up -d --build   # or build it from this checkout
gh attestation verify oci://ghcr.io/technoamaniac/silencio:0.7.0 --repo technoamaniac/silencio   # check where an image came from
```

[deploy/compose.yaml](deploy/compose.yaml) reads `.env`, mounts `rulesets/` read-only and keeps data in a volume, limits silencio to two CPUs, and checks health with `silencio health`, which dials the HTTPS, DNS and web listeners. It uses host networking so silencio sees each device's real address; that works on Linux, not Docker Desktop.

The container runs as uid 65532, not root; its binary carries only the capability to bind ports below 1024. The one writable folder it mounts must belong to that user: `sudo chown 65532:65532 rulesets/remote`.

## Behind a proxy

The simplest setup is a host where nothing else uses port 443. If a proxy must own 443:

- **Pass TLS through, routed by server name (SNI).** silencio presents its own certificates, so the proxy must not terminate TLS. Your proxy's own names stay with it; everything else goes to silencio's `SILENCIO_LISTEN_HTTPS` port.
- **Send the PROXY protocol** (version 1 or 2) and list the proxy in `SILENCIO_HTTPS_PROXIES`, so silencio sees each device's address.
- **Keep DNS direct.** Point devices at silencio's own address for DNS.

The web UI works behind an ordinary HTTPS reverse proxy. Set `SILENCIO_WEB_HOSTS` to its names and `SILENCIO_WEB_PROXIES` to its address.

## Limits

- **Pinned apps:** apps that pin their certificates reject silencio's. Leave their hosts out of your rulesets, or block them whole with `||host^`, which works at DNS.
- **Platforms:** many mobile apps ignore user-installed certificates, so they can only be filtered where the user's CA is trusted.
- **Ads inside media:** ads stitched into a stream on the server can't be told apart from content.
- **Devices that ignore silencio's DNS:** devices with hardcoded DNS-over-HTTPS or IP addresses, or with private or encrypted DNS on, never reach silencio.
- **Availability:** a device pointed at silencio can't look up any name while silencio is down.

## Development

silencio is built slowly and on purpose, so that it stays small and easy to trust:

- **Sites live in rulesets, not code.** The code knows no site; when one changes its format, a ruleset changes and no release is needed.
- **Research first, and cite it.** Each design follows how the Go standard library or established servers solve the same problem, and the commit says which. Decisions are recorded in [CLAUDE.md](CLAUDE.md).
- **Standard library first.** Three modules, each confined to one package and justified there.
- **Fail open at runtime, loud at startup.** A failed rewrite forwards the original response; a misused rule stops the load.
- **Small, finished changes.** Each commit does one thing, with its tests and docs. Tests are table-driven with synthetic data, never captured traffic, and a change meant to be faster shows benchmarks before and after.
- **Pinned and verifiable.** Dependencies and CI actions are pinned, and releases carry build provenance.

```sh
make test   # go test -race ./...
make bench  # benchmarks only; compare runs with benchstat
make lint   # go vet, gofmt, go mod tidy and prettier checks
make build  # bin/silencio
make ui     # preview the web UI with fake data
```

- [docs/pages/](docs/pages/): what each web UI page shows, and the questions people ask about it
- [docs/RULESETS.md](docs/RULESETS.md): the ruleset format
- [CLAUDE.md](CLAUDE.md): architecture, decisions and contributor rules
- [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md)

## License

[MIT](LICENSE)
