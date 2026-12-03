# silencio

A generic TLS content filter in Go. It intercepts traffic for the hosts named in Adblock Plus–style rulesets, decrypts it with its own CA, and blocks requests or rewrites response bodies. The code knows no sites; all site knowledge lives in user rulesets.

## Philosophy

Every change is deliberate and researched. We do what the best Go projects do, and the code should be a pleasure to read.

- **Research before you build.** Before adding a package, pattern or dependency, check how the standard library and widely used open-source Go servers solve the same problem, and follow the common practice unless there is a stated reason not to.
- **Cite the precedent.** When a choice isn't obvious, the commit message says what it follows (e.g. "consumer-side interface, as in `net/http`").
- **Record decisions here.** A change to structure, a new dependency or a new convention adds or updates a line under [Decisions](#decisions).
- **Quality bar:** a newcomer should understand any file top to bottom in one read. If they wouldn't, simplify before adding more.
- **Small and finished beats large and partial.** Each change does one thing, with its tests and docs in the same change.

References: [Organizing a Go module](https://go.dev/doc/modules/layout), [Go Code Review Comments](https://go.dev/wiki/CodeReviewComments), [Effective Go](https://go.dev/doc/effective_go), [Go style guide: best practices](https://google.github.io/styleguide/go/best-practices), [Package names](https://go.dev/blog/package-names).

## Hard rules

- **No names of sites, apps or brands anywhere** (code, comments, docs, tests, examples). Use `example.com`-style placeholders. Dependency names and import paths are fine, and so are operating-system and device names (iPhone, Android, Mac, Windows, Linux) in the setup page's instructions, where they say which device the steps are for.
- **No router or firewall product names.** Say "router", "network resolver".
- **Never commit captured traffic.** It contains account data; fixtures are synthetic.
- Do not push. Commit only when asked.

## Architecture

```
 client ──DNS──▶ silencio dnsserver ── answers ruleset hosts with its own address
                                     └─ forwards every other query, caching answers ──▶ upstream DNS (the host's, usually the router)
 client ──TLS──▶ silencio proxy :443 ── decrypt ── engine ── re-encrypt ──▶ real server
 client ──QUIC─▶ silencio udp/443: nothing listens, so the client falls back to TCP/TLS
```

Layers; packages import downward only, and only `cmd/silencio` knows concrete types and wires them together:

```
  cmd/silencio  config                          wiring: config → components → listeners
  dnsserver  proxy  webui                       edges: talk to clients
  metrics  clients                              state kept about what happened and who for, in SQLite
  db                                            opens the database and runs its migrations
  certauthority  resolver  subscription  rulebook   infrastructure: implement interfaces the edges and engine declare
  ruleset  transform/*                          turn ruleset files into rules
  activity  capture                             events: what silencio did, in memory and streamed; debug dumps of responses
  engine                                        decisions: what to do with each request and response
  rule                                          the model: Rule, Match, Action, Transform
  domains  iprange  atomicfile                   host-name and address-range matching; crash-safe file writes
```

| Package              | One job                                                                                                                                                               |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `domains`            | `IsSameOrSubdomain`, `Registrable` (public suffix list) and `Set`, the hosts silencio intercepts (hashed, so lookups cost one probe per label however many there are) |
| `iprange`            | `Set` of address ranges: `Local()` ranges, parsed settings, and `Contains` for allowed clients, trusted proxies and never-dialled addresses                           |
| `rule`               | The model: `Rule`, `Match` (URL pattern + methods), `Action`, `Transform`                                                                                             |
| `engine`             | Decides each request's action and rewrites matching responses, trying only the rules indexed under the request's host and those with no host                          |
| `ruleset`            | Parses Adblock Plus–style filter lists into rules                                                                                                                     |
| `transform`          | Registry of body-editing modifiers by name                                                                                                                            |
| `transform/protobuf` | `$protobuf-*` modifiers, by field number without `.proto` files                                                                                                       |
| `transform/jsonbody` | `$json-*` modifiers (not `json`, which would shadow `encoding/json`)                                                                                                  |
| `certauthority`      | Root CA under the data directory and cached leaf certificates via `GetCertificate`                                                                                    |
| `proxy`              | Reads the PROXY protocol from trusted proxies and SNI, splices or decrypts, runs the engine per request, forwards upstream over HTTP/1.1 or HTTP/2                    |
| `resolver`           | Real addresses from the upstream DNS servers over TCP, cached a minute                                                                                                |
| `dnsserver`          | Answers intercepted hosts with silencio's address, empty HTTPS/SVCB answers (defeats ECH), forwards the rest upstream and caches the answers                          |
| `rulebook`           | The loaded rulesets, their engine and intercepted hosts; `Reload` swaps them atomically and keeps the old ones if the new are invalid                                 |
| `subscription`       | Downloads ruleset URLs (HTTPS only) on a schedule into the data directory, validated, tells the rulebook to reload, and remembers how each check went                 |
| `config`             | `SILENCIO_*` settings from the environment and a `.env` file                                                                                                          |
| `webui`              | Web UI (overview, live feed, devices, rulesets, setup) and its JSON API; static files embedded from `internal/webui/static/`                                          |
| `activity`           | `Event` and a `Log` that numbers events, keeps the latest 500 and streams them (nothing outlives a restart)                                                           |
| `metrics`            | Hourly counts and top blocked hosts and devices, 30 days kept in the database                                                                                         |
| `clients`            | Devices seen: names (guessed by reverse DNS or set by the admin, saved), last seen, today's counts                                                                    |
| `capture`            | Opt-in (`SILENCIO_CAPTURE_DIR`): saves intercepted response bodies, gunzipped, so ruleset authors can find field numbers; the files hold account data                 |
| `db`                 | Opens `silencio.db` (SQLite, WAL) and applies the embedded `migrations/NNN_*.sql`; the only package that imports the driver                                           |
| `atomicfile`         | Writes files so readers never see half of one                                                                                                                         |

Request lifecycle: `dnsserver` answers for owned names, starting `resolver`'s lookup of the real server ahead of the client's connection, and forwards the rest, answering repeats from its cache → `proxy` reads SNI and splices (host not owned, or client pins its certificate), closes (no SNI) or issues a leaf → `engine.ActionFor` returns `Allow` if an exception rule matches, otherwise the first matching blocking rule's action (`Abort` = drop the connection, `Block` = empty response) → `resolver` finds the real server → if `engine.WillRewrite`, the proxy buffers the body and `engine.RewriteResponse` decodes it once, runs every matching rewrite rule in order and fixes headers.

Principles:

- **Fail open at runtime:** if decoding, buffering or a transform fails, the original response is forwarded untouched and a warning is logged.
- **Fail loud at startup:** a misused silencio modifier or a body-editing rule without a `||host` anchor stops the load. Standard filter syntax silencio doesn't support is skipped and reported, as ad blockers do, so existing lists still load. A blocking rule anchored on a public suffix (`||co.uk^`) is skipped the same way: it would make silencio decrypt every site under it.
- **Immutable runtime state:** the engine and domain set are built once; a reload (SIGHUP, or a subscription that changed) builds new ones and swaps them atomically, keeping the old ones if the new fail to load.
- **Every block or rewrite logs** `ruleset`, `rule` and `action`, or the applied rules and `removed`.

Proxy lessons from the prototype:

- Connect upstream lazily, after the request decision; blocked hosts often resolve to sinkholes, so an eager connect fails before silencio can answer.
- Abort must look like a network failure (drop the connection); some apps fall back to a readable endpoint only then, not on a 204 or 403.
- Close connections without SNI: with DNS steering there is no original destination to pass them to (the prototype could, because it saw destination IPs).
- Stream bodies that won't be rewritten, so media passes through without buffering.
- Never dial silencio's own addresses, loopback, private or link-local ranges, or `0.0.0.0`. Intercepted hosts are public servers, so this also stops a client using silencio to reach the network it serves. An upstream that still forwards intercepted hosts to silencio, or a blocklist sinkhole, would otherwise make the proxy connect to itself in a loop; config also rejects an upstream DNS server that is silencio itself.
- Scope rewrite rules to exact paths: the same field numbers mean different things on different endpoints of one API.

## Decisions

- **Traffic is steered by DNS, with each device using silencio as its DNS server** (as network-wide ad-blocking DNS servers are set up), not router forwarding zones, policy routing or client proxy settings: silencio needs nothing from the router, only declared hosts reach its proxy, and QUIC fails fast so clients fall back to TLS. Clients with hardcoded DoH or IPs bypass it.
- **Behaviour lives in rulesets, code provides generic transforms:** when a site changes, users edit a ruleset and no release is needed.
- **Rulesets are Adblock Plus–style filter lists:** the most widely known rule format, so existing network rules work unchanged. silencio adds body-editing modifiers (`$protobuf-*`, `$json-*`), and the hosts to intercept come from `||host` anchors.
- **Ads are found by field number and type, with markers where they exist:** proven on real apps, unlike markers alone. Numbers can change with app updates, so they live in rulesets and reach users through subscriptions, not releases.
- **Go, standard library first:** `crypto/tls`, `net/http` + `httputil.ReverseProxy`, `log/slog`, `regexp` for filter patterns, `encoding/binary` for the protobuf wire format. No MITM framework; a TLS listener plus a reverse proxy is less code.
- **Third-party modules**, each confined to one package: `github.com/miekg/dns` v1 in `dnsserver` (what CoreDNS uses; its v2 is still pre-1.0), `modernc.org/sqlite` in `db` (pure Go, so the binary still builds without a C toolchain; the packages that keep state use `database/sql` and run their own queries), and `golang.org/x/net/publicsuffix` in `domains` (the public suffix list, as `net/http/cookiejar` users take it; already in the module graph through `miekg/dns`), so a wildcard leaf never covers a suffix like `*.co.uk` and no ruleset can intercept one. Config is `SILENCIO_*` variables from the environment or a `.env` file (as docker compose's `env_file`), parsed with the standard library; the environment wins, and unknown `SILENCIO_*` keys stop startup.
- **Upstream DNS is the host's own, from `/etc/resolv.conf`, unless `SILENCIO_UPSTREAM_DNS` names servers:** it works on any network, including ones that block public DNS. `dnsserver` forwards over the client's transport and relays truncation, as CoreDNS's `forward` plugin does, asks the upstream that answered last first and, when an attempt fails or 250 ms pass without a reply, the next too (hedged requests, as in "The Tail at Scale"; a single upstream is asked again, as stub resolvers resend), so a dead upstream or lost packet costs a quarter of a second, not the 2-second timeout; every attempt opens its own socket, so queries leave from random ports (RFC 5452) now that answers are cached; `resolver` asks over TCP through `net.Resolver`, so an unreachable server fails at dial time and the next is tried, and gives each of a host's addresses 300 ms before racing the next (Happy Eyeballs, RFC 8305, as `net.Dialer`).
- **Forwarded answers are cached in memory**, as dnsmasq and CoreDNS's `cache` plugin do, so a repeated lookup costs microseconds instead of an upstream round trip: for the lowest TTL (capped at an hour), denials for their SOA's (RFC 2308, capped at 30 minutes), keyed by name, type, class and the DO and CD bits, at most 10,000 entries with a random one evicted when full (as CoreDNS). An answer with a tenth of its TTL left is refreshed in the background (as Unbound's prefetch), and an expired one is kept an hour to answer with a 30-second TTL when no upstream does (RFC 8767). Intercepted hosts are checked before the cache, so a reload takes effect at once.
- **The CA follows common local-CA practice:** ECDSA P-256 keys (as Caddy's local CA), one shared leaf key and a day of backdating (as mitmproxy), 30-day leaves within Apple's server-certificate rules, and a wildcard leaf per parent domain below the registrable domain so CDN hosts with many unique names share one. The root key is saved `0600`; anyone holding it can intercept every client that trusts it.
- **The proxy is `crypto/tls` + `net/http` only:** it reads SNI by letting `crypto/tls` parse the ClientHello and replaying the bytes, and hands decrypted connections to one `http.Server`, which serves HTTP/1.1 and HTTP/2. Upstream goes through `httputil.ReverseProxy`, streaming unless a rewrite rule matches.
- **The web UI is HTTPS on its own port (8443), opened by IP, with a self-signed certificate (or `SILENCIO_WEB_CERT`/`SILENCIO_WEB_KEY`):** devices download the root before they trust it, so they accept the browser warning once; port 80 is not used, and requests addressed by any name are refused with 421, which defeats DNS rebinding. The check uses `check.silencio.internal` (the private-use `.internal` domain), which only silencio's DNS answers: HTTPS to it, answered by the proxy, succeeds only if DNS reaches silencio and the root is trusted. A host under a real intercepted domain failed on devices whose tracking protection treats ad domains specially. The UI is static HTML/CSS/JS (ES modules) with no build step and no external requests, and the setup page and certificate download work without JavaScript; `make ui` previews it with fake data and no Go server.
- **Every request and lookup becomes one `activity.Event`:** the proxy and DNS server record it, the `Log` numbers it and passes it to `metrics` and `clients`, and the web UI streams it as server-sent events to the admin only. Only counts and settings are stored, in SQLite; no request history is ever written to disk, and the live feed stays in memory. The admin signs in with `SILENCIO_ADMIN_PASSWORD` (in-memory sessions, `HttpOnly` `SameSite=Strict` cookie); with no password the admin endpoints answer 401.
- **State lives in one SQLite file, `silencio.db`, behind `database/sql`:** counts per hour (so ranges and tops are `GROUP BY` queries), and device names the admin chose. Schema changes are new numbered files in `internal/db/migrations/`, tracked with `PRAGMA user_version`. The pool has one connection, so writers never collide, and metrics are batched in memory and written every few seconds. The CA files stay plain files.
- **Rulesets come from two places:** files in `SILENCIO_RULESETS` and subscriptions (`SILENCIO_SUBSCRIPTIONS`, HTTPS URLs) cached in `data/subscriptions/`, checked with `If-None-Match`/`If-Modified-Since`, size-capped and parsed before they replace a working copy. A subscribed list is trusted like a local one, since it can make silencio decrypt more hosts; startup never waits on the network. Subscription URLs can hold access tokens, so only the admin sees them (`/api/subscriptions`, with each URL's last check kept in memory); everyone else sees only that a ruleset came from a subscription, and a subscribed file without a `! Title:` line is named by its hash, not its URL. A check the admin starts and the scheduled one never overlap: a second `Update` returns at once. At startup, saved copies of URLs no longer configured are deleted before the rulebook loads, so dropping a subscription stops its interception.
- **Only local clients are served by default** (`SILENCIO_ALLOWED_CLIENTS`, defaulting to private, link-local and loopback ranges and silencio's IPv6 /64), as dnsmasq's `--local-service`: a port forwarded to the internet by mistake would otherwise make silencio an open resolver and a decrypting relay. Fixed ranges, not the host's interface subnets, because in a container those are the bridge network's. Each edge checks the source address where a connection or query arrives; DNS drops refused queries without a reply, the proxy closes, the web UI answers 403. The proxy answers 421 to requests whose `Host` it doesn't intercept, as RFC 9110 asks of servers given a coalesced or misdirected request.
- **silencio can sit behind a proxy that routes by SNI without opening TLS, and that proxy sends the PROXY protocol** (HAProxy's specification, versions 1 and 2), the standard way layer-4 proxies pass on client addresses. Connections from `SILENCIO_HTTPS_PROXIES` must start with the header, and others are never read as one, as the specification requires. The parser is about 70 lines in `proxy`, so no module is added for it. The web UI reads client addresses through `SILENCIO_WEB_PROXIES` for both sign-in limits and `SILENCIO_ALLOWED_CLIENTS`.
- **The engine indexes rules by the host they are anchored on**, as ad blockers bucket filters by token: a request walks its host's labels (as `domains.Set` does) and runs only those rules' regular expressions and the unanchored ones, picking the earliest in ruleset order, so the cost follows the rules for one host, not the size of the lists. `Match.Host` is set only when a separator ends the host, because `||example.com` also matches `example.community`.
- **Layout follows go.dev's server layout:** `cmd/` + `internal/`, no `pkg/`, since silencio is an application, not a library.

## Layout

- `cmd/<binary>/` holds `main` packages, `internal/` holds everything else.
- One package per concept, named for what it provides: short, lowercase, one word where possible, no `util`, `common`, `helpers`, `types`, `models`, `base` or `misc`.
- Names explain themselves (`domains.Set.Contains`, `engine.ActionFor`, not `steering.Table.Owns`) and don't repeat the package name (`rule.Action`, not `rule.RuleAction`).
- Split files by responsibility, not one-type-per-file; avoid both huge files and many tiny ones.
- Every package has exactly one package doc comment, in its main file or in `doc.go`.
- Test fixtures live in `testdata/` next to the test that uses them.
- Create a package only when there is code for it; never commit an empty placeholder.
- Export only what another package uses; everything else starts lowercase.

## Code style

- **Comments are one sentence max**, package docs included. If it needs more, the name or structure is wrong, or it belongs in this file.
- **Avoid lots of small functions.** Inline one-use or two-line helpers so code reads top to bottom; extract only to remove real duplication or name a meaningful step.
- Interfaces are declared by the package that uses them, kept small, and implemented elsewhere. Accept interfaces, return concrete types, and don't define an interface until a second implementation or a test needs it.
- No package-level mutable state and no `init()` registration; dependencies are passed in, and `cmd/silencio` lists every transform format explicitly.
- Settings are read only in `internal/config` (from the environment and `.env`); other packages take plain values. A new setting goes in its table, `examples/silencio.env` (a test checks) and the README.
- Either make the zero value useful or require a `New` constructor; never leave a zero value that half works.
- Built objects are immutable and safe for concurrent use; say so in the type's doc comment.
- Logging: `log/slog`, structured key/values, lowercase messages.
- **Leave an empty line after every `if`, `for`, `switch` and `select` block** that another statement follows, and before a function's final `return` unless it is the only statement (like the `wsl` and `nlreturn` linters).

## Errors

- Wrap with what was being done: `fmt.Errorf("parsing %s: %w", ...)`. Lowercase, no trailing punctuation, no "failed to".
- Return an error or log it, never both; only the top of a call chain logs.
- Use `errors.Is`/`errors.As` with sentinel errors or error types; never compare error strings.
- `panic` only for programmer errors (e.g. duplicate registration), never for bad input.
- Handle the error first and return early, so the happy path stays unindented.

## Concurrency and context

- `ctx context.Context` is the first parameter of anything that does I/O or may block; never store it in a struct.
- Every goroutine has an owner that stops it and waits for it: tie its lifetime to a `context` and finish shutdown with `sync.WaitGroup` or `errgroup`.
- Prefer synchronous APIs; let the caller add concurrency.
- Every network operation has a timeout or deadline.

## Testing

- Tests sit next to the code in the same package; use a `_test` package only for examples or black-box tests.
- Table-driven tests with named cases via `t.Run`, failure messages as `Func(input) = got, want want`.
- Helpers call `t.Helper()`; use `t.Context()`, `t.TempDir()` and `t.Cleanup()` instead of hand-rolled setup.
- Transforms are pure functions over bytes: table and golden tests with synthetic bodies. Golden files live in `testdata/` and are regenerated with an `-update` flag, never by hand.
- Test through the real API with small hand-written fakes, not mocking frameworks.
- Benchmarks live in each package's `bench_test.go` (as in `encoding/json`) and cover the paths a client waits on, each with a baseline such as asking the upstream directly where one exists. `make test` never runs them; `make bench` does, and a speed-up is shown with `benchstat` (golang.org/x/perf), not single runs. CI runs each once so they keep working.

## Where changes go

| Change                    | Touches                                                                                                        |
| ------------------------- | -------------------------------------------------------------------------------------------------------------- |
| A site changed its format | that site's ruleset, never this repo                                                                           |
| New body edit             | one file in `internal/transform/<format>/` + one line in that package's `Register` (see below)                 |
| New body format           | new `internal/transform/<format>/` package with its own `Register` + one line in `cmd/silencio/transforms.go`  |
| New match condition       | `internal/rule/match.go` + modifier parsing in `internal/ruleset/ruleset.go` + `docs/RULESETS.md`              |
| Ruleset format change     | `docs/RULESETS.md` + `examples/rulesets/example.txt` (a test loads every example and fails on skipped lines)   |
| New dependency            | justify why the standard library isn't enough, confine it to one package, add it under [Decisions](#decisions) |
| TLS/HTTP behaviour        | `internal/proxy`                                                                                               |

A new body edit's file holds an unexported type implementing `rule.Transform` and a `newX(value string) (rule.Transform, error)` constructor that parses the modifier value (use `transform.ParseOptions` for `key=value;…` options) and fails on anything invalid. Add table tests with synthetic bodies beside it, a line in `examples/rulesets/example.txt`, and a row in `docs/RULESETS.md`.

## Commands

```sh
make test    # go test -race ./...
make bench   # benchmarks only, -count 10 for benchstat; BENCH=<regexp> picks some
make lint    # go vet, gofmt, go mod tidy and prettier checks
make fmt     # gofmt + prettier on every .md file
make build   # bin/silencio
make run     # build and serve
make ui      # preview the web UI with fake data (needs node); /mock?as=admin&data=empty|crowded|failing seeds other situations
make docker  # build the container image; deploy/compose.yaml runs it
```

Markdown is formatted with prettier through `npx` (version pinned in the `Makefile`); the step is skipped when `npx` isn't installed. Run `make fmt` after editing any `.md` file. To debug, use the "serve" launch configuration in `.vscode/launch.json`.

`make test` and `make lint` pass before every commit.

## Dependencies and pins

Everything is pinned: GitHub Actions by commit SHA, container base images by digest, Go modules by `go.sum` (CI runs `go mod verify`). Dependabot waits seven days before proposing a new version, so a hijacked release is likely caught first; do not shorten that except for a security fix.

## Releases

Pushing a tag like `v1.2.3` runs `.github/workflows/release.yml`: the `build` job tests and builds the archives with a read-only token and no secrets, and the `publish` job, which checks out no code, attests their provenance (`gh attestation verify`), writes `SHA256SUMS` and creates the release with its `CHANGELOG.md` section. Every stable version needs a changelog entry or the release fails. Keep workflows on `permissions: {}` with read access granted per job.

## Private notes

If `local/` exists (gitignored), it holds private rulesets for real sites in `local/rulesets/`. Never move its contents into committed files.
