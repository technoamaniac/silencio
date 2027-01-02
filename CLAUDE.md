# silencio

A generic TLS content filter in Go. It intercepts traffic for the hosts named in adblock-style rulesets, decrypts it with its own CA, and blocks requests or rewrites response bodies. The code knows no sites; all site knowledge lives in user rulesets.

## Philosophy

Every change is deliberate and researched. We do what the best Go projects do, and the code should be a pleasure to read.

- **Research before you build.** Before adding a package, pattern or dependency, check how the standard library and widely used open-source Go servers solve the same problem, and follow the common practice unless there is a stated reason not to.
- **Cite the precedent.** When a choice isn't obvious, the commit message says what it follows (e.g. "consumer-side interface, as in `net/http`").
- **Record decisions here, as principles.** A change to structure, a new dependency or a new convention adds or updates one general line under [Decisions](#decisions); specifics belong in the code, its comments, the docs and the commit message.
- **Quality bar:** a newcomer should understand any file top to bottom in one read. If they wouldn't, simplify before adding more.
- **Small and finished beats large and partial.** Each change does one thing, with its tests and docs in the same change.

References: [Organizing a Go module](https://go.dev/doc/modules/layout), [Go Code Review Comments](https://go.dev/wiki/CodeReviewComments), [Effective Go](https://go.dev/doc/effective_go), [Go style guide: best practices](https://google.github.io/styleguide/go/best-practices), [Package names](https://go.dev/blog/package-names).

## Hard rules

- **Keep everything generic:** code, comments, docs, tests and examples use `example.com`-style placeholders, not real names.
- **Never commit captured traffic.** It contains account data; fixtures are synthetic.
- **Never name other ad or content blockers,** or tools like silencio, in code, docs or commits; describe the behaviour instead.
- Do not push. Commit only when asked.

## Architecture

```
 client ──DNS──▶ silencio dnsserver ── answers ruleset hosts with its own address
                                     └─ forwards every other query, caching answers ──▶ upstream DNS
 client ──TLS──▶ silencio proxy :443 ── decrypt ── engine ── re-encrypt ──▶ real server
 client ──QUIC─▶ silencio udp/443: nothing listens, so the client falls back to TCP/TLS
```

Layers; packages import downward only, and only `internal/apiserver` knows concrete types and wires them together:

```
  cmd/silencio                                  main: reads the settings and starts apiserver, validates rulesets, or hashes the admin password
  apiserver  config                             wiring: config → components → listeners
  dnsserver  proxy  webui                       edges: talk to clients
  api  api/controllers  api/middleware          the JSON API webui mounts: a controller per service exposed with its own routes; middleware finds the caller, the services decide what it may do
  services/*                                    what a user does, one subpackage per service (bypasses, devices, livefeed, metrics, rulesets): check the caller, use db
  services                                      the Catalog: one of each service, built together and passed on as one value
  core/*                                        everything else that runs: bypasser (devices bypassing silencio), recorder (counts), reloader (ruleset changes), remoterulesets (downloads), roster (hostnames, last seen); no caller, used by edges and services
  auth                                          who is calling: the caller of a request in its context, the authenticator that finds it, passwords, sessions kept in the database
  db                                            the database client: the only code that runs queries
  models                                        the types stored in the database, each with Validate
  certauthority  resolver  library  limiter   infrastructure: implement interfaces the edges and engine declare
  ruleset  ruleset/source  transform/*                          turn ruleset files into rules
  activity  capture                             events: what silencio did, in memory and streamed; debug dumps of responses
  engine                                        decisions: what to do with each request and response
  rule                                          the model: Rule, Match, Action, Transform
  domains  iprange  atomicfile  fault  limits   host and address matching; crash-safe file writes; errors with a Kind; every resource cap
```

| Package               | One job                                                                                                                                                       |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `domains`             | Host-name matching: the set of hosts silencio intercepts, the `Blocklist` of hosts blocked at DNS, public suffixes                                            |
| `iprange`             | Address ranges for allowed clients, trusted proxies and never-dialled IPs; finds a request's client behind trusted proxies                                    |
| `rule`                | The model: `Rule`, `Match`, `Action`, `Transform`                                                                                                             |
| `engine`              | Decides each request's action, which hosts are blocked outright or redirected, and rewrites matching responses                                                |
| `ruleset`             | Parses adblock-style filter lists into rules, and host lists into a `Blocklist`                                                                               |
| `ruleset/source`      | `RulesetSource` strategies: `LocalRuleset` files, `RemoteRuleset` downloaded host lists; `Validate` checks files without serving                              |
| `transform`           | Registry of body-editing modifiers by name                                                                                                                    |
| `transform/protobuf`  | `$protobuf-*` modifiers, by field number without `.proto` files                                                                                               |
| `transform/jsonbody`  | `$json-*` modifiers (not `json`, which would shadow `encoding/json`)                                                                                          |
| `transform/builtin`   | `Registry`: every body format silencio ships with, listed explicitly                                                                                          |
| `certauthority`       | Root CA and cached leaf certificates                                                                                                                          |
| `proxy`               | Reads SNI, splices or decrypts, runs the engine unless the device bypasses silencio, forwards upstream                                                        |
| `resolver`            | Real addresses of intercepted hosts from the upstream DNS servers                                                                                             |
| `dnsserver`           | Answers redirected, blocked (`0.0.0.0`) and intercepted (silencio's address) hosts, forwards the rest and bypassing devices'; `Listen` opens its sockets      |
| `limiter`             | Per client address: how fast it may make requests (a token bucket) and how many connections it holds; used by the edges                                       |
| `library`             | The loaded rulesets; `Reload` swaps them atomically, `ReloadIfChanged` only if a file's contents changed                                                      |
| `apiserver`           | Builds every component and runs them                                                                                                                          |
| `apiserver/config`    | `SILENCIO_*` settings parsed from the environment and a `.env` file; `FillHostDefaults` fills what they leave empty from this host                            |
| `webui`               | Web pages, the root certificate download, who may reach them; mounts `api`                                                                                    |
| `api`                 | Builds the controllers and mounts their routes under `/api/`                                                                                                  |
| `api/controllers`     | One file per service exposed: its routes and its request and response types                                                                                   |
| `api/middleware`      | What wraps every request: limiting each client, finding the caller from the token; the services decide what it may do                                         |
| `activity`            | `Event` and the `Log` that numbers, keeps and streams them                                                                                                    |
| `services`            | `Catalog`: every service in one struct, built by `services.New`, so layers take one value                                                                     |
| `services/bypasses`   | The admin's bypasses: list, set, end                                                                                                                          |
| `services/devices`    | The admin's view of devices: list (with hostname), forget                                                                                                     |
| `services/livefeed`   | The admin's live feed: recent activity, then new activity as it happens                                                                                       |
| `services/metrics`    | The admin's view of counts: snapshots, top hosts, devices and rules, today's use                                                                              |
| `services/rulesets`   | What is loaded, which rules stopped working, whether a host is intercepted, remote rulesets: refresh                                                          |
| `core/bypasser`       | Bypasses in memory for a lock-free check per request, saved in the database and read again every minute                                                       |
| `core/roster`         | Devices seen: hostnames kept fresh, when each was seen, 30 days kept                                                                                          |
| `core/remoterulesets` | Downloads remote rulesets into `rulesets/remote/` when asked, recording each check in the database                                                            |
| `core/reloader`       | Reloads the rulesets when their files change or on `SIGHUP`, and downloads the remote ones on a schedule or when the admin updates them, reloading after each |
| `core/recorder`       | Counts events by hour in memory, in total and per host, device and rule, and saves them, keeping 30 days                                                      |
| `auth`                | `Caller` in a request's context; an `Authenticator` finds it from a token, a `UserSessionManager` keeps sign-ins and their cookies, passwords are checked     |
| `capture`             | Opt-in debug dumps of intercepted response bodies                                                                                                             |
| `db`                  | `Client`: opens the SQLite database, runs migrations, one field per entity                                                                                    |
| `models`              | Types stored in the database, each with `Validate()`                                                                                                          |
| `fault`               | Errors with a `Kind` callers act on                                                                                                                           |
| `atomicfile`          | Writes files so readers never see half of one                                                                                                                 |
| `limits`              | Every fixed cap on what silencio keeps, as constants in one place                                                                                             |

Request lifecycle: `dnsserver` answers a `$dnsrewrite` rule's name or address when `engine.RedirectsHost` finds one for the device asking, `0.0.0.0` when `engine.BlocksHost` finds a rule or host list entry blocking the whole host for the device asking, its own address for intercepted names, and forwards the rest → `proxy` reads SNI and splices, closes or issues a leaf → `engine.Decide` returns `Allow`, or the first matching blocking rule's action (`Abort` = drop the connection, `Block` = empty response) → `resolver` finds the real server → if `Decision.IsRewritable`, the proxy buffers the body and `Decision.RewriteResponse` runs every matching rewrite rule in order.

Principles:

- **Fail open at runtime:** if decoding, buffering or a transform fails, the original response is forwarded untouched and a warning is logged.
- **Fail loud at startup:** a misused silencio modifier, a body-editing rule without a `||host` anchor or a `$dnsrewrite` rule that isn't `||host^` stops the load. Standard filter syntax silencio doesn't support, or a rule that would intercept or redirect a whole public suffix, is skipped and reported, so existing lists still load.
- **Immutable runtime state:** the engine and domain set are built once; a reload builds new ones and swaps them atomically, keeping the old ones if the new fail to load.
- **Every block or rewrite logs** `ruleset`, `rule` and `action`, or the applied rules and `removed`.
- **Decide before connecting:** the proxy connects upstream only after the request decision, and never to silencio's own, loopback, private or link-local addresses.
- **No open relay:** a server name silencio doesn't intercept is closed; only one a reload stopped intercepting within the hour is passed through, for devices with a stale DNS answer (as sniproxy forwards only the names in its table).
- **Look like the network failing:** an aborted request drops the connection, as some apps only then fall back.
- **Stream what isn't rewritten,** so media passes through without buffering.
- **Scope rewrite rules to exact paths:** the same field numbers mean different things on different endpoints.

## Decisions

- **Rules can be scoped to devices with `$client`**, by address, range or hostname; the engine declares a `Namer` that the roster implements and asks it per request and per lookup, so DHCP changes need no reload.
- **Traffic is steered by DNS, with each device using silencio as its DNS server,** not router rules or client proxy settings, so silencio needs nothing from the router and only declared hosts reach it.
- **Behaviour lives in rulesets; code provides generic transforms.** Rulesets are adblock-style filter lists, so existing network rules work unchanged and a site change needs no release.
- **A rule that blocks a whole host is answered at DNS** with `0.0.0.0` and `::`, for the devices its `$client` names if it has one, so pinned apps are blocked too; only exceptions that name the host keep it in the proxy, for every device, as a device may look hosts up from another address than it connects from.
- **`$dnsrewrite` redirects at DNS and never intercepts:** a redirect beats a block and, for the devices it applies to, interception; a name is answered as a CNAME plus the target's records asked of the upstream, never of silencio's own rules, so a redirect is one hop; only `@@||host^$dnsrewrite` lifts one, and a bypass skips it (as the filter syntax's `$dnsrewrite` defines).
- **Go, standard library first.** Third-party modules are rare, justified and confined to one package: `miekg/dns` in `dnsserver`, `modernc.org/sqlite` and `goqu` in `db`, `caarlos0/env` in `config`, `x/net/publicsuffix` in `domains`, `x/time/rate` in `limiter`, `x/sys/unix` in `dnsserver` for the socket option the standard library lacks (`SO_REUSEPORT`), `google/uuid` for the IDs of models others refer to (users so far, as strings from `uuid.NewString()`).
- **Follow established practice for networking and TLS** (CoreDNS, dnsmasq, Caddy, the RFCs) and cite it in the commit.
- **Remote rulesets are host lists blocked at DNS** (hosts files, plain domains, `||domain^`, `@@||domain^`; all else skipped): they never make silencio intercept a host, so only local rulesets decide what is decrypted, and every reload logs the hosts it starts intercepting. Their entries are one sorted table of 64-bit name hashes, not rules, so millions cost megabytes, not gigabytes.
- **CI builds each artifact once and releases what it checked:** a release runs `ci.yml` on the tagged commit, which must be on main, and publishes the image that run started; third-party actions are kept to zizmor, which audits the workflows, and gitleaks, since any action can read the job's token (as `trivy-action`'s hijacked tags showed in 2026).
- **Least privilege in the container:** the image runs as distroless `nonroot` and the binary carries only `cap_net_bind_service` as a file capability; CI starts the image to prove it binds its ports.
- **Keep the upstream DNS's blocks:** an intercepted host the upstream answers with no such name or only addresses silencio never dials gets that answer, looked up before answering, and the proxy hangs up on connections for it before the handshake (as a forwarding resolver passes the upstream's answer on).
- **Ruleset files are watched by polling a hash of their contents** (as CoreDNS's `reload` plugin does), not filesystem events, so it needs no dependency and works on bind mounts; downloads, replaced whole, are hashed by size and modification time instead; `silencio validate` checks them without serving, as `nginx -t` does.
- **Refuse a DNS loop:** the DNS server probes its upstream at startup, as CoreDNS's `loop` plugin does, and stops if the probe comes back.
- **Safe by default:** only local clients are served unless configured otherwise, and every endpoint but setup and sign-in refuses everyone until the admin signs in, and silencio will not start without an admin password hash.
- **The admin password is set as its hash,** which `silencio hash-password` prints from a password piped in (as Caddy's `hash-password` prints one, and `docker login --password-stdin` reads one), in the PBKDF2 form the database keeps and only that, so no plaintext sits in `.env` or the container's environment.
- **Sign-ins are short-lived access tokens and single-use refresh tokens,** both kept as hashes in the database and sent as `__Host-` cookies: an access token works for minutes, a refresh token is swapped for a new pair and spending one twice ends the sign-in, a sign-in ends after a day whatever is refreshed, and a changed admin password ends them all (as in the OAuth 2.0 Security BCP, RFC 9700).
- **Each edge limits every client with a token bucket,** one `limiter` per edge with its rate in `config` (as CoreDNS's `ratelimit` and BIND's response rate limiting): DNS drops, the proxy hangs up, the API answers 429, and sign-in attempts use the same limiter.
- **A bypass lets a device go around silencio, not through it unfiltered:** its lookups are forwarded with TTLs capped at a minute and its connections spliced, so ending one takes effect within a minute; a device's bypass is deleted with it by a foreign key.
- **Store counts and settings only,** never request history; the live feed stays in memory.
- **Whatever clients or rulesets choose is capped where it is kept,** by a constant in `limits`, not a setting, so every cap is reviewed in one place (as Mimir and Loki keep theirs in one `Limits`): names longer than DNS allows are never intercepted, the live feed cuts long text, each hour stores a fixed number of hosts, devices and rules, the roster, like the limiter, forgets the least recently seen when full, and a load takes at most 50,000 local rules and 10 million host-list entries, leaving out whole lists that don't fit; a cap every client shares also caps each client's part of it (as nginx's `limit_conn` sits below `worker_connections`), so one device can't use it up.
- **Nothing every request touches takes a lock that every core shares:** state on that path is striped by client, kept in a `sync.Map` or atomics, copied on write, or claimed with an atomic counter (as CoreDNS shards its cache and the LMAX Disruptor claims ring slots), and a change to it is shown with parallel benchmarks at `-cpu 1` and at every core.
- **DNS answers are cached as wire-format packets** patched for each client (as dnsdist's packet cache does), a question already being asked upstream is not asked again (as in dnsmasq), and on Linux one UDP socket for every two cores shares the port (as CoreDNS's `multisocket`, sized by load tests).
- **All database access goes through `db.Client`,** built once by `apiserver` and passed to every service that keeps state. Each entity is an interface-typed field of it (`s.dbClient.Devices.Update`), declared in `db` beside its queries, so a test can replace one with a fake; no database or driver type leaves `db` (a client of entity fields as in Mattermost's `Store.User()`, transactions as sqlc's `WithTx`).
- **Queries are built in Go with goqu and always parameterised,** so input never reaches SQL text and an optional filter adds a clause, not a method; writes batch rows into one insert.
- **Services are what a user does,** one subpackage each, in `service.go`, shaped like `db`'s entities (a `Service` interface, an unexported implementation, a `New`): every method checks the caller (`auth.RequireAdmin`) and works through `db`, so the web layer only decodes requests and encodes responses; anything that runs without a caller (event sinks, background loops, caches) lives in `core`.
- **A device is a `models.Device` everywhere outside the roster,** which holds its address, hostname and when it was last seen; the roster keeps its live copy in atomic fields, looks the hostname up when a device is first seen and again every hour, so a change shows up, and what was done for it is a metric (`services/metrics`). "Client" is kept for the sender of a network request (allowed clients, `activity.Client`) and the database client.
- **A model others refer to has a string `ID`, a UUID** (a session refers to its user); models nothing refers to keep their natural key (a device's address, a metric's hour, name and key).
- **Every foreign key has an index,** in the same migration that adds it.
- **`models` holds only types stored in the database,** each with `Validate()`, one file per model (as Gitea's `models`); whoever builds a model validates it when it needs to.
- **Errors carry a `fault.Kind`** (as Upspin's `errors`, named differently so it never shadows the standard library); the code that makes an error chooses its kind, `db` included, and the web layer maps kinds to HTTP statuses in one place.
- **Developer tools are `tool` lines in `go.mod`,** run with `go tool` (as Go 1.24 introduced), so their versions are pinned by `go.sum` and nothing is installed globally; `staticcheck` and `govulncheck` so far.
- **Layout follows go.dev's server layout:** `cmd/` + `internal/`, no `pkg/`, since silencio is an application, not a library.

## Layout

- `cmd/<binary>/` holds `main` packages, `internal/` holds everything else.
- One package per concept, named for what it provides: short, lowercase, one word where possible, no `util`, `common`, `helpers`, `types`, `base` or `misc`.
- Names explain themselves (`domains.Set.IsIntercepted`, `engine.BlocksHost`, not `steering.Table.Owns`) and don't repeat the package name (`rule.Action`, not `rule.RuleAction`). Methods that do something start with a verb, with `Get`, `Create`, `Update` and `Delete` for stored data (`GetTopHosts`, not `TopHosts`); a method that answers yes or no reads as a question: `IsIntercepted`, `HasAddr`, `AreDone`.
- Order a file's declarations: consts, vars, structs, interfaces, the implementing struct and its `New` constructor, exported methods, unexported methods, exported functions, unexported functions.
- Split files by responsibility, not one-type-per-file; avoid both huge files and many tiny ones.
- Every package has exactly one package doc comment, in its main file or in `doc.go`.
- Test fixtures live in `testdata/` next to the test that uses them.
- Create a package only when there is code for it; never commit an empty placeholder.
- Export only what another package uses; everything else starts lowercase.

## Code style

- **Comments are one sentence max**, package docs included. If it needs more, the name or structure is wrong, or it belongs in this file.
- Interfaces are declared by the package that uses them, kept small, and implemented elsewhere (the exception is `db`'s entity interfaces, see Decisions). Accept interfaces, return concrete types, and don't define an interface until a second implementation or a test needs it.
- No package-level mutable state and no `init()` registration; dependencies are passed in, and `transform/builtin` lists every transform format explicitly.
- Settings are read only in `internal/apiserver/config` (from the environment and `.env`, declared once as tagged `Config` fields); other packages take what they need in their own `Config`. A new setting goes in its table, `examples/silencio.env` (a test checks) and the README.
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
- The web UI speaks to someone who isn't an engineer: plain words (sites, blocked, cleaned, let through), and technical fields folded away; the API keeps its own names.
- The web UI's JavaScript is tested with node's built-in runner (`node --test`), no npm packages; tests are `*.test.mjs` files in `internal/webui/`, outside `static/` so they are never embedded.
- Benchmarks live in each package's `bench_test.go` and cover the paths a client waits on, each with a baseline where one exists. `make test` never runs them; `make bench` does, and a speed-up is shown with `benchstat`, not single runs.

## Where changes go

| Change                    | Touches                                                                                                                  |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| A site changed its format | that site's ruleset, never this repo                                                                                     |
| New body edit             | one file in `internal/transform/<format>/` + one line in that package's `Register` (see below)                           |
| New body format           | new `internal/transform/<format>/` package with its own `Register` + one line in `internal/transform/builtin/builtin.go` |
| New match condition       | `internal/rule/match.go` + modifier parsing in `internal/ruleset/ruleset.go` + `docs/RULESETS.md`                        |
| Ruleset format change     | `docs/RULESETS.md` + `examples/rulesets/example.txt` (a test loads every example and fails on skipped lines)             |
| New dependency            | justify why the standard library isn't enough, confine it to one package, add it under [Decisions](#decisions)           |
| TLS/HTTP behaviour        | `internal/proxy`                                                                                                         |
| Web UI page               | `internal/webui/static/` + that page's guide in `docs/pages/`                                                            |

A new body edit's file holds an unexported type implementing `rule.Transform` and a `newX(value string) (rule.Transform, error)` constructor that parses the modifier value (use `transform.ParseOptions` for `key=value;…` options) and fails on anything invalid. Add table tests with synthetic bodies beside it, a line in `examples/rulesets/example.txt`, and a row in `docs/RULESETS.md`.

## Commands

```sh
make test    # go test -race ./..., then the web UI's node --test
make bench   # benchmarks only, -count 10 for benchstat; BENCH=<regexp> picks some
make lint    # go vet, staticcheck, gofmt, go mod tidy and prettier checks
make vuln    # govulncheck: known vulnerabilities in the code silencio calls
make fmt     # gofmt + prettier on every .md file
make build   # bin/silencio
make run     # build and serve
make ui      # preview the web UI with fake data (needs node)
make docker  # build the container image; deploy/compose.yaml runs it
```

Markdown is formatted with prettier through `npx`; run `make fmt` after editing any `.md` file. To debug, use the "serve" launch configuration in `.vscode/launch.json`.

`make test` and `make lint` pass before every commit.

## Dependencies and pins

Everything is pinned: GitHub Actions by commit SHA, container base images by digest, Go modules by `go.sum`. Dependabot waits seven days before proposing a new version; do not shorten that except for a security fix.

## Releases

Pushing a tag like `v1.2.3` runs `.github/workflows/release.yml`, which runs `ci.yml` on the tagged commit (it must be on main), builds the archives, pushes the image CI built to ghcr.io, attests provenance for both and creates the release with its `CHANGELOG.md` section; every stable version needs a changelog entry. Keep workflows on `permissions: {}` with read access granted per job.

## Private notes

If `local/` exists (gitignored), it holds private rulesets for real sites in `local/rulesets/`. Never move its contents into committed files.
