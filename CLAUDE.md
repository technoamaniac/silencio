# silencio

A generic TLS content filter in Go. It intercepts traffic for the hosts named in Adblock Plus–style rulesets, decrypts it with its own CA, and blocks requests or rewrites response bodies. The code knows no sites; all site knowledge lives in user rulesets.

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
  cmd/silencio                                  main: reads the settings and starts apiserver
  apiserver  config                             wiring: config → components → listeners
  dnsserver  proxy  webui                       edges: talk to clients
  services/*                                    what a user does, one subpackage per service (devices, metrics): check the caller, validate, use db
  core/*                                        everything else that runs: recorder (counts), roster (hostnames, last seen); no caller, used by edges and services
  auth                                          the caller of a request, carried in its context
  db                                            the database client: the only code that runs queries
  models                                        the types stored in the database, each with Validate
  certauthority  resolver  subscription  rulebook   infrastructure: implement interfaces the edges and engine declare
  ruleset  transform/*                          turn ruleset files into rules
  activity  capture                             events: what silencio did, in memory and streamed; debug dumps of responses
  engine                                        decisions: what to do with each request and response
  rule                                          the model: Rule, Match, Action, Transform
  domains  iprange  atomicfile  fault           host and address matching; crash-safe file writes; errors with a Kind
```

| Package              | One job                                                                    |
| -------------------- | -------------------------------------------------------------------------- |
| `domains`            | Host-name matching: the set of hosts silencio intercepts, public suffixes  |
| `iprange`            | Address ranges for allowed clients, trusted proxies and never-dialled IPs  |
| `rule`               | The model: `Rule`, `Match`, `Action`, `Transform`                          |
| `engine`             | Decides each request's action and rewrites matching responses              |
| `ruleset`            | Parses Adblock Plus–style filter lists into rules                          |
| `transform`          | Registry of body-editing modifiers by name                                 |
| `transform/protobuf` | `$protobuf-*` modifiers, by field number without `.proto` files            |
| `transform/jsonbody` | `$json-*` modifiers (not `json`, which would shadow `encoding/json`)       |
| `certauthority`      | Root CA and cached leaf certificates                                       |
| `proxy`              | Reads SNI, splices or decrypts, runs the engine, forwards upstream         |
| `resolver`           | Real addresses of intercepted hosts from the upstream DNS servers          |
| `dnsserver`          | Answers intercepted hosts with silencio's address, forwards the rest       |
| `rulebook`           | The loaded rulesets; `Reload` swaps them atomically                        |
| `subscription`       | Downloads ruleset URLs on a schedule, validated, and tells `rulebook`      |
| `apiserver`          | Fills host-dependent defaults, builds every component and runs them        |
| `apiserver/config`   | `SILENCIO_*` settings parsed from the environment and a `.env` file        |
| `webui`              | Web UI and its JSON API                                                    |
| `activity`           | `Event` and the `Log` that numbers, keeps and streams them                 |
| `services/devices`   | The admin's view of devices: list and forget                               |
| `services/metrics`   | The admin's view of counts: snapshots, top hosts and devices, today's use  |
| `core/roster`        | Devices seen: live reverse-lookup hostnames, and when each was last seen   |
| `core/recorder`      | Counts events by hour in memory and saves them, keeping 30 days            |
| `auth`               | `Caller` of a request, carried in its context                              |
| `capture`            | Opt-in debug dumps of intercepted response bodies                          |
| `db`                 | `Client`: opens the SQLite database, runs migrations, one field per entity |
| `models`             | Types stored in the database, each with `Validate()`                       |
| `fault`              | Errors with a `Kind` callers act on                                        |
| `atomicfile`         | Writes files so readers never see half of one                              |

Request lifecycle: `dnsserver` answers for owned names and forwards the rest → `proxy` reads SNI and splices, closes or issues a leaf → `engine.ActionFor` returns `Allow`, or the first matching blocking rule's action (`Abort` = drop the connection, `Block` = empty response) → `resolver` finds the real server → if `engine.WillRewrite`, the proxy buffers the body and `engine.RewriteResponse` runs every matching rewrite rule in order.

Principles:

- **Fail open at runtime:** if decoding, buffering or a transform fails, the original response is forwarded untouched and a warning is logged.
- **Fail loud at startup:** a misused silencio modifier or a body-editing rule without a `||host` anchor stops the load. Standard filter syntax silencio doesn't support, or a rule that would intercept a whole public suffix, is skipped and reported, so existing lists still load.
- **Immutable runtime state:** the engine and domain set are built once; a reload builds new ones and swaps them atomically, keeping the old ones if the new fail to load.
- **Every block or rewrite logs** `ruleset`, `rule` and `action`, or the applied rules and `removed`.
- **Decide before connecting:** the proxy connects upstream only after the request decision, and never to silencio's own, loopback, private or link-local addresses.
- **Look like the network failing:** an aborted request drops the connection, as some apps only then fall back.
- **Stream what isn't rewritten,** so media passes through without buffering.
- **Scope rewrite rules to exact paths:** the same field numbers mean different things on different endpoints.

## Decisions

- **Traffic is steered by DNS, with each device using silencio as its DNS server,** not router rules or client proxy settings, so silencio needs nothing from the router and only declared hosts reach it.
- **Behaviour lives in rulesets; code provides generic transforms.** Rulesets are Adblock Plus–style filter lists, so existing network rules work unchanged and a site change needs no release.
- **Go, standard library first.** Third-party modules are rare, justified and confined to one package: `miekg/dns` in `dnsserver`, `modernc.org/sqlite` and `goqu` in `db`, `caarlos0/env` in `config`, `x/net/publicsuffix` in `domains`.
- **Follow established practice for networking and TLS** (CoreDNS, dnsmasq, Caddy, mitmproxy, the RFCs) and cite it in the commit.
- **Safe by default:** only local clients are served unless configured otherwise, and admin endpoints refuse everyone until an admin password is set.
- **Store counts and settings only,** never request history; the live feed stays in memory.
- **All database access goes through `db.Client`,** built once by `apiserver` and passed to every service that keeps state. Each entity is an interface-typed field of it (`s.dbClient.Devices.Update`), declared in `db` beside its queries, so a test can replace one with a fake; no database or driver type leaves `db` (a client of entity fields as in Mattermost's `Store.User()`, transactions as sqlc's `WithTx`).
- **Queries are built in Go with goqu and always parameterised,** so input never reaches SQL text and an optional filter adds a clause, not a method; writes batch rows into one insert.
- **Services are what a user does,** one subpackage each, in `service.go`, shaped like `db`'s entities (a `Service` interface, an unexported implementation, a `New`): every method checks the caller, validates and works through `db`, so the web layer only decodes requests and encodes responses; anything that runs without a caller (event sinks, background loops, caches) lives in `core`.
- **A device is a `models.Device` everywhere,** which holds only its address and when it was last seen; its hostname is looked up live (cached for minutes) so a change shows up, never stored, and what was done for it is a metric (`services/metrics`). "Client" is kept for the sender of a network request (allowed clients, `activity.Client`) and the database client.
- **`models` holds only types stored in the database,** each with `Validate()`, one file per model (as Gitea's `models`); input is validated there, not by database constraints.
- **Errors carry a `fault.Kind`** (as Upspin's `errors`, named differently so it never shadows the standard library); the code that makes an error chooses its kind, `db` included, and the web layer maps kinds to HTTP statuses in one place.
- **Layout follows go.dev's server layout:** `cmd/` + `internal/`, no `pkg/`, since silencio is an application, not a library.

## Layout

- `cmd/<binary>/` holds `main` packages, `internal/` holds everything else.
- One package per concept, named for what it provides: short, lowercase, one word where possible, no `util`, `common`, `helpers`, `types`, `base` or `misc`.
- Names explain themselves (`domains.Set.Contains`, `engine.ActionFor`, not `steering.Table.Owns`) and don't repeat the package name (`rule.Action`, not `rule.RuleAction`). Methods that do something start with a verb, with `Get`, `Create`, `Update` and `Delete` for stored data (`GetTopHosts`, not `TopHosts`).
- Order a file's declarations: consts, vars, structs, interfaces, the implementing struct and its `New` constructor, exported methods, unexported methods, exported functions, unexported functions.
- Split files by responsibility, not one-type-per-file; avoid both huge files and many tiny ones.
- Every package has exactly one package doc comment, in its main file or in `doc.go`.
- Test fixtures live in `testdata/` next to the test that uses them.
- Create a package only when there is code for it; never commit an empty placeholder.
- Export only what another package uses; everything else starts lowercase.

## Code style

- **Comments are one sentence max**, package docs included. If it needs more, the name or structure is wrong, or it belongs in this file.
- **Avoid lots of small functions.** Inline one-use or two-line helpers so code reads top to bottom; extract only to remove real duplication or name a meaningful step.
- Interfaces are declared by the package that uses them, kept small, and implemented elsewhere (the exception is `db`'s entity interfaces, see Decisions). Accept interfaces, return concrete types, and don't define an interface until a second implementation or a test needs it.
- No package-level mutable state and no `init()` registration; dependencies are passed in, and `apiserver` lists every transform format explicitly.
- Settings are read only in `internal/apiserver/config` (from the environment and `.env`, declared once as tagged `Config` fields); other packages take plain values. A new setting goes in its table, `examples/silencio.env` (a test checks) and the README.
- **Structs are passed and returned by pointer** (inputs like `GetDevicesInput`, models, results like `Snapshot`, and slices of them), so a call site reads `&Input{...}`; plain values stay for small things like an address or a time, and for `activity.Event` on the hot path.
- A constructor builds its parts in local variables and creates the struct once, in its return, rather than assigning fields as it goes.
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
- Benchmarks live in each package's `bench_test.go` and cover the paths a client waits on, each with a baseline where one exists. `make test` never runs them; `make bench` does, and a speed-up is shown with `benchstat`, not single runs.

## Where changes go

| Change                    | Touches                                                                                                             |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| A site changed its format | that site's ruleset, never this repo                                                                                |
| New body edit             | one file in `internal/transform/<format>/` + one line in that package's `Register` (see below)                      |
| New body format           | new `internal/transform/<format>/` package with its own `Register` + one line in `internal/apiserver/transforms.go` |
| New match condition       | `internal/rule/match.go` + modifier parsing in `internal/ruleset/ruleset.go` + `docs/RULESETS.md`                   |
| Ruleset format change     | `docs/RULESETS.md` + `examples/rulesets/example.txt` (a test loads every example and fails on skipped lines)        |
| New dependency            | justify why the standard library isn't enough, confine it to one package, add it under [Decisions](#decisions)      |
| TLS/HTTP behaviour        | `internal/proxy`                                                                                                    |

A new body edit's file holds an unexported type implementing `rule.Transform` and a `newX(value string) (rule.Transform, error)` constructor that parses the modifier value (use `transform.ParseOptions` for `key=value;…` options) and fails on anything invalid. Add table tests with synthetic bodies beside it, a line in `examples/rulesets/example.txt`, and a row in `docs/RULESETS.md`.

## Commands

```sh
make test    # go test -race ./...
make bench   # benchmarks only, -count 10 for benchstat; BENCH=<regexp> picks some
make lint    # go vet, gofmt, go mod tidy and prettier checks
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

Pushing a tag like `v1.2.3` runs `.github/workflows/release.yml`, which tests, builds, attests provenance and creates the release with its `CHANGELOG.md` section; every stable version needs a changelog entry. Keep workflows on `permissions: {}` with read access granted per job.

## Private notes

If `local/` exists (gitignored), it holds private rulesets for real sites in `local/rulesets/`. Never move its contents into committed files.
