# Changelog

All notable changes to silencio. The format follows [Keep a Changelog](https://keepachangelog.com/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.12.0] - 2027-01-01

### Added

- **Rate limits per device:** the DNS, HTTPS and API limits count each IPv6 address on its own, as a home network gives every device the same /64; sign-in attempts still count the /64 as one. Once 10,000 clients are active, new ones share one allowance.
- **Redirects:** `||host^$dnsrewrite=name` or `=address` in a local ruleset answers lookups of a site with another name or address, for every device or those `$client` names, without decrypting it; `@@||host^$dnsrewrite` turns them off. The live feed shows these lookups as `redirected`, and checking a site names the rule (`redirected` in `GET /api/check`).
- **`$client` at DNS:** `||host^$client=…` blocks a whole site at DNS for the devices it names, so their apps that pin certificates are blocked too, and `@@||host^$client=…` lifts a block at DNS for those devices alone.
- **Ruleset limits:** at most 100 remote rulesets, listing 10 million sites in all; a list past that isn't loaded, and the rulesets page says so (`dropped` in `GET /api/rulesets`). Local rulesets hold at most 50,000 rules. Remote rulesets now load in the order their URLs are listed.
- **Connection limits:** the proxy holds at most 10,000 connections at once, 1,000 from one device, and DNS over TCP 1,000, 100 from one device, closing new ones past that; responses being edited hold at most 256 MiB together, 64 MiB for one device, and one past that is sent on unedited. DNS over TCP closes connections from clients it doesn't serve at once.

### Changed

- **Remote rulesets are lists of sites blocked at DNS:** hosts files, plain domains, `||domain^` and `@@||domain^`. They never make silencio decrypt a site, and other lines are skipped and counted (`skippedCount` in `GET /api/rulesets`). Lists of millions of sites fit in a few hundred megabytes, and downloads of up to 256 MiB go straight to disk.
- **API:** `POST /api/rulesets/refresh` answers 202 at once, and `GET /api/rulesets/status` says `updating` until it finishes. `GET /api/check` names the entry that blocks a site as `blocked`, apart from the rulesets that intercept it.
- **Web UI:** describes what happened without naming silencio each time; the live feed's "sent to silencio" is now "sent for filtering".

### Removed

- **`SILENCIO_TRUSTED_REMOTE_RULESETS`:** only local rulesets edit response bodies. Delete it from `.env`, or silencio won't start.

## [0.11.0] - 2027-01-01

### Added

- **Reload without signals:** changed ruleset files load within 30 seconds, and downloaded ones as soon as they arrive. The rulesets page says when a change didn't load (`GET /api/rulesets/status`), and **Update rulesets** reloads them too.
- **`silencio validate`:** checks ruleset files, or the settings and local rulesets, without starting, and exits 1 on any problem.
- **DNS blocking:** a `||host^` rule without `$method` or `$client` is answered at DNS with `0.0.0.0` and `::`, so devices never connect, even apps that pin certificates. The live feed shows these lookups as `denied` (`dnsDenied` in `GET /api/metrics`).
- **Rules that stopped working:** the rulesets page flags body-editing rules that ran 20+ times this week and removed nothing (`stale` in `GET /api/rulesets`).
- **Top rules:** the overview lists the rules that matched the most requests (`topRules` in `GET /api/metrics`).
- **Live feed:** an event lists every body-editing rule that ran on it, and **What these mean** explains every label.
- **Bypass:** every device, or one, can bypass silencio for 5 minutes, an hour or until ended, from the overview's shield or the devices page (`/api/bypasses`). A red note on every page says while every device does, and the live feed shows their lookups as `bypassed`.
- **Page guides:** [docs/pages/](docs/pages/) explains each web UI page in plain words.

### Changed

- **API:** `POST /api/remote-rulesets/refresh` is now `POST /api/rulesets/refresh`, which also reloads changed ruleset files.
- **Events:** `rule` is only the rule that decided the request; `applied` is now `rewriteRules`.
- **About:** a new tagline, and **Docs** links to every guide instead of the ruleset format alone.
- **Rulesets page:** what needs a look in a ruleset is one chip beside its name that opens to the details, not a box each; ignored lines alone stay grey.
- **Overview:** top cards hold 50 entries, up from 6, and scroll.
- **Overview:** each number has an (i) saying what it counts; DNS lookups has its own tile, and how many sites your rulesets name moved into the line below the tiles.
- **Web UI:** plain words throughout: emptied (an empty reply) and cut off (a network error) instead of blocked and aborted, cleaned, let through, sent to silencio, sites. The live feed's sheet leads with what each rule did, gives each rule a Copy button and folds technical fields away.

## [0.10.0] - 2026-12-30

### Added

- **About:** the web UI's sidebar, and its top bar on phones, open an About dialog, which now holds the version and address the sidebar showed, with the version linked to its GitHub release (or, for a build from source, its commit), links to the source, the ruleset guide and issues, and the copyright, up to the current year, and license.

## [0.9.0] - 2026-12-30

### Changed

- **Admin password (breaking):** `SILENCIO_ADMIN_PASSWORD` is replaced by `SILENCIO_ADMIN_PASSWORD_HASH`, so `.env` and the container's environment no longer hold the password itself. Make the hash with `read -rs PASSWORD; printf '%s\n' "$PASSWORD" | silencio hash-password`, or with Docker `… | docker run --rm -i ghcr.io/technoamaniac/silencio hash-password`, and put it in single quotes so docker compose leaves its `$` signs alone. silencio refuses to start until it is set to a hash `hash-password` made, or while the old setting is still there, and the switch signs the admin out once.
- **Image:** its entrypoint is `/silencio`, with `serve` as the default command, so `docker run` can run the others, such as `hash-password`.

### Security

- **Storage a device can't fill:** a device on the network could make silencio store without limit: every new host name it sent for a blocked site, over a single connection, became a row in `silencio.db`, names of up to 1 MB were kept whole there and in the live feed, and every source address a DNS query claimed became a saved device. Now host names longer than DNS allows (253 bytes) are never intercepted, the live feed keeps at most 1 KB of each host, method, path, user agent and content type, each hour stores at most 1,000 blocked hosts and 1,000 devices, the first seen, while totals still count everything, and silencio keeps at most 10,000 devices, forgetting the least recently seen half at the hourly refresh when full.
- **Certificate check:** `check.silencio.internal`, which the setup page asks to test that a device trusts silencio, let any website read its answer, a fingerprint unique to each install, so a site could tell that a device's traffic is intercepted and recognise the network. Now only the web UI's own pages may read it.
- **DNS:** a query forwarded upstream carries a new random ID instead of the one the device chose, and a reply about another question is refused, as RFC 5452 asks, so a device on the network can't make it easier to forge an answer that silencio would cache for every device.
- **Sign-in:** a link to the sign-in page whose `next` path starts with `/.//`, or another path a browser reads as `//`, can no longer send the admin to another site after signing in.

## [0.8.3] - 2026-12-16

### Changed

- **Releases:** published only from commits on main, after every check a commit on main passes, and the container image published is the one those checks started.

## [0.8.2] - 2026-12-16

### Security

- **Go 1.27.5 and golang.org/x/net 0.64.0:** fixes CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049 and CVE-2026-97053 in the standard library and x/net that 0.8.1 was built with.

## [0.8.1] - 2026-12-16

### Changed

- **Hosts your upstream DNS blocks stay blocked:** when the upstream answers a ruleset host with `0.0.0.0`, `::` or no such name, devices get that answer instead of silencio's address, and a device still holding silencio's address is hung up on before the TLS handshake, instead of getting a 502 and a warning for every request. silencio now looks up an intercepted host before answering for it, so on a cache miss the answer waits one upstream round trip.
- **Captures:** each start saves into its own folder in `SILENCIO_CAPTURE_DIR`, named for when it started, and deletes folders more than a week old; when silencio runs as root, the folders and files go to the directory's owner, so you can open them.
- **Compose:** `deploy/compose.yaml` caps the container's log at three 10 MB files.

### Fixed

- **Logs:** a request the device cancels, as a video player does when seeking, is no longer logged as `upstream request failed … context canceled`.
- **Captures:** with `SILENCIO_CAPTURE_DIR` set, responses stream to devices as they arrive instead of after silencio has read them whole, so video no longer stalls; a copy is saved once the response ends, and two identical responses in the same millisecond are both kept, the second as `-2`, instead of one failing to save.

## [0.8.0] - 2026-12-04

### Changed

- **Busy networks:** counting, rate limiting, naming devices and recording activity no longer make CPU cores wait for each other, so silencio uses every core it is given.
- **DNS:** answers from the cache are kept as ready-made packets, served in about half the time with a third less memory, and a name many devices ask for at once is asked upstream only once.
- **DNS on Linux:** silencio reads queries on one UDP socket for every two CPUs it may use, sharing the port, which raised the most lookups a second on six cores from about 150k to about 255k.
- **Compose:** `deploy/compose.yaml` limits silencio to two CPUs, which Go and silencio size themselves to; raise `cpus` for a busier network.
- **Captures:** `SILENCIO_CAPTURE_DIR` files are named after the host and the whole path, without the query, so each one says which endpoint it came from.

### Fixed

- **Devices:** the Forget button no longer crowds the day's counts on wide screens.
- **Live feed:** on a busy network a tab no longer falls behind and gets cut off; events arrive in batches at most every 10 ms, and opening the page replays the latest 2,000, as many as it keeps.

## [0.7.0] - 2026-12-04

### Changed

- **Days follow your time zone:** the overview and the devices page ask for days in the browser's time zone (a `tz` query on `/api/metrics` and `/api/devices`), so today's bar is your today, not the server's UTC day. Without `tz` the server's zone is used as before.
- **Overview:** today's bar updates every 30 seconds while the page is open, and the 24 h chart labels use am/pm.
- **Times:** the live feed and its detail sheet show 12-hour times.
- **Live feed:** DNS and HTTPS rows read alike, with a duration in the detail column and shorter DNS explanations in the detail sheet.
- **Layout:** content is centred on wide screens, the phone tab bar is taller, and the devices list keeps its columns aligned.

### Fixed

- **Overview:** the 7 d chart's day labels no longer run together on phones, and signed-out visitors no longer hit a script error.
- **Live feed:** a long device name no longer widens the page on phones.

## [0.6.0] - 2026-12-04

### Changed

- **Live feed:** each event shows whether it is HTTPS or DNS, and the Show menu lists every action under HTTPS requests or DNS lookups with its own count. DNS lookups start hidden, `?hide=` takes action names, and `?dns=1` is gone.
- **DNS actions:** a lookup for a ruleset host is now `steered`, not `intercepted`, so it isn't mistaken for an HTTPS action.
- **Wording:** the live feed's detail sheet, the rulesets domain check, the overview chart title and a few other texts explain what silencio did in plain words, and the "DNS queries" tiles are now "DNS lookups".
- **Freeze:** the live feed's Pause button is now Freeze and Unfreeze, since it holds the view while silencio keeps working and recording.

### Fixed

- **Live feed:** the counts, device list and "History since" line update while every new event is hidden by a filter.

## [0.5.0] - 2026-12-04

### Added

- **Health check:** `silencio health` exits 0 when the HTTPS, DNS and web listeners accept connections, and `deploy/compose.yaml` uses it as the container's health check, since the image has no shell or `wget`.

## [0.4.0] - 2026-12-04

### Added

- **Named root certificate:** a new root is called `Silencio (<host name>)`, so several can be told apart on a device. `SILENCIO_CA_NAME` sets another name. A root that already exists keeps its name: delete `ca.pem` and `ca-key.pem` in the data directory to get a new one, and every device then has to install it again.

### Changed

- **Setup page:** the iPhone steps say that iOS marks the profile Not Verified, which is expected, and which certificate to switch on in Certificate Trust Settings.

## [0.3.0] - 2026-12-04

### Added

- **Per-device rules:** `$client` limits a rule to devices by address, CIDR range or hostname, or to all but those with `~`. Hostnames come from the roster's reverse DNS lookups, so a DHCP change needs no reload.
- **Nested entries:** the `field` of `$protobuf-drop-entries` can be a dotted path, so entries below the top level, such as a menu's tabs, can be removed.

### Fixed

- **Setup check:** the setup page no longer says a device is ready when it uses another silencio for DNS; it says so, and asks for this silencio's address to be set.

## [0.2.0] - 2026-12-03

### Added

- **Container image:** each release publishes `ghcr.io/technoamaniac/silencio` for amd64 and arm64, with build provenance, and `deploy/compose.yaml` runs it.

## [0.1.0] - 2026-12-03

Initial release.

### Added

- **DNS-steered filtering:** devices use silencio as their DNS server. It answers the hosts named in rulesets with its own address and forwards every other lookup to the upstream DNS, caching the answers.
- **TLS interception:** the proxy decrypts only ruleset hosts with its own root CA, blocks requests or rewrites response bodies, and re-encrypts them. If a rewrite fails, the original response goes through.
- **Declarative rulesets:** adblock-style filter lists, plus modifiers that edit protobuf and JSON bodies by field or path.
- **Remote rulesets:** `SILENCIO_REMOTE_RULESETS` lists HTTPS URLs that are downloaded, checked for changes every `SILENCIO_REMOTE_REFRESH_INTERVAL` and saved in `rulesets/remote/`, with how each check went kept in the database. They may only block: body edits need `SILENCIO_TRUSTED_REMOTE_RULESETS`, and every reload logs the hosts it starts intercepting.
- **No open relay:** HTTPS for a host silencio doesn't intercept is closed, except for an hour after a reload stops intercepting it.
- **Loop detection:** at startup silencio sends a random probe upstream, as CoreDNS's `loop` plugin does, and stops if the upstream DNS sends it back.
- **Web UI over HTTPS:** a setup page and the root certificate download for everyone on the network. The admin also sees the overview, live feed, devices, rulesets (with a domain checker) and remote rulesets, and can refresh them now.
- **A stored admin:** `SILENCIO_ADMIN_USERNAME` and `SILENCIO_ADMIN_PASSWORD` are required and silencio will not start without them. The password is saved as a hash, and changing it ends every sign-in.
- **Short-lived sign-ins:** a 15-minute access token and a single-use refresh token, kept as hashes and sent as `__Host-` cookies. A sign-in ends after a day whatever is refreshed, using a spent refresh token ends it early, and at most ten are kept per user. Sign-in attempts are limited to ten at once and ten a minute per client address, and a right password clears them.
- **Rate limits:** `SILENCIO_DNS_RATE`, `SILENCIO_HTTPS_RATE` and `SILENCIO_API_RATE` limit each client address (an IPv6 /64 counts as one) with a token bucket: DNS queries over it get no reply, HTTPS connections are closed and API requests get 429.
- **Admin-only API:** every `/api` endpoint except `status` and `session` refuses everyone until the admin signs in.
- **Counts, not history:** per-hour counts and each device's hostname and last-seen time are kept in SQLite for 30 days; the live feed stays in memory.
- A container image that runs as an unprivileged user, and a compose file.

[Unreleased]: https://github.com/technoamaniac/silencio/compare/v0.12.0...HEAD
[0.12.0]: https://github.com/technoamaniac/silencio/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/technoamaniac/silencio/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/technoamaniac/silencio/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/technoamaniac/silencio/compare/v0.8.3...v0.9.0
[0.8.3]: https://github.com/technoamaniac/silencio/compare/v0.8.2...v0.8.3
[0.8.2]: https://github.com/technoamaniac/silencio/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/technoamaniac/silencio/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/technoamaniac/silencio/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/technoamaniac/silencio/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/technoamaniac/silencio/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/technoamaniac/silencio/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/technoamaniac/silencio/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/technoamaniac/silencio/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/technoamaniac/silencio/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/technoamaniac/silencio/releases/tag/v0.1.0
