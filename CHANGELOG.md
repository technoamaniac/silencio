# Changelog

All notable changes to silencio. The format follows [Keep a Changelog](https://keepachangelog.com/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Removed

- Certificate-pinning detection and pass-through, with the Devices section and `/api/pinned`, the `passthrough` counter and the Live and Overview entries for it. An app that pins a certificate now fails for any host a ruleset names.

### Added

- A device that looked up intercepted hosts but never had any HTTPS decrypted gets a "No decrypted traffic" warning on the Devices page, which usually means it doesn't trust the certificate.
- The Live detail sheet shows more of each request: protocol, user agent, the reply (status and content type, or silencio's own answer for a blocked request), how long the upstream took, a rewritten body's size before and after, and each rewrite rule that changed it with how much it removed.
- The Rulesets page checks a domain: type one (or paste an address) and it says whether silencio intercepts it and which rulesets cover it, from `GET /api/check`; `/api/rulesets` reports host counts, not lists.
- First public version: DNS-steered TLS filtering with declarative rulesets, a web UI over HTTPS, and a container image.
- Subscription status on the Rulesets page: the admin sees each subscribed URL with when it was last checked and changed, its size and the last error, and can check them all now (`GET /api/subscriptions`, `POST /api/subscriptions/update`). Everyone else sees a "From a subscription" badge (`source` in `/api/rulesets`), never the URL.

### Changed

- A subscribed ruleset without a `! Title:` line is named "Subscription" plus its hash instead of the last part of its URL, which could hold an access token.
