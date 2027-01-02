# Rulesets

A local ruleset is an adblock-style filter list: one rule per line, `!` for comments. Existing network filter lists work as they are, and silencio adds modifiers that edit response bodies. See [examples/rulesets/example.txt](../examples/rulesets/example.txt). Remote rulesets are simpler: see [Remote rulesets](#remote-rulesets).

```
! Title: Example
||example.com/ads^
||example.com/beacon^$redirect=nooptext
@@||example.com/ads/required.js
||api.example.com/v1/item^$protobuf-drop=7|12.3
```

The hosts silencio intercepts are the ones named by `||host` anchors in blocking and body-editing rules; exceptions and [redirects](#redirects) never add a host. silencio's DNS server answers them with its own address and forwards every other lookup, so other hosts never reach its proxy, and requests on an intercepted host that match no rule are forwarded unchanged. A request is checked only against the rules for its host and the rules without a `||host` anchor, so large lists stay fast; end the host with `^`, `/` or `:` (`||example.com^`), since `||example.com` alone also matches hosts such as `example.community` and is checked on every request. A `! Title:` line names the ruleset in logs, otherwise the file name is used.

## Patterns

Each rule's pattern is matched against the full URL, such as `https://api.example.com/v1/item?id=1`, ignoring case.

| Syntax     | Meaning                                                          |
| ---------- | ---------------------------------------------------------------- |
| `\|\|host` | the host or any subdomain, at the start of the URL               |
| `\|`       | at the start: the URL begins here; at the end: the URL ends here |
| `*`        | any characters                                                   |
| `^`        | a separator (`/`, `?`, `:`, `&`, `=` …) or the end of the URL    |
| other      | matched literally anywhere in the URL                            |

## Actions

| Rule                            | Effect                                                                                |
| ------------------------------- | ------------------------------------------------------------------------------------- |
| `pattern`                       | drop the connection, so the client sees a network error and may fall back             |
| `pattern$redirect=nooptext`     | answer with an empty response                                                         |
| `@@pattern`                     | exception: never block this, whatever the order of rules                              |
| `\|\|host/path$<body modifier>` | forward, then edit the response body; every matching body rule applies, in file order |
| `\|\|host^$dnsrewrite=…`        | answer lookups of the site with another name or address; see [Redirects](#redirects)  |

`||host^` alone, without `$method`, is blocked at DNS: silencio answers `0.0.0.0` and `::`, so devices never connect, even apps that pin certificates. With `$client`, only the devices it names are blocked at DNS, by the address they look sites up from; a device named by hostname is matched once silencio has learned its name, moments after its first lookup, and the proxy blocks it until then. An exception or `$redirect` rule that names the host or a parent keeps it in the proxy, whichever devices it applies to, as a device may look sites up from another address than it connects from; one that names no host, such as `@@/ok/`, doesn't.

Rules that edit bodies must start with `||host`, so they only ever touch that host, and should name the exact path: the same field numbers mean different things on different endpoints.

## Modifiers

Modifiers follow the last `$`, separated by commas. Escape a literal `,` or `$` in a value as `\,` or `\$`. Lists inside a value use `|`, and options use `key=value` separated by `;`.

| Modifier                                                                 | Effect                                                                                                                                                                                                                                                                                                                                                  |
| ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `$method=post\|put`, `$method=~get`                                      | only these methods, or any method but these                                                                                                                                                                                                                                                                                                             |
| `$client=192.168.1.20\|10.0.0.0/24\|alice-phone`, `$client=~alice-phone` | only requests from these devices, or from any device but these; a device is an address, a CIDR range or a hostname, which also matches its qualified name (`alice-phone` matches `alice-phone.lan`)                                                                                                                                                     |
| `$redirect=nooptext`                                                     | answer with an empty response instead of dropping the connection                                                                                                                                                                                                                                                                                        |
| `$protobuf-drop=7\|12.3`                                                 | remove every field at these paths (`12.3` = field 3 inside field 12)                                                                                                                                                                                                                                                                                    |
| `$protobuf-drop-entries=field=2;has=1.50.16;contains=/a/\|/b/`           | remove entries of repeated field 2 (a number, or a dotted path such as `4.1.1` for nested ones) that have the nested field `has` or contain any `contains` marker (at least 4 characters); set either or both                                                                                                                                           |
| `$protobuf-prune-items=element=100;type=2.1;types=9001\|9002`            | an element is any field 100; its type is the number of the first length-delimited field at path `type` inside it. Removes list items made only of ad-typed elements when a sibling item isn't, then any ad-typed element left. With `contains=a\|b`, an element of a listed type only counts when it holds one of these markers (at least 4 characters) |
| `$json-prune=keys=ads;items=promoted;wrappers=item.content`              | remove `keys` anywhere, and list items that are a single-key object with an `items` key, directly or at the end of a `wrappers` path                                                                                                                                                                                                                    |

A hostname comes from the reverse DNS lookup silencio makes for each device, so a hostname rule applies once that lookup has an answer and never to a device whose network gives it no name; use its address for those.

## Redirects

`$dnsrewrite` answers lookups of a site and its subdomains at DNS, so devices connect elsewhere and nothing is decrypted, such as a search site's safe version:

```
||search.example.com^$dnsrewrite=safe.search.example.com
||tracker.example.net^$dnsrewrite=192.0.2.1,client=kids-tablet
@@||www.search.example.com^$dnsrewrite
```

- A name is answered as a CNAME to it, followed by its records from your usual DNS, for every record type. An address answers `A` or `AAAA` lookups, and others get no records. Answers last a minute at most.
- When several rules match, the first that gives a name wins; otherwise every matching address is answered.
- A rule never redirects a lookup of its own target or the target's subdomains, so a site can be sent to one of its subdomains.
- A redirect comes before a block, and before interception for the devices it applies to, which never reach the proxy. Only `@@||host^$dnsrewrite` turns redirects off; a plain exception doesn't.
- Only `||host^` with at most `$client`; anything else stops the load. Response codes such as `NXDOMAIN`, and the `NOERROR;…` form, are skipped.
- A device bypassing silencio, or using its own encrypted DNS, isn't redirected.

## Remote rulesets

A remote ruleset, downloaded from a URL in `SILENCIO_REMOTE_RULESETS`, is a list of sites to block at DNS. It never makes silencio decrypt a site, so only local rulesets decide what is decrypted.

| Line                                                     | Effect                                                               |
| -------------------------------------------------------- | -------------------------------------------------------------------- |
| `0.0.0.0 ads.example.com`, also `127.0.0.1`, `::`, `::1` | blocks that name, not its subdomains                                 |
| `ads.example.com`                                        | blocks that name, not its subdomains                                 |
| `\|\|example.com^`                                       | blocks the domain and its subdomains                                 |
| `@@\|\|example.com^`                                     | keeps any ruleset from blocking the domain and its subdomains at DNS |

A local exception lifts a remote list's block only when it lets the whole site through, such as `@@||example.com^` without `$method`, and with `$client` only for the devices it names: no request to a listed site reaches silencio, so an exception for a path has nothing to act on.

`#` and `!` start comments, and `# Title:` or `! Title:` names the list. Every other line, such as a path, a `$` option, a cosmetic rule or a hosts line pointing at a real address, is skipped and counted. A list may hold millions of sites: silencio keeps a 64-bit hash of each name, not the name, about 16 bytes each. A download that lists no sites keeps the previous copy.

Remote rulesets load in the order their URLs are listed, up to 10 million sites in all: the one that passes that, and every one after it, isn't loaded. Local rulesets hold at most 50,000 rules in all; more fails the load.

## Checking rules

The rulesets page flags a body-editing rule that ran 20+ times in 7 days and removed nothing: the site probably changed, so capture a response and update the rule. An edited rule's counts start from zero.

## Errors and skipped lines

- **Skipped and reported:** standard syntax silencio doesn't support, as ad blockers do with syntax they don't know. This covers cosmetic rules (`##`), regular-expression rules (`/…/`), and modifiers such as `$third-party` or `$script` that a proxy can't evaluate. A blocking or redirecting rule anchored on a public suffix, such as `||co.uk^`, is skipped too, because silencio would have to decrypt, block or redirect every site under it.
- **Errors that stop the load:** a misused silencio modifier, such as a bad field path, an unknown option or a body rule without `||host`, and a `$dnsrewrite` rule that isn't `||host^`.
- **At runtime:** if a body can't be decoded or a modifier fails on it, the original response is forwarded and a warning is logged.
