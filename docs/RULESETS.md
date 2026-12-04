# Rulesets

A ruleset is an Adblock Plus–style filter list: one rule per line, `!` for comments. Existing network filter lists work as they are, and silencio adds modifiers that edit response bodies. See [examples/rulesets/example.txt](../examples/rulesets/example.txt).

```
! Title: Example
||example.com/ads^
||example.com/beacon^$redirect=nooptext
@@||example.com/ads/required.js
||api.example.com/v1/item^$protobuf-drop=7|12.3
```

The hosts silencio intercepts are the ones named by `||host` anchors in blocking and body-editing rules; exceptions never add a host. silencio's DNS server answers them with its own address and forwards every other lookup, so other hosts never reach its proxy, and requests on an intercepted host that match no rule are forwarded unchanged. A request is checked only against the rules for its host and the rules without a `||host` anchor, so large lists stay fast; end the host with `^`, `/` or `:` (`||example.com^`), since `||example.com` alone also matches hosts such as `example.community` and is checked on every request. A `! Title:` line names the ruleset in logs, otherwise the file name is used.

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

Rules that edit bodies must start with `||host`, so they only ever touch that host, and should name the exact path: the same field numbers mean different things on different endpoints.

Only local rulesets and remote ones in `SILENCIO_TRUSTED_REMOTE_RULESETS` may edit bodies, since an edit changes what a site shows; as uBlock Origin and AdGuard do with `$replace`, a body edit in any other remote ruleset is skipped and reported.

## Modifiers

Modifiers follow the last `$`, separated by commas. Escape a literal `,` or `$` in a value as `\,` or `\$`. Lists inside a value use `|`, and options use `key=value` separated by `;`.

| Modifier                                                       | Effect                                                                                                                                                                                                                                                                                                                                                  |
| -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `$method=post\|put`, `$method=~get`                            | only these methods, or any method but these                                                                                                                                                                                                                                                                                                             |
| `$redirect=nooptext`                                           | answer with an empty response instead of dropping the connection                                                                                                                                                                                                                                                                                        |
| `$protobuf-drop=7\|12.3`                                       | remove every field at these paths (`12.3` = field 3 inside field 12)                                                                                                                                                                                                                                                                                    |
| `$protobuf-drop-entries=field=2;has=1.50.16;contains=/a/\|/b/` | remove top-level entries of field 2 that have the nested field `has` or contain any `contains` marker (at least 4 characters); set either or both                                                                                                                                                                                                       |
| `$protobuf-prune-items=element=100;type=2.1;types=9001\|9002`  | an element is any field 100; its type is the number of the first length-delimited field at path `type` inside it. Removes list items made only of ad-typed elements when a sibling item isn't, then any ad-typed element left. With `contains=a\|b`, an element of a listed type only counts when it holds one of these markers (at least 4 characters) |
| `$json-prune=keys=ads;items=promoted;wrappers=item.content`    | remove `keys` anywhere, and list items that are a single-key object with an `items` key, directly or at the end of a `wrappers` path                                                                                                                                                                                                                    |

## Errors and skipped lines

- **Skipped and reported:** standard syntax silencio doesn't support, as ad blockers do with syntax they don't know. This covers cosmetic rules (`##`), regular-expression rules (`/…/`), and modifiers such as `$third-party` or `$script` that a proxy can't evaluate. A blocking rule anchored on a public suffix, such as `||co.uk^`, is skipped too, because silencio would have to decrypt every site under it, and so is a body edit in a remote ruleset that isn't trusted.
- **Errors that stop the load:** a misused silencio modifier, such as a bad field path, an unknown option or a body rule without `||host`.
- **At runtime:** if a body can't be decoded or a modifier fails on it, the original response is forwarded and a warning is logged.
