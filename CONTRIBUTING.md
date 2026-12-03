# Contributing

Thanks for helping. Read [CLAUDE.md](CLAUDE.md) first: it holds the architecture, the decisions behind it and the rules every change follows.

## Before you open a pull request

- Keep each change to one thing, with its tests and docs.
- Run `make test` and `make lint`; both must pass.
- Run `make fmt` after editing any `.md` file.
- A change meant to make silencio faster shows `benchstat` output comparing `make bench` before and after.
- A site that changed its format needs a ruleset change, not a code change.

## Hard rules

- No names of sites, apps or brands in code, comments, docs, tests or examples. Use `example.com`-style placeholders.
- No router or firewall product names.
- Never commit captured traffic. Fixtures are synthetic.

## Reporting bugs

Open an issue with what you expected, what happened and the silencio version (`silencio version`). Do not paste captured traffic or your root key. Report security problems as described in [SECURITY.md](SECURITY.md).
