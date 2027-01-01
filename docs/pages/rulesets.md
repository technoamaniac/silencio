# Rulesets

The rulesets silencio has loaded, where each came from, and whether they work. The format is in [RULESETS.md](../RULESETS.md).

## Each ruleset

- **local** or **remote:** a file in your `rulesets/` folder, or a list downloaded from a URL in `SILENCIO_REMOTE_RULESETS`.
- **Sites:** how many sites it makes silencio filter.
- **Updated … ago:** when a remote ruleset was last downloaded.
- **A chip beside the name** when something needs a look; tap it for details:
  - **Update failed:** the last download didn't work, so the previous copy is still used.
  - **N rules may be broken:** cleaning rules that ran all week and removed nothing, usually because the site changed what it sends.
  - **N lines ignored** (grey): lines silencio doesn't support, skipped so the rest still loads.

## Changes and updates

- A changed file loads within 30 seconds. **Update rulesets** downloads the remote ones and loads every change now.
- **"Your latest ruleset changes have a mistake":** a change didn't load, so silencio keeps the rules it had. **Technical details** names the file and line; fix it and it loads within a minute. `silencio validate` finds the same problems from the command line.

## Check a site

Enter a site to see whether silencio filters it, and which ruleset names it, directly or through a parent domain.
