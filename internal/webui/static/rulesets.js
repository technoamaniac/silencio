// Rulesets (admin only): what is loaded, whether the latest changes loaded, where remote rulesets come from and how their last download went, and a way to check whether a domain is intercepted, and by which list.
import { ago, boot, fetchAuthed, getJSON, h, icon, number } from "/shared.js";

const { ok } = await boot("rulesets", { admin: true });
const list = document.getElementById("sets");
const toolbar = document.getElementById("toolbar");
const message = h("p", { class: "small muted", role: "status" });
const label = h("span", {}, "Update rulesets");
const checkNow = h("button", { class: "button plain", type: "button" }, icon("reload"), label);
const loadProblem = h("div", { role: "alert" });
toolbar.append(checkNow);
document.getElementById("main").querySelector("header").after(message, loadProblem);
if (ok) checkForm();

// load fetches the loaded and the remote rulesets, and whether the latest changes loaded; each is null when it couldn't be read.
async function load() {
  const [sets, subs, status] = await Promise.all([getJSON("/api/rulesets").catch(() => null), getJSON("/api/remote-rulesets").catch(() => null), getJSON("/api/rulesets/status").catch(() => null)]);
  show(sets, subs);
  showStatus(status);

  return { subs, status };
}

// showStatus warns, in plain words, when the ruleset files changed but couldn't be loaded, folding the reason away.
function showStatus(status) {
  if (!status?.error) {
    loadProblem.replaceChildren();

    return;
  }

  loadProblem.replaceChildren(
    h(
      "div",
      { class: "note warn" },
      icon("warn"),
      h(
        "div",
        {},
        h("p", {}, h("strong", {}, "Your latest ruleset changes have a mistake."), " silencio keeps using the rules it had before. Fix the file and it loads within a minute."),
        h("details", { class: "tech" }, h("summary", {}, "Technical details"), h("code", {}, status.error)),
      ),
    ),
  );
}

// show draws one row per loaded ruleset, with its remote ruleset's details for the admin, and a row for each remote ruleset that has nothing loaded yet.
function show(sets, subs) {
  if (!sets) {
    list.replaceChildren(h("p", { class: "note warn" }, icon("warn"), h("p", {}, "Couldn't load rulesets.")));

    return;
  }

  document.getElementById("summary").textContent = `${sets.length} ${sets.length === 1 ? "ruleset" : "rulesets"}`;

  const byKey = new Map((subs ?? []).map((sub) => [sub.key, sub]));
  const loaded = new Set(sets.map((set) => set.key));
  const rows = sets.map((set) =>
    row(
      h("strong", {}, set.name),
      h("span", { class: "source-chip" }, set.source === "remote" ? "remote" : "local"),
      number(set.rules),
      number(set.hosts),
      set.skipped,
      byKey.get(set.key),
      set.stale,
    ),
  );
  for (const sub of subs ?? []) {
    if (!loaded.has(sub.key)) rows.push(row(h("strong", {}, "Not loaded yet"), h("span", { class: "source-chip" }, "remote"), "0", "0", [], sub));
  }

  list.replaceChildren(...(rows.length ? rows : [h("p", { class: "muted" }, "No rulesets are loaded, so silencio isn't filtering any site.")]));
}

// row is one ruleset: its name and source, how many sites it covers and, for the admin, its remote ruleset; what needs a look is one line that opens to the details.
function row(name, tag, rules, hosts, skipped, sub, stale = []) {
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
  const issues = [];
  if (sub?.error) issues.push({ summary: "Last update failed", chip: "Update failed", lines: [h("li", {}, h("span", { class: "reason" }, sub.error))] });
  if (stale.length) {
    issues.push({
      summary: `${plural(stale.length, "rule", "rules")} cleaned nothing this week`,
      chip: `${plural(stale.length, "rule", "rules")} may be broken`,
      lines: stale.map((rule) => h("li", {}, h("span", { class: "muted" }, `Line ${rule.line}`), h("code", {}, rule.text), h("span", { class: "reason" }, `in ${number(rule.runs)} replies`))),
    });
  }
  if (skipped.length) {
    const shown = skipped.slice(0, 5);
    issues.push({
      summary: `${plural(skipped.length, "line", "lines")} ignored`,
      chip: `${plural(skipped.length, "line", "lines")} ignored`,
      quiet: true,
      lines: [
        ...shown.map((line) => h("li", {}, h("span", { class: "muted" }, `Line ${line.line}`), h("code", {}, line.text), h("span", { class: "reason" }, line.reason))),
        skipped.length > shown.length ? h("li", { class: "muted" }, `${skipped.length - shown.length} more…`) : null,
      ],
    });
  }

  // Lines silencio ignores are expected in downloaded lists, so they alone don't call for attention.
  const quiet = issues.every((issue) => issue.quiet);
  const details = h("div", { class: "issues", hidden: true }, ...issues.map((issue) => h("div", { class: "issue" }, h("strong", {}, issue.summary), h("ul", { class: "skipped" }, ...issue.lines))));
  let chip = null;
  if (issues.length) {
    chip = h("button", { class: `issue-chip${quiet ? " quiet" : ""}`, type: "button", "aria-expanded": "false" }, quiet ? null : icon("warn"), issues.length === 1 ? issues[0].chip : `${issues.length} things to check`);
    chip.addEventListener("click", () => {
      details.hidden = !details.hidden;
      chip.setAttribute("aria-expanded", String(!details.hidden));
    });
  }

  return h(
    "li",
    {},
    h("div", { class: "top" }, h("span", { class: "name" }, name, tag, chip), h("span", { class: "counts" }, `${hosts} ${hosts === "1" ? "site" : "sites"}`)),
    sub
      ? h(
          "div",
          { class: "top" },
          h("span", { class: "url", title: sub.url }, sub.url),
          sub.lastChanged
            ? h("time", { class: "counts", datetime: sub.lastChanged, title: `${new Date(sub.lastChanged).toLocaleString()}${sub.lastChecked ? `. Checked ${ago(sub.lastChecked)}.` : ""}` }, `Updated ${ago(sub.lastChanged)}`)
            : h("span", { class: "counts" }, sub.error ? "Never downloaded" : "Waiting for the first download"),
        )
      : null,
    issues.length ? details : null,
  );
}

checkNow.addEventListener("click", async () => {
  const since = new Date();
  checkNow.disabled = true;
  label.textContent = "Updating…";
  message.textContent = "";
  try {
    const response = await fetchAuthed("/api/rulesets/refresh", { method: "POST", signal: AbortSignal.timeout?.(5 * 60 * 1000) });
    if (response.status === 202) {
      message.textContent = "An update was already running. This list refreshes when it finishes.";
      await waitForCheck(since);
    } else if (response.ok) {
      const { subs, status } = await load();
      const failed = subs?.filter((sub) => sub.error).length ?? 0;
      // A mistake in a file has its own warning, and each failed download shows on its ruleset.
      if (status?.error) message.textContent = "";
      else message.textContent = failed ? `Updated. ${failed === 1 ? "1 download" : `${failed} downloads`} failed.` : "Updated. Every ruleset is up to date.";
    } else {
      message.textContent = response.status === 401 ? "Your session ended. Sign in again to update." : "Couldn't start an update.";
    }
  } catch {
    message.textContent = "The update took too long to answer. Reload the page to see how it went.";
  }

  label.textContent = "Update rulesets";
  checkNow.disabled = false;
});

if (ok) await load();

// waitForCheck reloads the list every two seconds until every URL was checked after since, for at most a minute.
async function waitForCheck(since) {
  for (let i = 0; i < 30; i++) {
    await new Promise((resolve) => setTimeout(resolve, 2000));
    const { subs } = await load();
    if (!subs || subs.every((sub) => sub.lastChecked && new Date(sub.lastChecked) >= since)) return;
  }
}

// checkForm lets anyone type a domain and see whether silencio intercepts it, and which rulesets say so.
function checkForm() {
  const input = h("input", { class: "input", type: "search", name: "host", placeholder: "Check a site, e.g. ads.example.com", "aria-label": "Site to check", autocomplete: "off", autocapitalize: "none", spellcheck: "false", required: true });
  const result = h("div", { role: "status" });
  const form = h("form", { class: "checkform" }, input, h("button", { class: "button", type: "submit" }, "Check"));
  let pending;

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const host = input.value.trim();
    if (!/[^./\s]\.[^./\s]/.test(host)) {
      result.replaceChildren(h("p", { class: "note warn" }, icon("warn"), h("p", {}, "Enter a site such as example.com.")));

      return;
    }

    pending?.abort();
    pending = new AbortController();
    try {
      const found = await getJSON(`/api/check?${new URLSearchParams({ host })}`, { signal: pending.signal });
      result.replaceChildren(
        found.intercepted
          ? h(
              "div",
              { class: "note warn" },
              icon("warn"),
              h(
                "div",
                {},
                h("p", {}, h("strong", {}, found.host), " is filtered by silencio."),
                h("ul", { class: "matches" }, ...found.matches.map((m) => h("li", {}, h("strong", {}, m.list), m.entry === found.host ? "" : ` lists ${m.entry}, which covers it`))),
              ),
            )
          : h("div", { class: "note ok" }, icon("ok"), h("p", {}, h("strong", {}, found.host), " isn't in any ruleset, so silencio leaves it alone.")),
      );
    } catch (err) {
      if (err.name !== "AbortError") result.replaceChildren(h("p", { class: "note warn" }, icon("warn"), h("p", {}, err.status === 400 ? "Enter a site such as example.com." : "Couldn't check that site.")));
    }
  });

  document.getElementById("hosts").replaceChildren(form, result);
}
