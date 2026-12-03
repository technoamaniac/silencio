// Rulesets (everyone): what is loaded and a way to check whether a domain is intercepted, and by which list; the admin also sees where subscribed rulesets come from and how their last download went.
import { ago, boot, getJSON, h, icon, number } from "/shared.js";

const { signedIn } = await boot("rulesets");
const list = document.getElementById("sets");
const toolbar = document.getElementById("toolbar");
const message = h("p", { class: "small muted", role: "status" });
const label = h("span", {}, "Update rulesets");
const checkNow = h("button", { class: "button plain", type: "button", hidden: true }, icon("reload"), label);
toolbar.append(checkNow);
document.getElementById("main").querySelector("header").after(message);
checkForm();

// load fetches the loaded rulesets and, for the admin, the subscriptions; either is null when it couldn't be read.
async function load() {
  const [sets, subs] = await Promise.all([getJSON("/api/rulesets").catch(() => null), signedIn ? getJSON("/api/subscriptions").catch(() => null) : null]);
  show(sets, subs);

  return subs;
}

// show draws one row per loaded ruleset, with its subscription's details for the admin, and a row for each subscription that has nothing loaded yet.
function show(sets, subs) {
  if (!sets) {
    list.replaceChildren(h("p", { class: "note warn" }, icon("warn"), h("p", {}, "Couldn't load rulesets.")));

    return;
  }

  document.getElementById("summary").textContent = `${sets.length} ${sets.length === 1 ? "ruleset" : "rulesets"}`;
  checkNow.hidden = !subs?.length;

  const byKey = new Map((subs ?? []).map((sub) => [sub.key, sub]));
  const loaded = new Set(sets.map((set) => set.key));
  const rows = sets.map((set) =>
    row(
      h("strong", {}, set.name),
      h("span", { class: "source-chip" }, set.source === "subscription" ? "subscription" : "file"),
      number(set.rules),
      number(set.hosts),
      set.skipped,
      byKey.get(set.key),
    ),
  );
  for (const sub of subs ?? []) {
    if (!loaded.has(sub.key)) rows.push(row(h("strong", {}, "Not loaded yet"), h("span", { class: "source-chip" }, "subscription"), "0", "0", [], sub));
  }

  list.replaceChildren(...(rows.length ? rows : [h("p", { class: "muted" }, "No rulesets are loaded, so silencio isn't acting on any host.")]));
}

// row is one ruleset: its name and source, its size and, for the admin, its subscription; anything wrong is listed last.
function row(name, chip, rules, hosts, skipped, sub) {
  const alerts = [];
  if (sub?.error) alerts.push(`Update failed: ${sub.error}.${sub.lastChanged ? " silencio keeps using the copy it has." : ""}`);
  if (skipped.length) {
    const shown = skipped.slice(0, 5);
    alerts.push(
      h(
        "div",
        {},
        `${skipped.length} ${skipped.length === 1 ? "line" : "lines"} skipped`,
        h(
          "ul",
          { class: "skipped" },
          ...shown.map((line) => h("li", {}, h("span", { class: "muted" }, `Line ${line.line}`), h("code", {}, line.text), h("span", { class: "reason" }, line.reason))),
          skipped.length > shown.length ? h("li", { class: "muted" }, `${skipped.length - shown.length} more…`) : null,
        ),
      ),
    );
  }

  return h(
    "li",
    {},
    h("div", { class: "top" }, h("span", { class: "name" }, name, chip), h("span", { class: "counts" }, `${hosts} ${hosts === "1" ? "host" : "hosts"}`)),
    sub ? h("div", { class: "url" }, sub.url) : null,
    alerts.length ? h("ul", { class: "alerts" }, ...alerts.map((text) => h("li", {}, icon("warn"), text))) : null,
    sub && (sub.lastChanged || !sub.error)
      ? h(
          "div",
          { class: "freshness" },
          sub.lastChanged
            ? [h("time", { datetime: sub.lastChanged, title: `${new Date(sub.lastChanged).toLocaleString()}${sub.lastChecked ? `. Checked ${ago(sub.lastChecked)}.` : ""}` }, `Updated ${ago(sub.lastChanged)}`), ` · ${size(sub.bytes)}`]
            : h("span", {}, "Waiting for the first download"),
        )
      : null,
  );
}

checkNow.addEventListener("click", async () => {
  const since = new Date();
  checkNow.disabled = true;
  label.textContent = "Updating…";
  message.textContent = "";
  try {
    const response = await fetch("/api/subscriptions/update", { method: "POST", cache: "no-store", signal: AbortSignal.timeout?.(5 * 60 * 1000) });
    if (response.status === 202) {
      message.textContent = "An update was already running. This list refreshes when it finishes.";
      await waitForCheck(since);
    } else if (response.ok) {
      const subs = await load();
      const failed = subs?.filter((sub) => sub.error).length ?? 0;
      message.textContent = failed ? `Updated. ${failed} of ${subs.length} subscriptions failed; see below.` : "Updated. Every subscription is up to date.";
    } else {
      message.textContent = response.status === 401 ? "Your session ended. Sign in again to update." : "Couldn't start an update.";
    }
  } catch {
    message.textContent = "The update took too long to answer. Reload the page to see how it went.";
  }

  label.textContent = "Update rulesets";
  checkNow.disabled = false;
});

await load();

// waitForCheck reloads the list every two seconds until every URL was checked after since, for at most a minute.
async function waitForCheck(since) {
  for (let i = 0; i < 30; i++) {
    await new Promise((resolve) => setTimeout(resolve, 2000));
    const subs = await load();
    if (!subs || subs.every((sub) => sub.lastChecked && new Date(sub.lastChecked) >= since)) return;
  }
}

function size(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1 << 20) return `${(bytes / 1024).toFixed(1)} KB`;

  return `${(bytes / (1 << 20)).toFixed(1)} MB`;
}

// checkForm lets anyone type a domain and see whether silencio intercepts it, and which rulesets say so.
function checkForm() {
  const input = h("input", { class: "input", type: "search", name: "host", placeholder: "Check a domain, e.g. ads.example.com", "aria-label": "Domain to check", autocomplete: "off", autocapitalize: "none", spellcheck: "false", required: true });
  const result = h("div", { role: "status" });
  const form = h("form", { class: "checkform" }, input, h("button", { class: "button", type: "submit" }, "Check"));
  let pending;

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const host = input.value.trim();
    if (!/[^./\s]\.[^./\s]/.test(host)) {
      result.replaceChildren(h("p", { class: "note warn" }, icon("warn"), h("p", {}, "Enter a domain such as example.com.")));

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
                h("p", {}, h("strong", {}, found.host), " is intercepted: silencio answers DNS for it and inspects its HTTPS."),
                h("ul", { class: "matches" }, ...found.matches.map((m) => h("li", {}, h("strong", {}, m.list), m.entry === found.host ? "" : ` lists ${m.entry}, which covers it`))),
              ),
            )
          : h("div", { class: "note ok" }, icon("ok"), h("p", {}, h("strong", {}, found.host), " isn't in any ruleset, so it goes straight to your usual DNS and is never decrypted.")),
      );
    } catch (err) {
      if (err.name !== "AbortError") result.replaceChildren(h("p", { class: "note warn" }, icon("warn"), h("p", {}, err.status === 400 ? "Enter a domain such as example.com." : "Couldn't check that domain.")));
    }
  });

  document.getElementById("hosts").replaceChildren(form, result);
}
