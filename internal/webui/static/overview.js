// The overview (admin only): persistent totals and a chart, and the top hosts, devices and rules.
import { boot, bypassMenu, bypassUntil, getJSON, h, icon, info, number, timeZone } from "/shared.js";

const { status, ok } = await boot("overview", { admin: true });
const days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const series = ["blocked", "rewritten", "allowed"];
// What each series is called on screen.
const names = { blocked: "Blocked", rewritten: "Cleaned", allowed: "Let through" };
let range = new URLSearchParams(location.search).get("range") ?? "7d";
if (!["24h", "7d", "30d"].includes(range)) range = "7d";
let bypassEnds;

// hour says an hour of the day in 12-hour form, e.g. 2 PM.
const hour = (date) => date.toLocaleTimeString("en-US", { hour: "numeric", hour12: true });

const uptime = (since) => {
  const minutes = Math.max(0, Math.floor((Date.now() - new Date(since)) / 60000));
  const d = Math.floor(minutes / 1440);
  const hours = Math.floor((minutes % 1440) / 60);

  return d > 0 ? `${d}d ${hours}h` : hours > 0 ? `${hours}h ${minutes % 60}m` : `${minutes}m`;
};

if (ok && status) {
  const fact = (text, good) => h("span", {}, good ? icon("ok") : h("span", { class: "dot", "aria-hidden": "true" }), text);
  const facts = [];
  if (status.upstreamOk != null) facts.push(fact(status.upstreamOk ? "Connected to the internet" : "Can't reach the internet", status.upstreamOk));
  facts.push(fact(`Device certificate valid until ${new Date(status.certificate.expires).toLocaleDateString(undefined, { dateStyle: "medium" })}`, true));
  facts.push(fact(`Running for ${uptime(status.startedAt)}`, false));
  document.getElementById("health").replaceChildren(...facts);
}

if (ok) {
  showBypass();
  addEventListener("bypasschange", showBypass);
  document.getElementById("legend").replaceChildren(
    ...series.map((name) => h("span", {}, h("span", { class: `swatch ${name}`, "aria-hidden": "true" }), names[name])),
  );
  for (const button of document.querySelectorAll("#ranges button")) {
    button.addEventListener("click", () => {
      range = button.dataset.range;
      history.replaceState(null, "", `?range=${range}`);
      load();
    });
  }
}

// showBypass puts the switch for every device's bypass beside the ranges, amber while every device bypasses silencio, and shows it again when that ends.
async function showBypass() {
  clearTimeout(bypassEnds);
  let bypasses;
  try {
    bypasses = await getJSON("/api/bypasses");
  } catch {
    return;
  }

  const all = bypasses.find((bypass) => bypass.kind === "every_device");
  const title = all ? `Every device is bypassing silencio ${bypassUntil(all)}` : "Bypass silencio on every device";
  const menu = bypassMenu("all", { title, bypassing: Boolean(all) });
  menu.id = "bypass";
  document.getElementById("bypass")?.remove();
  document.getElementById("head-actions").append(menu);
  if (all?.endsAt) bypassEnds = setTimeout(showBypass, Math.min(Math.max(0, new Date(all.endsAt) - Date.now()) + 1000, 2 ** 31 - 1));
}

async function load() {
  for (const button of document.querySelectorAll("#ranges button")) button.setAttribute("aria-pressed", String(button.dataset.range === range));

  let data;
  try {
    data = await getJSON(`/api/metrics?range=${range}&tz=${encodeURIComponent(timeZone)}`);
  } catch {
    document.getElementById("tiles").replaceChildren(h("p", { class: "note warn" }, icon("warn"), h("p", {}, "Couldn't load the numbers.")));

    return;
  }

  draw(data);
}

function draw(data) {
  const { totals, buckets, loaded } = data;
  const tile = (name, iconName, value, about) =>
    h("div", { class: "tile" }, h("span", { class: "label" }, icon(iconName), name, info(about)), h("span", { class: "number" }, number(value)));
  document.getElementById("tiles").replaceChildren(
    tile("Blocked", "blocked", totals.blocked + totals.aborted + totals.dnsDenied, "Requests silencio stopped: cut off, emptied, or to a site a rule blocks whole."),
    tile("Cleaned", "rewritten", totals.rewritten, "Replies silencio removed ads or other parts from before the app got them."),
    tile("Let through", "allowed", totals.allowed, "Requests to sites in your rulesets that no rule changed, sent on as they were."),
    tile("DNS lookups", "dns", totals.dnsQueries, "Every time a device asked silencio where a site is, for any site, in your rulesets or not."),
  );
  // Blocked, cleaned and let through cover only the sites in the rulesets; lookups cover every site.
  const sites = loaded.hosts === 1 ? "1 site" : `${number(loaded.hosts)} sites`;
  document.getElementById("scope").replaceChildren("Blocked, cleaned and let through count only the ", h("a", { href: "/rulesets/" }, `${sites} in your rulesets`), ". silencio leaves every other site alone.");

  const stack = (bucket) => ({ blocked: bucket.blocked + bucket.aborted + bucket.dnsDenied, rewritten: bucket.rewritten, allowed: bucket.allowed });
  const max = Math.max(1, ...buckets.map((bucket) => Object.values(stack(bucket)).reduce((a, b) => a + b, 0)));
  const top = Math.ceil(max / 10 ** (String(max).length - 1)) * 10 ** (String(max).length - 1);
  document.getElementById("axis").replaceChildren(...[top, top / 2, 0].map((value) => h("span", {}, number(value))));

  const label = (bucket) => {
    const start = new Date(bucket.start);

    return range === "24h"
      ? hour(start)
      : `${days[start.getDay()]} ${start.getDate()} ${start.toLocaleString([], { month: "short" })}`;
  };
  const tick = (bucket) => {
    const start = new Date(bucket.start);

    return range === "24h" ? hour(start) : range === "7d" ? [days[start.getDay()], h("br"), start.getDate()] : String(start.getDate());
  };
  const describe = (bucket) => {
    const s = stack(bucket);

    return `${label(bucket)} · ${number(s.blocked)} blocked · ${number(bucket.rewritten)} cleaned · ${number(bucket.allowed)} let through`;
  };
  const focus = document.getElementById("focus");
  const svg = document.getElementById("bars");
  const gap = 3;
  const width = 10;
  svg.setAttribute("viewBox", `0 0 ${buckets.length * width} 100`);
  svg.replaceChildren(
    ...buckets.map((bucket, index) => {
      const group = document.createElementNS("http://www.w3.org/2000/svg", "g");
      group.setAttribute("role", "img");
      group.setAttribute("tabindex", "0");
      group.setAttribute("aria-label", describe(bucket));
      let y = 100;
      const parts = stack(bucket);
      for (const name of series) {
        const height = (parts[name] / top) * 100;
        const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        rect.setAttribute("class", `seg-${name}`);
        rect.setAttribute("x", index * width + gap / 2);
        rect.setAttribute("width", width - gap);
        rect.setAttribute("y", y - height);
        rect.setAttribute("height", height);
        group.append(rect);
        y -= height;
      }

      const show = () => (focus.textContent = describe(bucket));
      group.addEventListener("mouseenter", show);
      group.addEventListener("focus", show);

      return group;
    }),
  );
  focus.textContent = buckets.length ? describe(buckets.at(-1)) : "";

  const step = range === "24h" ? 4 : Math.ceil(buckets.length / 12);
  document.getElementById("ticks").replaceChildren(
    ...buckets.map((bucket, index) => h("span", {}, (buckets.length - 1 - index) % step === 0 ? tick(bucket) : null)),
  );

  const tops = document.getElementById("tops");
  tops.hidden = false;
  const card = (title, rows, color) => {

    return h(
      "section",
      { class: "card" },
      h("h2", { class: "card-title" }, title),
      h(
        "ol",
        { class: "bars" },
        ...rows.map((row) =>
          h(
            "li",
            {},
            h("div", { class: "line" }, h("span", { class: `name ${row.mono ? "mono" : ""}`, title: row.name }, row.name), h("span", { class: "count" }, number(row.count))),
            row.detail ? h("span", { class: "detail" }, row.detail) : null,
            h("div", { class: "bar-track", "aria-hidden": "true" }, h("div", { class: `bar-fill ${color}` })),
          ),
        ),
      ),
    );
  };
  const hosts = data.topBlockedHosts.map((row) => ({ name: row.host, count: row.count, mono: true }));
  const clients = data.topDevices.map((row) => ({ name: row.name || row.ip, count: row.blocked }));
  const rules = data.topRules.map((row) => ({ name: row.rule, detail: row.ruleset, count: row.count, mono: true }));
  const lists = [hosts, clients, rules];
  tops.replaceChildren(card("Most blocked sites", hosts, "blocked"), card("Devices with the most blocked", clients, "rewritten"), card("Most used rules", rules, "blocked"));
  // Bar widths are set through the CSSOM, which the CSP allows.
  for (const [index, list] of tops.querySelectorAll("ol").entries()) {
    const rows = lists[index];
    const biggest = Math.max(1, ...rows.map((row) => row.count));
    list.querySelectorAll(".bar-fill").forEach((fill, i) => (fill.style.width = `${(rows[i].count / biggest) * 100}%`));
    markMore(list);
    list.addEventListener("scroll", () => markMore(list), { passive: true });
  }
}

// markMore flags a list that has rows below what it shows, so its end fades out.
function markMore(list) {
  list.toggleAttribute("data-more", list.scrollTop + list.clientHeight < list.scrollHeight - 1);
}

if (ok) {
  await load();

  // Today's bar grows as the day goes on, so the numbers are read again while the page is open.
  setInterval(() => {
    if (!document.hidden) load();
  }, 30000);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) load();
  });
}
