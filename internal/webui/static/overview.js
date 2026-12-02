// The overview: persistent totals and a chart anyone on the network can see; an admin also sees the top hosts and devices.
import { boot, getJSON, h, icon, number } from "/shared.js";

const { status, signedIn } = await boot("overview");
const days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const series = ["blocked", "rewritten", "passthrough", "allowed"];
let range = new URLSearchParams(location.search).get("range") ?? "7d";
if (!["24h", "7d", "30d"].includes(range)) range = "7d";

const uptime = (since) => {
  const minutes = Math.max(0, Math.floor((Date.now() - new Date(since)) / 60000));
  const d = Math.floor(minutes / 1440);
  const hours = Math.floor((minutes % 1440) / 60);

  return d > 0 ? `${d} d ${hours} h` : hours > 0 ? `${hours} h ${minutes % 60} min` : `${minutes} min`;
};

if (status) {
  const fact = (text, good) => h("span", {}, good ? icon("ok") : null, text);
  const facts = [];
  if (status.upstreamOk != null) facts.push(fact(status.upstreamOk ? "Upstream DNS OK" : "Upstream DNS not answering", status.upstreamOk));
  facts.push(fact(`Certificate valid until ${new Date(status.certificate.expires).toLocaleDateString(undefined, { dateStyle: "medium" })}`, true));
  facts.push(fact(`Up ${uptime(status.startedAt)}`, false));
  document.getElementById("health").replaceChildren(...facts);
}

document.getElementById("legend").replaceChildren(
  ...series.map((name) => h("span", {}, h("span", { class: `swatch ${name}`, "aria-hidden": "true" }), name[0].toUpperCase() + name.slice(1))),
);
for (const button of document.querySelectorAll("#ranges button")) {
  button.addEventListener("click", () => {
    range = button.dataset.range;
    history.replaceState(null, "", `?range=${range}`);
    load();
  });
}

async function load() {
  for (const button of document.querySelectorAll("#ranges button")) button.setAttribute("aria-pressed", String(button.dataset.range === range));

  let data;
  try {
    data = await getJSON(`/api/metrics?range=${range}`);
  } catch {
    document.getElementById("tiles").replaceChildren(h("p", { class: "note warn" }, icon("warn"), h("p", {}, "Couldn't load the numbers.")));

    return;
  }

  draw(data);
}

function draw(data) {
  const { totals, buckets, loaded } = data;
  const per = { "24h": "last 24 hours", "7d": "last 7 days", "30d": "last 30 days" }[range];
  const tile = (name, iconName, value, sub) =>
    h("div", { class: "tile" }, h("span", { class: "label" }, icon(iconName), name), h("span", { class: "number" }, number(value)), h("span", { class: "sub" }, sub));
  document.getElementById("tiles").replaceChildren(
    tile("Blocked", "blocked", totals.blocked + totals.aborted, per),
    tile("Rewritten", "rewritten", totals.rewritten, `${number(totals.removed)} items removed`),
    tile("Allowed", "allowed", totals.allowed, "no rule matched"),
    tile("DNS queries", "dns", totals.dnsQueries, per),
    tile("Rules loaded", "rules", loaded.rules, `${loaded.hosts} hosts in ${loaded.rulesets} rulesets`),
  );

  const stack = (bucket) => ({ blocked: bucket.blocked + bucket.aborted, rewritten: bucket.rewritten, passthrough: bucket.passthrough, allowed: bucket.allowed });
  const max = Math.max(1, ...buckets.map((bucket) => Object.values(stack(bucket)).reduce((a, b) => a + b, 0)));
  const top = Math.ceil(max / 10 ** (String(max).length - 1)) * 10 ** (String(max).length - 1);
  document.getElementById("axis").replaceChildren(...[top, top / 2, 0].map((value) => h("span", {}, number(value))));

  const label = (bucket) => {
    const start = new Date(bucket.start);

    return range === "24h"
      ? `${String(start.getHours()).padStart(2, "0")}:00`
      : `${days[start.getDay()]} ${start.getDate()} ${start.toLocaleString([], { month: "short" })}`;
  };
  const tick = (bucket) => {
    const start = new Date(bucket.start);

    return range === "24h" ? String(start.getHours()).padStart(2, "0") : range === "7d" ? `${days[start.getDay()]} ${start.getDate()}` : String(start.getDate());
  };
  const describe = (bucket) => {
    const s = stack(bucket);

    return `${label(bucket)}: ${number(s.blocked)} blocked, ${number(bucket.rewritten)} rewritten, ${number(bucket.allowed)} allowed, ${number(bucket.passthrough)} passthrough`;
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

  const step = Math.ceil(buckets.length / 12);
  document.getElementById("ticks").replaceChildren(
    ...buckets.map((bucket, index) => h("span", {}, (buckets.length - 1 - index) % step === 0 ? tick(bucket) : "")),
  );

  const tops = document.getElementById("tops");
  tops.hidden = !signedIn || !data.topBlockedHosts;
  document.getElementById("privacy").hidden = signedIn;
  if (!tops.hidden) {
    const card = (title, rows, color) => {

      return h(
        "section",
        { class: "card" },
        h("h2", { class: "card-title" }, title, h("span", { class: "tag" }, "Admin")),
        h(
          "ol",
          { class: "bars" },
          ...rows.map((row) =>
            h(
              "li",
              {},
              h("div", { class: "line" }, h("span", { class: `name ${row.mono ? "mono" : ""}` }, row.name), h("span", { class: "count" }, number(row.count))),
              h("div", { class: "bar-track", "aria-hidden": "true" }, h("div", { class: `bar-fill ${color}` })),
            ),
          ),
        ),
      );
    };
    const hosts = data.topBlockedHosts.map((row) => ({ name: row.host, count: row.count, mono: true }));
    const clients = data.topClients.map((row) => ({ name: row.name || row.ip, count: row.blocked }));
    tops.replaceChildren(card("Top blocked hosts", hosts, "blocked"), card("Top devices by blocked requests", clients, "rewritten"));
    // Bar widths are set through the CSSOM, which the CSP allows.
    for (const [index, list] of tops.querySelectorAll("ol").entries()) {
      const rows = index === 0 ? hosts : clients;
      const biggest = Math.max(1, ...rows.map((row) => row.count));
      list.querySelectorAll(".bar-fill").forEach((fill, i) => (fill.style.width = `${(rows[i].count / biggest) * 100}%`));
    }
  }
}

await load();
