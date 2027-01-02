// Previews the UI with fake data and a fake event stream, without the Go server: `make ui`, then open http://localhost:8080/.
// Visit /mock?as=visitor or admin to change who is signed in, and data=default, empty, crowded or failing to seed other situations.
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const staticDir = join(fileURLToPath(new URL(".", import.meta.url)), "..", "static");
const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".webmanifest": "application/manifest+json" };
const port = Number(process.env.PORT ?? 8080);
let mode = "admin";

const now = Date.now();
const status = () => ({
  version: "0.3.0", startedAt: new Date(now - 3.2 * 86400e3).toISOString(), ip: "127.0.0.1", checkHost: "localhost", upstreamOk: true,
  certificate: { sha256: Array.from({ length: 32 }, (_, i) => ((i * 37 + 11) % 256).toString(16).padStart(2, "0").toUpperCase()).join(":"), expires: "2036-09-14T00:00:00Z" },
  admin: { signedIn: mode === "admin" },
});

// manyHosts makes n fake host names so the paged, searchable host list has something long to browse.
function manyHosts(prefix, n) {
  return Array.from({ length: n }, (_, i) => `${prefix}${i.toString(36).padStart(3, "0")}.example.com`);
}

const recent = (hours) => new Date(now - hours * 3600e3).toISOString();
const sub = (key, url, extra = {}) => ({ key, url, lastChecked: recent(3), lastChanged: recent(48), bytes: 1843, ...extra });

// scenarios build what the pages show: the normal case and the ones that stress the layout.
const scenarios = {
  default: () => ({
    rulesets: [
      { name: "Example", key: "example", source: "local", rules: 24, hosts: manyHosts("example", 3568), skipped: [{ line: 14, text: "example.com##.banner", reason: "cosmetic filters are not supported" }], stale: [{ line: 5, text: "||api.example.com/v1/feed^$protobuf-drop-entries=field=2;contains=promo", runs: 2000 }] },
      { name: "Telemetry", key: "telemetry-1a2b3c4d", source: "remote", rules: 7, hosts: [...manyHosts("example", 3), ...manyHosts("telemetry", 2)], skipped: [] },
      { name: "Remote ruleset 9f3c2a1b", key: "ads-9f3c2a1b", source: "remote", rules: 3, hosts: manyHosts("ads", 1), skipped: [] },
    ],
    remoteRulesets: [
      sub("telemetry-1a2b3c4d", "https://lists.example.com/telemetry.txt"),
      sub("ads-9f3c2a1b", "https://example.net/private/ads.txt?token=example-token", { lastChanged: recent(216), bytes: 612 }),
      sub("gone-5e6f7a8b", "https://cdn.example.org/gone.txt", { lastChanged: undefined, bytes: 0, error: "server answered 404 Not Found" }),
    ],
    clients: [
      ["10.0.0.31", "living-room-tv.lan", 664, 12],
      ["10.0.0.23", "phone.lan", 281, 48],
      ["10.0.0.44", "kitchen-tablet.lan", 180, 22],
      ["10.0.0.52", "", 0, 0],
    ],
  }),
  empty: () => ({ rulesets: [], remoteRulesets: [], clients: [] }),
  crowded: () => ({
    rulesets: [
      { name: "A ruleset whose title just keeps going and going so the layout has to wrap it somewhere sensible", key: "long", source: "local", rules: 1200000, hosts: manyHosts("long", 40), hostCount: 2400000, skippedCount: 48213, skipped: Array.from({ length: 7 }, (_, i) => ({ line: 10 + i, text: `example.com##.ad-${i}`, reason: "cosmetic filters are not supported" })) },
      ...Array.from({ length: 24 }, (_, i) => ({ name: `Community list ${i + 1}`, key: `list-${i}-1a2b3c4d`, source: "remote", rules: 100 + i * 37, hosts: manyHosts(`list${i}`, 5), hostCount: 100 + i * 37, skipped: i % 5 === 0 ? [{ line: 3, text: "example.com#@#.x", reason: "element hiding exceptions are not supported" }] : [] })),
      { name: "Remote ruleset 7d8e9f0a", key: "huge-7d8e9f0a", source: "remote", rules: 0, hosts: [], hostCount: 0, skipped: [], dropped: true },
    ],
    remoteRulesets: Array.from({ length: 24 }, (_, i) => sub(`list-${i}-1a2b3c4d`, `https://lists.example.com/community/${"deeply/nested/".repeat(i % 4)}list-${i + 1}.txt?token=${"x".repeat(40)}`, i % 6 === 0 ? { error: "Get \"https://lists.example.com/community\": context deadline exceeded" } : {})),
    clients: Array.from({ length: 30 }, (_, i) => [`10.0.1.${i + 10}`, i % 3 ? `device-${i + 1}-with-a-rather-long-hostname-that-goes-on.example.lan` : "", i * 211, i * 17]),
  }),
  failing: () => {
    const d = scenarios.default();
    d.remoteRulesets = d.remoteRulesets.map((one, i) => ({ ...one, error: ["server answered 503 Service Unavailable", "not a valid ruleset: line 4: a body-editing rule needs a ||host anchor", "Get: dial tcp: lookup lists.example.com: no such host"][i] }));
    d.loadError = 'loading local rulesets: loading ruleset: rulesets/example.txt: line 3 "||www.example.com/api/$json-prune=[": $json-prune: "[": write options as key=value, separated by ;';

    return d;
  },
};
let rulesets, remoteRulesets, clients, loadError, scenario = "default";
let updating = false;
const bypasses = new Map(); // By device, "all" for every device, as the API names them.

function seedScenario(name) {
  scenario = Object.hasOwn(scenarios, name) ? name : "default";
  bypasses.clear();
  const data = scenarios[scenario]();
  rulesets = data.rulesets;
  remoteRulesets = data.remoteRulesets;
  loadError = data.loadError;
  clients = data.clients.map(([ip, hostname, blocked, rewritten], i) => ({ ip, hostname, lastSeen: new Date(now - (i + 1) * 20e3).toISOString(), today: { blocked, rewritten } }));
}
seedScenario("default");

let seed = 5;
const rnd = () => ((seed = (seed * 9301 + 49297) % 233280) / 233280);

function metrics(range) {
  const hourly = range === "24h";
  const n = { "24h": 24, "7d": 7, "30d": 30 }[range];
  const step = hourly ? 3600e3 : 86400e3;
  const totals = { blocked: 0, aborted: 0, rewritten: 0, allowed: 0, removed: 0, dnsQueries: 0, dnsDenied: 0 };
  const buckets = Array.from({ length: n }, (_, i) => {
    const blocked = scenario === "empty" ? 0 : Math.round((hourly ? 60 : 1400) * (0.7 + rnd() * 0.6));
    const bucket = { start: new Date(Math.floor((now - (n - 1 - i) * step) / step) * step).toISOString(), blocked, aborted: Math.round(blocked * 0.03), rewritten: Math.round(blocked * 0.08), allowed: Math.round(blocked * 1.6), removed: Math.round(blocked * 0.3), dnsQueries: Math.round(blocked * 12), dnsDenied: Math.round(blocked * 0.4) };
    for (const key of Object.keys(totals)) totals[key] += bucket[key];

    return bucket;
  });
  const share = (list) => list.map(([a, b, f]) => [a, b, Math.round(totals.blocked * f)]);
  // tail makes up n less busy entries, so the top cards have more rows than they show at once.
  const tail = (n, make) => Array.from({ length: n }, (_, i) => [...make(i), 0.04 / (i + 2)]);
  const admin = mode === "admin";

  return {
    range, buckets, totals, loaded: { rules: rulesets.reduce((sum, r) => sum + r.rules, 0), hosts: rulesets.reduce((sum, r) => sum + (r.hostCount ?? r.hosts.length), 0), rulesets: rulesets.length },
    ...(admin && {
      topBlockedHosts: share([["example.com", "", 0.46], ["ads.example.com", "", 0.21], ["telemetry.example.net", "", 0.12], ["api.example.com", "", 0.05], ...tail(14, (i) => [`cdn${i}.example.org`, ""])]).map(([host, , count]) => ({ host, count })),
      topDevices: share([["10.0.0.31", "Living room TV", 0.52], ["10.0.0.23", "Phone", 0.22], ["10.0.0.44", "Kitchen tablet", 0.14], ...tail(4, (i) => [`10.0.0.${60 + i}`, ""])]).map(([ip, name, blocked]) => ({ ip, name, blocked })),
      topRules: share([["||ads.example.com^", "Example", 0.4], ["||api.example.com/v1/feed^$protobuf-prune-items=element=100;type=2.1;types=9001|9002", "Example", 0.2], ["||telemetry.example.net^", "Telemetry", 0.1], ...tail(12, (i) => [`||ads${i}.example.com^`, "Example"])]).map(([rule, ruleset, count]) => ({ rule, ruleset, count })),
    }),
  };
}

const actions = ["blocked", "blocked", "blocked", "rewritten", "allowed", "allowed", "aborted"];
const paths = ["/ads/slot/home-row", "/v1/feed", "/telemetry/batch", "/beacon/v3/ping", "/v1/account/settings", "/bundle"];
let id = 0;

function fakeEvent() {
  const { ip, hostname } = clients.length ? clients[id % clients.length] : { ip: "10.0.0.9", hostname: "" };
  // A device bypassing silencio is never decrypted, so only its lookups show.
  const bypassing = bypasses.has("all") || bypasses.has(ip);
  const dns = bypassing || rnd() < 0.35;
  const action = dns ? (bypassing ? "bypassed" : ["steered", "denied", "forwarded", "redirected", "forwarded", "failed"][id % 6]) : actions[Math.floor(rnd() * actions.length)];
  const event = { id: ++id, time: new Date().toISOString(), kind: dns ? "dns" : "http", client: { ip, name: hostname }, host: ["example.com", "api.example.com", "ads.example.com"][id % 3], action, durationMs: Math.round(rnd() * 80) };
  if (dns) {
    event.qtype = id % 5 === 0 ? "AAAA" : "A";
    if (action === "denied") Object.assign(event, { host: "ads.example.com", rule: "||ads.example.com^", ruleset: "Example" });
    if (action === "redirected") Object.assign(event, { host: "search.example.com", rule: "||search.example.com^$dnsrewrite=safe.example.com", ruleset: "Example" });
  } else {
    Object.assign(event, { method: id % 4 === 0 ? "POST" : "GET", path: paths[id % paths.length] });
    if (["blocked", "aborted"].includes(action)) Object.assign(event, { rule: "||example.com/ads^", ruleset: "Example" });
    Object.assign(event, { proto: "HTTP/2.0", userAgent: "ExampleApp/4.2 (Android 15)", status: action === "blocked" ? 204 : 200, contentType: "application/x-protobuf" });
    if (action !== "blocked" && action !== "aborted") event.upstreamMs = 20 + (id % 60);
    if (action === "aborted") delete event.status, delete event.contentType;
    if (action === "rewritten") {
      event.removed = 1 + (id % 5);
      Object.assign(event, { sizeBefore: 48210 + id * 13, sizeAfter: 31844 + id * 9 });
      // Some are let through by an exception first, which a cleaning rule still runs after.
      if (id % 3 === 0) Object.assign(event, { rule: "@@||example.com/api/feed", ruleset: "Example" });
    }
    if (action === "rewritten" || (action === "allowed" && id % 2)) {
      event.rewriteRules = [
        { rule: "||example.com/api/feed$protobuf-drop=5", ruleset: "Example", removed: event.removed ?? 0 },
        { rule: "||example.com/api/feed$protobuf-drop-entries=field=2;contains=promo", ruleset: "Example", removed: 0 },
      ];
    }
  }

  return event;
}

const backlog = () => (scenario === "empty" ? [] : Array.from({ length: 40 }, fakeEvent));
const json = (res, body, code = 200) => res.writeHead(code, { "Content-Type": "application/json", "Cache-Control": "no-store" }).end(JSON.stringify(body));

createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  const admin = mode === "admin";
  if (url.pathname === "/mock") {
    mode = url.searchParams.get("as") ?? "admin";
    seedScenario(url.searchParams.get("data") ?? "default");
    res.writeHead(302, { Location: "/" }).end();
  } else if (url.pathname === "/api/status") json(res, status());
  else if (url.pathname === "/api/session/refresh") res.writeHead(401).end("your session ended: sign in again");
  else if (url.pathname === "/api/session") {
    mode = req.method === "POST" ? "admin" : "visitor";
    res.writeHead(204).end();
  } else if (url.pathname === "/ca.crt") res.writeHead(200, { "Content-Type": "application/x-x509-ca-cert" }).end("not a real certificate");
  else if (url.pathname.startsWith("/api/")) {
    if (!admin) return json(res, { error: "sign in" }, 401);
    if (url.pathname === "/api/metrics") return json(res, metrics(url.searchParams.get("range") ?? "7d"));
    if (url.pathname === "/api/rulesets") return json(res, rulesets.map((r) => ({ ...r, hosts: r.hostCount ?? r.hosts.length, skippedCount: r.skippedCount ?? r.skipped.length })));
    if (url.pathname === "/api/check") {
      const host = (url.searchParams.get("host") ?? "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/[/?#].*$/, "");
      if (!host) { res.writeHead(400); res.end("a host name is required"); return; }
      const covering = (r) => r.hosts.filter((entry) => host === entry || host.endsWith(`.${entry}`)).slice(0, 1).map((entry) => ({ list: r.name, entry }));
      const matches = rulesets.filter((r) => r.source === "local").flatMap(covering);
      const [blocked] = rulesets.filter((r) => r.source === "remote").flatMap(covering).map((m) => ({ ...m, entry: `||${m.entry}^` }));
      const redirected = host === "search.example.com" ? { list: "Example", entry: "||search.example.com^$dnsrewrite=safe.example.com" } : undefined;
      return json(res, { host, intercepted: matches.length > 0, matches, blocked, redirected });
    }
    if (url.pathname === "/api/devices" && req.method === "GET") return json(res, clients);
    if (url.pathname.startsWith("/api/devices/") && req.method === "DELETE") {
      clients = clients.filter((one) => one.ip !== decodeURIComponent(url.pathname.slice("/api/devices/".length)));

      return res.writeHead(204).end();
    }
    if (url.pathname === "/api/bypasses") {
      for (const [device, bypass] of bypasses) if (bypass.endsAt && new Date(bypass.endsAt) <= Date.now()) bypasses.delete(device);
      if (req.method === "GET") return json(res, [...bypasses.values()]);

      let body = "";
      for await (const chunk of req) body += chunk;
      const { device, seconds = 0 } = JSON.parse(body || "{}");
      if (bypasses.has(device)) return res.writeHead(409).end(`${device} is already bypassing silencio`);
      const endsAt = seconds > 0 ? new Date(Date.now() + seconds * 1000).toISOString() : null;
      const bypass = device === "all" ? { kind: "every_device", endsAt } : { kind: "device", device, endsAt };
      bypasses.set(device, bypass);

      return json(res, bypass, 201);
    }
    if (url.pathname.startsWith("/api/bypasses/") && req.method === "DELETE") {
      return res.writeHead(bypasses.delete(decodeURIComponent(url.pathname.slice("/api/bypasses/".length))) ? 204 : 404).end();
    }
    if (url.pathname === "/api/remote-rulesets" && req.method === "GET") return json(res, remoteRulesets);
    if (url.pathname === "/api/rulesets/status") return json(res, { loadedAt: recent(1), ...(loadError ? { error: loadError } : {}), updating });
    if (url.pathname === "/api/rulesets/refresh" && req.method === "POST") {
      if (!updating) {
        updating = true;
        setTimeout(() => {
          for (const sub of remoteRulesets) sub.lastChecked = new Date().toISOString();
          updating = false;
        }, 3000);
      }

      return res.writeHead(202).end();
    }

    if (url.pathname !== "/api/events") return res.writeHead(204).end();

    res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store" });
    const send = (event) => res.write(`id: ${event.id}\nevent: request\ndata: ${JSON.stringify(event)}\n\n`);
    backlog().forEach(send);
    const timer = setInterval(() => scenario !== "empty" && send(fakeEvent()), 700);
    req.on("close", () => clearInterval(timer));
  } else {
    let path = normalize(url.pathname).replace(/^(\.\.[/\\])+/, "");
    if (path.endsWith("/")) path += "index.html";
    let body;
    try {
      body = await readFile(join(staticDir, path));
    } catch {
      return res.writeHead(404).end("not found");
    }

    res.writeHead(200, { "Content-Type": types[extname(path)] ?? "application/octet-stream" }).end(body);
  }
}).listen(port, () => console.log(`silencio UI preview on http://localhost:${port}/ (switch user: /mock?as=visitor|admin, seed data: &data=default|empty|crowded|failing)`));
