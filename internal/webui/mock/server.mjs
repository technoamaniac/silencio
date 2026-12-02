// Previews the UI with fake data and a fake event stream, without the Go server: `make ui`, then open http://localhost:8080/.
// Visit /mock?as=visitor, admin or unconfigured to change who is signed in.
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
  admin: { configured: mode !== "unconfigured", signedIn: mode === "admin" },
});

const rulesets = [
  { name: "Example", rules: 24, hosts: ["api.example.com", "ads.example.com", "example.com"], skipped: [{ line: 14, text: "example.com##.banner", reason: "cosmetic filters are not supported" }] },
  { name: "Telemetry", rules: 7, hosts: ["telemetry.example.net", "beacon.example.org"], skipped: [] },
];

const clients = [
  ["10.0.0.31", "Living room TV", "user", 664, 12, []],
  ["10.0.0.23", "Phone", "user", 281, 48, []],
  ["10.0.0.44", "Kitchen tablet", "user", 180, 22, ["img.example.com", "pay.example.net"]],
  ["10.0.0.52", "", "none", 0, 0, []],
].map(([ip, name, nameSource, blocked, rewritten, pinned], i) => ({ ip, name, nameSource, lastSeen: new Date(now - (i + 1) * 20e3).toISOString(), today: { blocked, rewritten }, pinned }));

let seed = 5;
const rnd = () => ((seed = (seed * 9301 + 49297) % 233280) / 233280);

function metrics(range) {
  const hourly = range === "24h";
  const n = { "24h": 24, "7d": 7, "30d": 30 }[range];
  const step = hourly ? 3600e3 : 86400e3;
  const totals = { blocked: 0, aborted: 0, rewritten: 0, allowed: 0, passthrough: 0, removed: 0, dnsQueries: 0 };
  const buckets = Array.from({ length: n }, (_, i) => {
    const blocked = Math.round((hourly ? 60 : 1400) * (0.7 + rnd() * 0.6));
    const bucket = { start: new Date(Math.floor((now - (n - 1 - i) * step) / step) * step).toISOString(), blocked, aborted: Math.round(blocked * 0.03), rewritten: Math.round(blocked * 0.08), allowed: Math.round(blocked * 1.6), passthrough: Math.round(blocked * 0.03), removed: Math.round(blocked * 0.3), dnsQueries: Math.round(blocked * 12) };
    for (const key of Object.keys(totals)) totals[key] += bucket[key];

    return bucket;
  });
  const share = (list) => list.map(([a, b, f]) => [a, b, Math.round(totals.blocked * f)]);
  const admin = mode === "admin";

  return {
    range, buckets, totals, loaded: { rules: 31, hosts: 5, rulesets: 2 },
    ...(admin && {
      topBlockedHosts: share([["example.com", "", 0.46], ["ads.example.com", "", 0.21], ["telemetry.example.net", "", 0.12], ["api.example.com", "", 0.05]]).map(([host, , count]) => ({ host, count })),
      topClients: share([["10.0.0.31", "Living room TV", 0.52], ["10.0.0.23", "Phone", 0.22], ["10.0.0.44", "Kitchen tablet", 0.14]]).map(([ip, name, blocked]) => ({ ip, name, blocked })),
    }),
  };
}

const actions = ["blocked", "blocked", "blocked", "rewritten", "allowed", "allowed", "passthrough", "aborted"];
const paths = ["/ads/slot/home-row", "/v1/feed", "/telemetry/batch", "/beacon/v3/ping", "/v1/account/settings", "/bundle"];
let id = 0;

function fakeEvent() {
  const { ip, name } = clients[id % clients.length];
  const dns = rnd() < 0.35;
  const action = dns ? ["intercepted", "forwarded", "forwarded", "failed"][id % 4] : actions[Math.floor(rnd() * actions.length)];
  const event = { id: ++id, time: new Date().toISOString(), kind: dns ? "dns" : "http", client: { ip, name }, host: ["example.com", "api.example.com", "ads.example.com"][id % 3], action, durationMs: Math.round(rnd() * 80) };
  if (dns) event.qtype = id % 5 === 0 ? "AAAA" : "A";
  else {
    Object.assign(event, { method: id % 4 === 0 ? "POST" : "GET", path: paths[id % paths.length] });
    if (["blocked", "aborted", "rewritten"].includes(action)) Object.assign(event, { rule: "||example.com/ads^", ruleset: "Example" });
    if (action === "rewritten") event.removed = 1 + (id % 5);
  }

  return event;
}

const backlog = Array.from({ length: 40 }, fakeEvent);
const json = (res, body, code = 200) => res.writeHead(code, { "Content-Type": "application/json", "Cache-Control": "no-store" }).end(JSON.stringify(body));

createServer(async (req, res) => {
  const url = new URL(req.url, "http://localhost");
  const admin = mode === "admin";
  if (url.pathname === "/mock") {
    mode = url.searchParams.get("as") ?? "admin";
    res.writeHead(302, { Location: "/" }).end();
  } else if (url.pathname === "/api/status") json(res, status());
  else if (url.pathname === "/api/session") {
    mode = req.method === "POST" ? "admin" : "visitor";
    res.writeHead(204).end();
  } else if (url.pathname === "/api/metrics") json(res, metrics(url.searchParams.get("range") ?? "7d"));
  else if (url.pathname === "/api/rulesets") json(res, rulesets);
  else if (url.pathname === "/ca.crt") res.writeHead(200, { "Content-Type": "application/x-x509-ca-cert" }).end("not a real certificate");
  else if (url.pathname.startsWith("/api/")) {
    if (!admin) return json(res, { error: "sign in" }, 401);
    if (url.pathname === "/api/clients" && req.method === "GET") return json(res, clients);
    if (url.pathname !== "/api/events") return res.writeHead(204).end();

    res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store" });
    const send = (event) => res.write(`id: ${event.id}\nevent: request\ndata: ${JSON.stringify(event)}\n\n`);
    backlog.forEach(send);
    const timer = setInterval(() => send(fakeEvent()), 700);
    req.on("close", () => clearInterval(timer));
  } else {
    let path = normalize(url.pathname).replace(/^(\.\.[/\\])+/, "");
    if (path.endsWith("/")) path += "index.html";
    try {
      res.writeHead(200, { "Content-Type": types[extname(path)] ?? "application/octet-stream" }).end(await readFile(join(staticDir, path)));
    } catch {
      res.writeHead(404).end("not found");
    }
  }
}).listen(port, () => console.log(`silencio UI preview on http://localhost:${port}/ (switch user: /mock?as=visitor|admin|unconfigured)`));
