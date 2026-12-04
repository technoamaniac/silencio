// The live feed (admin only): a stream of what silencio did, newest first, with filters and a detail sheet.
import { boot, clock, copy, getJSON, h, icon, number, renew } from "/shared.js";

const { ok } = await boot("live", { admin: true });
if (ok) start();

function start() {
  const maxRows = 300;
  const maxEvents = 2000;
  const httpActions = ["blocked", "rewritten", "allowed", "aborted"];
  const params = new URLSearchParams(location.search);
  const filters = {
    q: params.get("q") ?? "",
    device: params.get("device") ?? "",
    hide: new Set((params.get("hide") ?? "").split(",").filter(Boolean)),
    dns: params.get("dns") === "1",
  };
  const events = []; // Newest first.
  const counts = Object.fromEntries(httpActions.map((name) => [name, 0]));
  let dnsSeen = 0;
  const devices = new Map();
  let lastId = -1;
  let incoming = [];
  let paused = false;
  let waiting = 0; // Events that matched while the view was held.
  let firstTime = null;

  const $ = (id) => document.getElementById(id);
  const list = $("events");
  const sheet = $("sheet");

  $("search-icon").replaceWith(icon("search"));
  $("empty-icon").replaceWith(icon("live"));
  $("search").value = filters.q;

  // One checkbox per HTTP action, and one for DNS lookups, decide what the feed shows.
  const checkbox = (name, checked, onChange) => {
    const count = h("span", { class: "count" }, "0");
    const box = h("input", { type: "checkbox", checked });
    box.addEventListener("change", () => onChange(box.checked));

    return { chip: h("label", { class: "pickbox check" }, box, name, count), count };
  };
  const chips = httpActions.map((name) => ({
    name,
    ...checkbox(name, !filters.hide.has(name), (shown) => {
      if (shown) filters.hide.delete(name);
      else filters.hide.add(name);
      refilter();
    }),
  }));
  const dns = checkbox("dns", filters.dns, (shown) => {
    filters.dns = shown;
    refilter();
  });
  const dnsCount = dns.count;
  $("chips").replaceChildren(...chips.map((c) => c.chip), dns.chip);

  // The menu's button says how many kinds are shown; it closes on an outside click or Escape.
  const show = $("show");
  const updateShow = () => {
    const shown = httpActions.filter((name) => !filters.hide.has(name)).length + (filters.dns ? 1 : 0);
    $("show-summary").textContent = `${shown} of ${httpActions.length + 1}`;
  };
  addEventListener("click", (event) => {
    if (!show.contains(event.target)) show.open = false;
  });
  addEventListener("keydown", (event) => {
    if (event.key === "Escape") show.open = false;
  });
  show.addEventListener("change", updateShow);
  updateShow();

  const pauseButton = $("pause");
  const setPause = (value) => {
    paused = value;
    pauseButton.setAttribute("aria-pressed", String(paused));
    pauseButton.replaceChildren(icon(paused ? "play" : "pause"), paused ? "Resume" : "Pause");
    if (!held()) release();
    else showWaiting();
  };
  pauseButton.addEventListener("click", () => setPause(!paused));

  $("search").addEventListener("input", (event) => {
    filters.q = event.target.value.trim().toLowerCase();
    refilter();
  });
  $("device").addEventListener("change", (event) => {
    filters.device = event.target.value;
    refilter();
  });
  filters.q = filters.q.toLowerCase();

  const held = () => paused || scrollY > 160;
  const newPill = $("new");
  function showWaiting() {
    newPill.hidden = waiting === 0;
    newPill.replaceChildren(icon("up"), `${waiting} new event${waiting === 1 ? "" : "s"}`);
  }
  function release() {
    waiting = 0;
    showWaiting();
    renderAll();
  }
  newPill.addEventListener("click", () => {
    scrollTo({ top: 0 });
    paused = false;
    setPause(false);
    release();
  });
  let wasHeld = false;
  addEventListener("scroll", () => {
    const now = held();
    if (wasHeld && !now) release();
    wasHeld = now;
  }, { passive: true });

  setPause(false);

  function matches(event) {
    if (event.kind === "dns" ? !filters.dns : filters.hide.has(event.action)) return false;
    if (filters.device && event.client.ip !== filters.device) return false;
    if (filters.q && !`${event.host} ${event.path ?? ""} ${event.method ?? ""} ${event.client.name ?? ""} ${event.client.ip} ${event.rule ?? ""}`.toLowerCase().includes(filters.q)) return false;

    return true;
  }

  const who = (event) => event.client.name || event.client.ip;

  function row(event) {
    const quiet = ["blocked", "aborted", "forwarded"].includes(event.action);
    let extra = event.durationMs != null ? `${event.durationMs} ms` : "";
    if (event.action === "rewritten") extra = `${event.removed ?? 0} cleaned`;
    if (event.action === "forwarded") extra = "passed to your DNS, untouched";
    const what = event.kind === "dns" ? event.qtype : event.method ? `${event.method} ${event.path}` : "";
    const node = h(
      "button",
      { class: `ev ${quiet ? "quiet" : ""}`, type: "button", "aria-haspopup": "dialog", onclick: () => openSheet(event) },
      h("time", { class: "ev-time", datetime: event.time }, clock(event.time)),
      h("span", { class: "ev-dev" }, who(event)),
      badge(event.action),
      h("span", { class: "ev-what" }, h("span", { class: "ev-host" }, event.host), h("span", { class: "ev-path" }, what)),
      h("span", { class: `ev-extra ${event.action === "rewritten" ? "removed" : ""}` }, extra),
    );

    return node;
  }

  const badge = (action) => h("span", { class: `badge a-${action}` }, icon(action), action);

  function renderAll() {
    const shown = events.filter(matches).slice(0, maxRows);
    list.replaceChildren(...shown.map(row));
    $("empty").hidden = events.length > 0;
  }
  const refilter = () => {
    const next = new URLSearchParams();
    if (filters.q) next.set("q", filters.q);
    if (filters.device) next.set("device", filters.device);
    if (filters.hide.size) next.set("hide", [...filters.hide].join(","));
    if (filters.dns) next.set("dns", "1");
    history.replaceState(null, "", next.size ? `?${next}` : location.pathname);
    waiting = 0;
    showWaiting();
    renderAll();
  };

  // Events are queued as they arrive and applied once per animation frame.
  let scheduled = false;
  function apply() {
    scheduled = false;
    const batch = incoming;
    incoming = [];
    const fresh = [];
    for (const event of batch) {
      if (event.id <= lastId) continue;
      lastId = event.id;
      events.unshift(event);
      firstTime ??= event.time;
      if (event.kind === "http" && event.action in counts) counts[event.action]++;
      if (event.kind === "dns") dnsSeen++;
      if (!devices.has(event.client.ip)) devices.set(event.client.ip, who(event));
      if (matches(event)) fresh.push(event);
    }

    events.length = Math.min(events.length, maxEvents);
    if (fresh.length === 0) return;

    $("empty").hidden = true;
    if (held()) {
      waiting += fresh.length;
      showWaiting();
    } else if (fresh.length > 50) {
      renderAll();
    } else {
      list.prepend(...fresh.reverse().map(row));
      while (list.children.length > maxRows) list.lastChild.remove();
    }

    for (const { name, chip, count } of chips) count.textContent = number(counts[name]);
    dnsCount.textContent = number(dnsSeen);
    $("since").textContent = `History since ${clock(firstTime).slice(0, 5)} · clears when silencio restarts`;
    const select = $("device");
    const current = select.value;
    select.replaceChildren(h("option", { value: "" }, "All devices"), ...[...devices].map(([ip, name]) => h("option", { value: ip }, name)));
    select.value = devices.has(filters.device) ? filters.device : current;
    renderTiles();
  }

  let totals = null;
  function renderTiles() {
    const tile = (name, iconName, today) => h("div", { class: "stat" }, h("span", { class: "label" }, icon(iconName), name), h("span", { class: "number" }, totals ? number(today) : "–"));
    $("tiles").replaceChildren(
      tile("Blocked", "blocked", (totals?.blocked ?? 0) + (totals?.aborted ?? 0)),
      tile("Rewritten", "rewritten", totals?.rewritten),
      tile("Cleaned", "removed", totals?.removed),
      tile("DNS queries", "dns", totals?.dnsQueries),
    );
  }
  async function loadTotals() {
    try {
      totals = (await getJSON("/api/metrics?range=24h")).totals;
      renderTiles();
    } catch {
      // The tiles keep showing the feed's own counts.
    }
  }
  renderTiles();
  loadTotals();
  setInterval(() => !document.hidden && loadTotals(), 30000);

  // The stream: EventSource reconnects by itself and resumes with Last-Event-ID.
  const stream = $("stream");
  const setStream = (state) => {
    stream.dataset.state = state;
    stream.replaceChildren(state === "live" ? h("span", { class: "live-dot", "aria-hidden": "true" }) : icon("reload"), state === "live" ? "Live" : "Reconnecting…");
  };
  setStream("reconnecting");
  let source;
  let renewed = false;
  const connect = () => {
    const opened = Date.now();
    source = new EventSource("/api/events");
    source.addEventListener("open", () => {
      renewed = false;
      setStream("live");
    });
    source.addEventListener("error", async () => {
      setStream("reconnecting");
      // A refused stream is closed for good, usually as the access token ended: renew it, once, and connect again.
      if (source.readyState === EventSource.CLOSED && !renewed) {
        renewed = true;
        if (await renew(opened)) connect();
      }
    });
    source.addEventListener("request", (message) => {
      incoming.push(JSON.parse(message.data));
      if (!scheduled) {
        scheduled = true;
        requestAnimationFrame(apply);
      }
    });
  };
  connect();
  addEventListener("pagehide", () => source.close());

  // The detail sheet shows every field of one event.
  const notes = {
    blocked: "silencio answered with an empty response, so the app saw nothing to show.",
    aborted: "silencio dropped the connection, so the app saw a network failure.",
    allowed: "No rule matched, so silencio forwarded this request unchanged.",
    forwarded: "Not in any ruleset. silencio passed this lookup to your usual DNS, untouched.",
    intercepted: "This host is in a ruleset, so silencio answered with its own address.",
    failed: "The lookup failed. Your usual DNS did not answer in time.",
  };
  const size = (bytes) => (bytes < 1024 ? `${bytes} B` : bytes < 1 << 20 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / (1 << 20)).toFixed(1)} MB`);
  function openSheet(event) {
    const fields = [
      ["Time", new Date(event.time).toLocaleString()],
      ["Device", event.client.name ? `${event.client.name} · ${event.client.ip}` : `${event.client.ip} (no name yet)`],
      ["Kind", event.kind === "dns" ? "DNS query" : "HTTPS request"],
    ];
    if (event.method) fields.push(["Request", `${event.method} ${event.path}`, true]);
    if (event.proto) fields.push(["Protocol", event.proto]);
    if (event.userAgent) fields.push(["User agent", event.userAgent, true]);
    if (event.status) fields.push(["Reply", event.action === "blocked" ? `${event.status}, answered by silencio` : `${event.status}${event.contentType ? ` · ${event.contentType}` : ""}`, true]);
    if (event.upstreamMs != null && event.status && event.action !== "blocked") fields.push(["Upstream took", `${event.upstreamMs} ms`]);
    if (event.sizeBefore) fields.push(["Body", `${size(event.sizeBefore)} → ${size(event.sizeAfter)} (${event.sizeBefore - event.sizeAfter} bytes removed)`]);
    if (event.qtype) fields.push(["Query type", event.qtype, true]);
    if (event.durationMs != null) fields.push(["Duration", `${event.durationMs} ms`]);
    fields.push(["Event", `#${event.id}`]);

    const note = event.action === "rewritten" ? `silencio cleaned the response before the app got it, taking out ${event.removed ?? 0} ${event.removed === 1 ? "piece" : "pieces"} of it.` : notes[event.action];
    const copyButton = h("button", { class: "button big", type: "button" }, icon("copy"), "Copy rule");
    copyButton.addEventListener("click", () => {
      copyButton.lastChild.textContent = copy(event.rule) ? "Copied" : "Press and hold the rule to copy";
    });
    sheet.replaceChildren(
      h(
        "div",
        { class: "sheet-body" },
        h(
          "div",
          { class: "sheet-head" },
          h("div", {}, badge(event.action), h("h2", { id: "sheet-title" }, event.host)),
          h("button", { class: "close", type: "button", "aria-label": "Close", onclick: () => sheet.close() }, icon("close")),
        ),
        h("p", { class: "muted" }, note),
        h("dl", { class: "fields" }, ...fields.flatMap(([name, value, mono]) => [h("dt", {}, name), h("dd", { class: mono ? "mono" : false }, value)])),
        event.applied?.length
          ? [
              h(
                "div",
                {},
                h("p", { class: "label" }, "Rules applied"),
                h("ul", { class: "applied" }, ...event.applied.map((a) => h("li", {}, h("code", { class: "rule" }, a.rule), h("span", { class: "muted small" }, `cleaned ${a.removed}${a.ruleset ? ` · ruleset ${a.ruleset}` : ""}`)))),
              ),
              copyButton,
            ]
          : event.rule
          ? [
              h("div", {}, h("p", { class: "label" }, "Matched rule", event.ruleset ? ` · ruleset ${event.ruleset}` : ""), h("code", { class: "rule" }, event.rule)),
              copyButton,
            ]
          : null,
      ),
    );
    sheet.showModal();
  }
  sheet.addEventListener("click", (event) => {
    if (event.target === sheet) sheet.close();
  });
}
