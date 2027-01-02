// The live feed (admin only): a stream of what silencio did, newest first, with filters and a detail sheet.
import { boot, clock, clockShort, closeButton, closeOnBackdrop, copy, getJSON, h, icon, number, renew } from "/shared.js";

const { ok } = await boot("live", { admin: true });
if (ok) start();

function start() {
  const maxRows = 300;
  const maxEvents = 2000;
  const groups = [
    { title: "Web requests", kind: "HTTPS", about: "A device asked a site in your rulesets for something.", actions: ["blocked", "aborted", "rewritten", "allowed"] },
    { title: "Address lookups", kind: "DNS", about: "A device asked where a site is before visiting it.", actions: ["steered", "denied", "redirected", "bypassed", "forwarded", "failed"] },
  ];
  // What each action is called on screen, in words anyone can follow; the API keeps its own names.
  const labels = { blocked: "emptied", aborted: "cut off", rewritten: "cleaned", allowed: "let through", steered: "sent for filtering", denied: "site blocked", redirected: "redirected", bypassed: "bypassed", forwarded: "passed on", failed: "no answer" };
  const allActions = groups.flatMap((group) => group.actions);
  // Address lookups are many, so they start hidden, except the few a rule blocked or redirected and those of devices bypassing silencio, which are all a bypass leaves to see.
  const hiddenAtFirst = groups[1].actions.filter((name) => !["denied", "redirected", "bypassed"].includes(name));
  const params = new URLSearchParams(location.search);
  const filters = {
    q: params.get("q") ?? "",
    device: params.get("device") ?? "",
    hide: new Set(params.has("hide") ? params.get("hide").split(",").filter(Boolean) : hiddenAtFirst),
  };
  const events = []; // Newest first.
  const counts = Object.fromEntries(allActions.map((name) => [name, 0]));
  const devices = new Map();
  let lastId = -1;
  let incoming = [];
  let frozen = false;
  let waiting = 0; // Events that matched while the view was held.
  let firstTime = null;

  const $ = (id) => document.getElementById(id);
  const list = $("events");
  const sheet = closeOnBackdrop($("sheet"));

  $("search-icon").replaceWith(icon("search"));
  $("empty-icon").replaceWith(icon("live"));
  $("search").value = filters.q;

  // One checkbox per action, in a group for each kind of event, decides what the feed shows.
  const checkbox = (name, checked, onChange) => {
    const count = h("span", { class: "count" }, "0");
    const box = h("input", { type: "checkbox", checked });
    box.addEventListener("change", () => onChange(box.checked));

    return { chip: h("label", { class: "pickbox check" }, box, labels[name], count), count };
  };
  const chips = allActions.map((name) => ({
    name,
    ...checkbox(name, !filters.hide.has(name), (shown) => {
      if (shown) filters.hide.delete(name);
      else filters.hide.add(name);
      refilter();
    }),
  }));
  $("chips").replaceChildren(
    ...groups.flatMap((group) => [h("span", { class: "menu-group" }, group.title), ...chips.filter((c) => group.actions.includes(c.name)).map((c) => c.chip)]),
  );

  // The menu's button says how many kinds are shown; it closes on an outside click or Escape.
  const show = $("show");
  const updateShow = () => {
    const shown = allActions.filter((name) => !filters.hide.has(name)).length;
    $("show-summary").textContent = `${shown} of ${allActions.length}`;
  };
  addEventListener("click", (event) => {
    if (!show.contains(event.target)) show.open = false;
  });
  addEventListener("keydown", (event) => {
    if (event.key === "Escape") show.open = false;
  });
  show.addEventListener("change", updateShow);
  updateShow();

  const freezeButton = $("freeze");
  const setFrozen = (value) => {
    frozen = value;
    freezeButton.setAttribute("aria-pressed", String(frozen));
    freezeButton.replaceChildren(icon(frozen ? "play" : "pause"), frozen ? "Unfreeze" : "Freeze");
    if (!held()) release();
    else showWaiting();
  };
  freezeButton.addEventListener("click", () => setFrozen(!frozen));
  $("legend").prepend(icon("info"));
  $("legend").addEventListener("click", openLegend);

  $("search").addEventListener("input", (event) => {
    filters.q = event.target.value.trim().toLowerCase();
    refilter();
  });
  $("device").addEventListener("change", (event) => {
    filters.device = event.target.value;
    refilter();
  });
  filters.q = filters.q.toLowerCase();

  const held = () => frozen || scrollY > 160;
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
    setFrozen(false);
    release();
  });
  let wasHeld = false;
  addEventListener("scroll", () => {
    const now = held();
    if (wasHeld && !now) release();
    wasHeld = now;
  }, { passive: true });

  setFrozen(false);

  function matches(event) {
    if (filters.hide.has(event.action)) return false;
    if (filters.device && event.client.ip !== filters.device) return false;
    if (filters.q && !`${event.host} ${event.path ?? ""} ${event.method ?? ""} ${event.client.name ?? ""} ${event.client.ip} ${event.rule ?? ""} ${(event.rewriteRules ?? []).map((run) => run.rule).join(" ")}`.toLowerCase().includes(filters.q)) return false;

    return true;
  }

  const who = (event) => event.client.name || event.client.ip;

  function row(event) {
    const quiet = ["blocked", "aborted", "denied"].includes(event.action);
    let extra = event.durationMs != null ? `${event.durationMs} ms` : "";
    if (event.action === "rewritten") extra = `${event.removed ?? 0} cleaned`;
    const what = event.kind === "dns" ? event.qtype : event.method ? `${event.method} ${event.path}` : "";
    const node = h(
      "button",
      { class: `ev ${quiet ? "quiet" : ""}`, type: "button", "aria-haspopup": "dialog", onclick: () => openSheet(event) },
      h("time", { class: "ev-time", datetime: event.time }, clock(event.time)),
      h("span", { class: "ev-dev" }, who(event)),
      h("span", { class: "ev-label" }, h("span", { class: "ev-kind" }, event.kind === "dns" ? "DNS" : "HTTPS"), badge(event.action)),
      h("span", { class: "ev-what" }, h("span", { class: "ev-host" }, event.host), h("span", { class: "ev-path" }, what)),
      h("span", { class: `ev-extra ${event.action === "rewritten" ? "removed" : ""}` }, extra),
    );

    return node;
  }

  const badge = (action) => h("span", { class: `badge a-${action}` }, icon(action), labels[action] ?? action);

  function renderAll() {
    const shown = events.filter(matches).slice(0, maxRows);
    list.replaceChildren(...shown.map(row));
    $("empty").hidden = events.length > 0;
  }
  const refilter = () => {
    const next = new URLSearchParams();
    if (filters.q) next.set("q", filters.q);
    if (filters.device) next.set("device", filters.device);
    if (filters.hide.size !== hiddenAtFirst.length || !hiddenAtFirst.every((name) => filters.hide.has(name))) next.set("hide", [...filters.hide].join(","));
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
      if (event.action in counts) counts[event.action]++;
      if (!devices.has(event.client.ip)) devices.set(event.client.ip, who(event));
      if (matches(event)) fresh.push(event);
    }

    events.length = Math.min(events.length, maxEvents);
    $("empty").hidden = events.length > 0;
    if (fresh.length > 0 && held()) {
      waiting += fresh.length;
      showWaiting();
    } else if (fresh.length > 50) {
      renderAll();
    } else if (fresh.length > 0) {
      list.prepend(...fresh.reverse().map(row));
      while (list.children.length > maxRows) list.lastChild.remove();
    }

    for (const { name, chip, count } of chips) count.textContent = number(counts[name]);
    $("since").textContent = `History since ${clockShort(firstTime)} · clears on restart`;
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
      tile("Blocked today", "blocked", (totals?.blocked ?? 0) + (totals?.aborted ?? 0) + (totals?.dnsDenied ?? 0)),
      tile("Cleaned today", "rewritten", totals?.rewritten),
      tile("Items removed", "removed", totals?.removed),
      tile("Let through", "allowed", totals?.allowed),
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

  // The stream: EventSource reconnects by itself and resumes with Last-Event-ID; a note shows only while it is down.
  const stream = $("stream");
  stream.replaceChildren(icon("reload"), "Reconnecting…");
  let source;
  let renewed = false;
  const connect = () => {
    const opened = Date.now();
    source = new EventSource("/api/events");
    source.addEventListener("open", () => {
      renewed = false;
      stream.hidden = true;
    });
    source.addEventListener("error", async () => {
      stream.hidden = false;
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

  // The detail sheet says what happened in a sentence, with the technical fields folded away.
  const notes = {
    blocked: "Blocked with an empty reply, so the app carried on as if there was nothing to show.",
    aborted: "Blocked by cutting the connection, so the app saw a network error; some apps only give up on an error.",
    allowed: "No rule matched, so this went through unchanged.",
    forwarded: "This site isn't filtered, so it was looked up as usual.",
    steered: "The device was sent here instead of to the real site, so each request is checked against your rules.",
    denied: "Blocked before the device could connect: a rule blocks this whole site.",
    redirected: "A rule sent the device somewhere else for this site, so it connects there instead.",
    bypassed: "This device is bypassing filtering, so it looked this site up as usual and connects to it directly.",
    failed: "The lookup got no answer, so the device may not have reached this site.",
  };
  // What each action means in general, for the legend; notes say what happened to one event.
  const meanings = {
    blocked: ["A rule blocked it with an empty reply, so the app shows nothing there. Only rules ending in ", h("code", {}, "$redirect=nooptext"), " do this."],
    aborted: "A rule blocked it by dropping the connection, so the app sees a network error. Blocking rules do this unless they ask for an empty reply.",
    rewritten: "Ads or other unwanted parts were removed from the reply before the app got it.",
    allowed: "No rule applied, or the cleaning rules found nothing to remove, so it went through unchanged.",
    steered: "The device was sent here instead of to the real site, so each request is checked against your rules. Nothing is blocked yet; each request shows up as its own row.",
    denied: "The lookup got no address, because a rule blocks the whole site, so the device can't connect at all.",
    redirected: ["A rule answered with another site or address, such as a safer version of a search site, so the device connects there instead. Only rules with ", h("code", {}, "$dnsrewrite"), " do this."],
    bypassed: "The device is bypassing filtering, set on Overview or Devices, so the site was looked up as usual and the device connects to it directly until the bypass ends.",
    forwarded: "This site isn't in your rulesets, so it was looked up as usual and left alone.",
    failed: "The lookup got no answer, so the device may not reach the site.",
  };
  function openLegend() {
    const group = ({ title, kind, about, actions }) =>
      h(
        "section",
        { class: "legend-group" },
        h("h3", {}, title, " ", h("span", { class: "ev-kind" }, kind)),
        h("p", { class: "muted" }, about),
        h("dl", { class: "fields legend" }, ...actions.flatMap((name) => [h("dt", {}, badge(name)), h("dd", {}, ...[meanings[name]].flat())])),
      );
    sheet.replaceChildren(
      h(
        "div",
        { class: "sheet-body" },
        h("div", { class: "sheet-head" }, h("h2", { id: "sheet-title", class: "plain" }, "What these mean"), closeButton(sheet)),
        h("p", { class: "muted" }, "Only the sites in your rulesets are filtered. Tap any row to see why it happened."),
        ...groups.map(group),
      ),
    );
    sheet.showModal();
  }
  const items = (n) => `${n} ${n === 1 ? "item" : "items"}`;
  // ruleCard shows one rule as a card: what it did beside its ruleset, then the rule beside a button that copies it.
  function ruleCard(text, outcome, ruleset, quiet = false) {
    const button = h("button", { class: "icon-button", type: "button", "aria-label": "Copy rule", title: "Copy rule" }, icon("copy"));
    button.addEventListener("click", () => {
      const copied = copy(text);
      button.replaceChildren(icon(copied ? "ok" : "copy"));
      button.title = copied ? "Copied" : "Press and hold the rule to copy";
      button.setAttribute("aria-label", button.title);
    });

    return h(
      "li",
      { class: "rule-card" },
      h("div", { class: "rule-row" }, h("strong", { class: quiet ? "muted" : false }, outcome), ruleset ? h("span", { class: "ruleset-tag" }, icon("rules"), ruleset) : null),
      h("div", { class: "rule-row" }, h("code", { class: "rule-text" }, text), button),
    );
  }
  const size = (bytes) => (bytes < 1024 ? `${bytes} B` : bytes < 1 << 20 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / (1 << 20)).toFixed(1)} MB`);
  function openSheet(event) {
    const fields = [
      ["When", new Date(event.time).toLocaleString("en-US", { hour12: true })],
      ["Device", who(event)],
    ];
    const details = [
      ["Address", event.client.ip, true],
      ["Kind", event.kind === "dns" ? "DNS lookup" : "HTTPS request"],
    ];
    if (event.method) details.push(["Request", `${event.method} ${event.path}`, true]);
    if (event.proto) details.push(["Protocol", event.proto]);
    if (event.userAgent) details.push(["User agent", event.userAgent, true]);
    if (event.status) details.push(["Reply", event.action === "blocked" ? `${event.status}, answered in place of the site` : `${event.status}${event.contentType ? ` · ${event.contentType}` : ""}`, true]);
    if (event.upstreamMs != null && event.status && event.action !== "blocked") details.push(["Upstream took", `${event.upstreamMs} ms`]);
    if (event.sizeBefore) details.push(["Body", `${size(event.sizeBefore)} → ${size(event.sizeAfter)} (${event.sizeBefore - event.sizeAfter} bytes removed)`]);
    if (event.qtype) details.push(["Query type", event.qtype, true]);
    if (event.durationMs != null) details.push(["Duration", `${event.durationMs} ms`]);
    details.push(["Event", `#${event.id}`]);

    const rewrites = event.rewriteRules ?? [];
    const anyFailed = rewrites.some((run) => run.failed);
    // When a rule fails, silencio sends the original reply, so the others' edits are dropped too.
    const outcome = (run) => (run.failed ? "Failed, so the reply was sent unchanged" : anyFailed ? "Undone, as another rule failed" : run.removed ? `Removed ${items(run.removed)}` : "Removed nothing");
    // The rule that decided the request comes first, then the cleaning rules in the order they ran; on a cleaned reply, that rule is an exception, which let it through.
    const decided = labels[event.action === "rewritten" ? "allowed" : event.action];
    const cards = [
      ...(event.rule ? [ruleCard(event.rule, decided[0].toUpperCase() + decided.slice(1), event.ruleset)] : []),
      ...rewrites.map((run) => ruleCard(run.rule, outcome(run), run.ruleset, !run.removed)),
    ];
    let note = notes[event.action];
    if (event.action === "rewritten") note = `${items(event.removed ?? 0)} removed from this before the app got it.`;
    else if (event.action === "allowed" && event.rule) note = "An exception rule let this through unchanged.";
    else if (event.action === "allowed" && rewrites.length) note = anyFailed ? "A cleaning rule failed, so the reply went through unchanged." : "The cleaning rules found nothing to remove, so the reply went through unchanged.";
    const fieldList = (rows) => h("dl", { class: "fields" }, ...rows.flatMap(([name, value, mono]) => [h("dt", {}, name), h("dd", { class: mono ? "mono" : false }, value)]));
    sheet.replaceChildren(
      h(
        "div",
        { class: "sheet-body" },
        h(
          "div",
          { class: "sheet-head" },
          h("div", {}, badge(event.action), h("h2", { id: "sheet-title" }, event.host)),
          closeButton(sheet),
        ),
        h("p", { class: "muted" }, note),
        fieldList(fields),
        cards.length ? h("div", {}, h("p", { class: "label" }, cards.length === 1 ? "Rule used" : "Rules used, in order"), h("ul", { class: "applied" }, ...cards)) : null,
        h("details", { class: "tech" }, h("summary", {}, "Technical details"), fieldList(details)),
      ),
    );
    sheet.showModal();
  }
}
