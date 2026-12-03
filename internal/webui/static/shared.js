// Shared by every page: the app shell, API calls, the device check and small helpers.
const paths = {
  live: "M5 9v6M9.5 5v14M14 8v8M18.5 11.5v1",
  overview: "M5 20V11M12 20V5M19 20v-6M3 20h18",
  devices: "M4 5h16v11H4zM9 20h6M12 16v4",
  rulesets: "M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01",
  setup: "M12 3l8 3v6c0 4.5-3.4 7.8-8 9-4.6-1.2-8-4.5-8-9V6zM8.5 12l2.5 2.5 4.5-5",
  lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3",
  signout: "M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10",
  info: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M12 11v5M12 7.5v.5",
  warn: "M12 4l9 16H3zM12 10v4M12 17.5v.5",
  ok: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M8 12.5l3 3 5-6",
  close: "M6 6l12 12M18 6L6 18",
  chevron: "M6 9l6 6 6-6",
  edit: "M4 20h4L19 9l-4-4L4 16zM13 7l4 4",
  copy: "M9 9h11v11H9zM5 15V6a2 2 0 0 1 2-2h8",
  reload: "M20 12a8 8 0 1 1-2.5-5.8M20 4v5h-5",
  pause: "M9 5v14M15 5v14",
  play: "M7 5l12 7-12 7z",
  up: "M12 19V5M6 11l6-6 6 6",
  search: "M11 4a7 7 0 1 0 0 14a7 7 0 1 0 0-14M20 20l-4-4",
  removed: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13",
  dns: "M7 17L17 7M9 7h8v8",
  rules: "M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01",
  blocked: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M5.7 5.7l12.6 12.6",
  aborted: "M7 7l10 10M17 7L7 17",
  rewritten: "M4 7h16M4 12h10M4 17h6",
  allowed: "M5 12h14M13 6l6 6-6 6",
  intercepted: "M12 4a8 8 0 1 0 0 16a8 8 0 1 0 0-16M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6",
  forwarded: "M7 17L17 7M9 7h8v8",
  failed: "M12 4l9 16H3zM12 10v4M12 17.5v.5",
  plus: "M12 5v14M5 12h14",
  download: "M12 4v11M7 11l5 5 5-5M5 20h14",
  link: "M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1",
};

const svgNS = "http://www.w3.org/2000/svg";

// icon returns an inline SVG drawn with the stroke style in style.css.
export function icon(name) {
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(svgNS, "path");
  path.setAttribute("d", paths[name]);
  svg.append(path);

  return svg;
}

// h builds an element; props set attributes, "on*" props add listeners, and children may be text or nodes.
export function h(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === false || value == null) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : value);
  }

  node.append(...children.flat().filter((child) => child != null && child !== false));

  return node;
}

export const number = (value) => Number(value).toLocaleString();

export function clock(iso) {
  return new Date(iso).toLocaleTimeString([], { hour12: false });
}

// ago says how long ago an RFC 3339 time was.
export function ago(iso) {
  const seconds = Math.max(0, Math.round((Date.now() - new Date(iso)) / 1000));
  if (seconds < 10) return "just now";
  if (seconds < 60) return `${seconds} s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} h ago`;

  return `${Math.round(seconds / 86400)} d ago`;
}

// getJSON fetches an API path and returns its JSON; failures carry the HTTP status.
export async function getJSON(path, init = {}) {
  const response = await fetch(path, { cache: "no-store", signal: AbortSignal.timeout?.(10000), ...init });
  if (!response.ok) throw Object.assign(new Error(response.statusText), { status: response.status });

  return response.status === 204 ? null : response.json();
}

// send makes a request whose body, if any, is JSON.
export function send(method, path, body) {
  return getJSON(path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
}

// copy puts text on the clipboard; a self-signed page may not get navigator.clipboard, so it selects a hidden box instead.
export function copy(text) {
  const box = Object.assign(document.createElement("textarea"), { value: text, readOnly: true, className: "offscreen" });
  document.body.append(box);
  box.select();
  box.setSelectionRange(0, text.length);
  const copied = document.execCommand("copy");
  box.remove();

  return copied;
}

// deviceCheck tests whether this device uses silencio for DNS and trusts its certificate: "ok" or "dns".
// HTTPS to the check host succeeds only if DNS reaches silencio and the root is trusted.
export async function deviceCheck(status, { force = false } = {}) {
  const cached = JSON.parse(sessionStorage.getItem("silencio.check") ?? "null");
  if (!force && cached && Date.now() - cached.at < 5 * 60 * 1000) return cached.state;

  let state = "ok";
  try {
    await fetch(`https://${status.checkHost}/`, { mode: "no-cors", cache: "no-store", signal: AbortSignal.timeout?.(8000) });
  } catch {
    state = "dns";
  }

  sessionStorage.setItem("silencio.check", JSON.stringify({ state, at: Date.now() }));
  if (state === "ok") localStorage.setItem("silencio.ready", "1");

  return state;
}

export const hasPassed = () => localStorage.getItem("silencio.ready") === "1";

const pages = [
  { key: "live", label: "Live", href: "/live/", admin: true },
  { key: "overview", label: "Overview", href: "/overview/" },
  { key: "devices", label: "Devices", href: "/devices/", admin: true },
  { key: "rulesets", label: "Rulesets", href: "/rulesets/" },
  { key: "setup", label: "Setup", href: "/setup/" },
];

// boot builds the shell around #main for the page called active and returns what the page needs.
// A page that needs the admin gets ok: false, after the shell shows how to sign in, when nobody is signed in.
export async function boot(active, { admin = false } = {}) {
  const main = document.getElementById("main");
  let status = null;
  try {
    status = await getJSON("/api/status");
  } catch {
    main.prepend(h("p", { class: "note warn", role: "alert" }, icon("warn"), h("p", {}, "Couldn't reach silencio. Reload the page.")));
  }

  const signedIn = Boolean(status?.admin?.signedIn);
  const next = encodeURIComponent(location.pathname + location.search);
  // account is built twice, once for the sidebar and once for the phone's top bar.
  const account = () =>
    signedIn
      ? h(
          "button",
          {
            class: "linkish",
            type: "button",
            onclick: async () => {
              await send("DELETE", "/api/session").catch(() => {});
              location.assign("/overview/");
            },
          },
          icon("signout"),
          "Sign out",
        )
      : h("a", { class: "linkish", href: `/signin/?next=${next}` }, icon("lock"), "Admin sign in");
  const brand = () => h("a", { class: "brand", href: "/" }, icon("live"), "silencio");

  document.getElementById("nav").replaceChildren(
    brand(),
    ...pages
      .filter((page) => !page.admin || signedIn)
      .map((page) => h("a", { class: "tab", href: page.href, "aria-current": page.key === active ? "page" : false }, icon(page.key), page.label)),
    h("div", { class: "spacer" }),
    h("div", { class: "foot" }, h("span", {}, status ? `${status.version} · ${status.ip}` : ""), account()),
  );
  document.getElementById("topbar").replaceChildren(brand(), account());

  if (admin && !signedIn) {
    main.replaceChildren(gate(status, next));

    return { status, ok: false };
  }

  if (active !== "setup" && status) {
    deviceCheck(status).then((state) => {
      if (state !== "ok" && !sessionStorage.getItem("silencio.dismissed")) banner(state);
    });
  }

  return { status, ok: true, signedIn };
}

// gate explains how to sign in, or how to turn admin features on.
function gate(status, next) {
  const configured = status?.admin?.configured;

  return h(
    "div",
    { class: "narrow" },
    h(
      "section",
      { class: "card" },
      h("h1", {}, "Admin only"),
      configured
        ? h("p", { class: "muted" }, "Sign in to see the live feed and manage devices.")
        : [
            h("p", { class: "muted" }, "Admin features are off: no admin password is set. To turn them on, set one on the machine running silencio and restart it:"),
            h("code", { class: "rule" }, "SILENCIO_ADMIN_PASSWORD=…"),
          ],
      configured ? h("a", { class: "button", href: `/signin/?next=${next}` }, icon("lock"), "Admin sign in") : null,
    ),
  );
}

function banner(state) {
  const dismiss = h("button", { class: "close", type: "button", "aria-label": "Dismiss", onclick: () => {
    sessionStorage.setItem("silencio.dismissed", "1");
    holder.replaceChildren();
  } }, icon("close"));
  const holder = document.getElementById("banner");
  holder.replaceChildren(
    h(
      "div",
      { class: "note warn", role: "status" },
      icon("warn"),
      h("p", {}, h("strong", {}, "This device isn't set up. "), "It isn't using silencio for DNS or doesn't trust its certificate yet. ", h("a", { href: "/setup/" }, "Open Setup")),
      dismiss,
    ),
  );
}
