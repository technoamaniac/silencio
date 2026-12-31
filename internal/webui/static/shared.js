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
  steered: "M12 4a8 8 0 1 0 0 16a8 8 0 1 0 0-16M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6",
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

// timeZone names the browser's time zone, so the server begins each day where the person is.
export const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;

export const number = (value) => Number(value).toLocaleString();

// sameOriginPath returns next's path, query and fragment if it resolves, as the browser would, to a page on origin whose path doesn't start "//", which a browser would read as another host, and "/" otherwise, so a link can't send the admin to another site.
export function sameOriginPath(next, origin = location.origin) {
  try {
    const target = new URL(next ?? "/", origin);

    return target.origin === origin && !target.pathname.startsWith("//") ? target.pathname + target.search + target.hash : "/";
  } catch {
    return "/";
  }
}

// clock shows a time of day with seconds in 12-hour form, e.g. 2:05:09 PM.
export function clock(iso) {
  return new Date(iso).toLocaleTimeString("en-US", { hour12: true });
}

// clockShort drops the seconds, e.g. 2:05 PM.
export function clockShort(iso) {
  return new Date(iso).toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit", hour12: true });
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

const signedInKey = "silencio.signedin";
const renewedKey = "silencio.renewed";

// rememberSignIn notes that this browser holds a session, so a page that finds its access token gone knows a refresh token may be there to use; both are HttpOnly, so scripts can't look.
export const rememberSignIn = () => localStorage.setItem(signedInKey, "1");

// forgetSignIn notes that this browser holds no session.
export const forgetSignIn = () => localStorage.removeItem(signedInKey);

// renew swaps the refresh token for new tokens and says whether it did; since is when the failed request began, so a tab that finds another tab renewed meanwhile just retries.
// The lock lets one tab at a time spend the token, as a spent token ends the whole session.
export async function renew(since) {
  if (!localStorage.getItem(signedInKey)) return false;

  const run = async () => {
    if (Number(localStorage.getItem(renewedKey)) > since) return true;

    const response = await fetch("/api/session/refresh", { method: "POST", cache: "no-store", signal: AbortSignal.timeout?.(10000) }).catch(() => null);
    if (response?.ok) {
      localStorage.setItem(renewedKey, String(Date.now()));

      return true;
    }

    if (response?.status === 401) forgetSignIn();

    return false;
  };

  return navigator.locks ? navigator.locks.request("silencio-renew", run) : run();
}

// fetchAuthed is fetch that, if the access token has ended, renews it and tries again once.
export async function fetchAuthed(path, init = {}) {
  const started = Date.now();
  const options = { cache: "no-store", signal: AbortSignal.timeout?.(10000), ...init };
  const response = await fetch(path, options);
  if (response.status !== 401 || path.startsWith("/api/session") || !(await renew(started))) return response;

  return fetch(path, options);
}

// getJSON fetches an API path and returns its JSON; failures carry the HTTP status.
export async function getJSON(path, init = {}) {
  const response = await fetchAuthed(path, init);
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

// deviceCheck tests whether this device uses this silencio for DNS and trusts its certificate: "ok", "other" (it reaches a different silencio) or "dns" (it reaches none it trusts).
// HTTPS to the check host succeeds only if DNS reaches a silencio whose root is trusted, and its answer, the root's fingerprint, says which one; any other answer isn't silencio's.
const fingerprintPattern = /^[0-9A-F]{2}(:[0-9A-F]{2}){31}$/;

export async function deviceCheck(status, { force = false } = {}) {
  const cached = JSON.parse(sessionStorage.getItem("silencio.check") ?? "null");
  if (!force && cached && Date.now() - cached.at < 5 * 60 * 1000) return cached.state;

  let state;
  try {
    const response = await fetch(`https://${status.checkHost}/`, { cache: "no-store", signal: AbortSignal.timeout?.(8000) });
    const answer = response.ok ? await response.text() : "";
    state = answer === status.certificate.sha256 ? "ok" : fingerprintPattern.test(answer) ? "other" : "dns";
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
  { key: "overview", label: "Overview", href: "/overview/", admin: true },
  { key: "devices", label: "Devices", href: "/devices/", admin: true },
  { key: "rulesets", label: "Rulesets", href: "/rulesets/", admin: true },
  { key: "setup", label: "Setup", href: "/setup/" },
];

// boot builds the shell around #main for the page called active and returns what the page needs.
// A page that needs the admin gets ok: false, after the shell shows how to sign in, when nobody is signed in.
export async function boot(active, { admin = false } = {}) {
  const main = document.getElementById("main");
  let status = null;
  try {
    const started = Date.now();
    status = await getJSON("/api/status");
    // The status is open to everyone, so it never says an access token has ended; a browser that signed in before tries its refresh token.
    if (!status.admin?.signedIn && (await renew(started))) status = await getJSON("/api/status");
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
              forgetSignIn();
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
    main.replaceChildren(gate(next));

    return { status, ok: false };
  }

  if (active !== "setup" && status) {
    deviceCheck(status).then((state) => {
      if (state !== "ok" && !sessionStorage.getItem("silencio.dismissed")) banner(state);
    });
  }

  return { status, ok: true, signedIn };
}

// gate tells a visitor the page needs the admin, and links to signing in.
function gate(next) {
  return h(
    "div",
    { class: "narrow" },
    h(
      "section",
      { class: "card" },
      h("h1", {}, "Admin only"),
      h("p", { class: "muted" }, "Sign in to see this page."),
      h("a", { class: "button", href: `/signin/?next=${next}` }, icon("lock"), "Admin sign in"),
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
      h(
        "p",
        {},
        h("strong", {}, "This device isn't set up. "),
        state === "other" ? "It uses a different silencio for DNS than this one. " : "It isn't using silencio for DNS or doesn't trust its certificate yet. ",
        h("a", { href: "/setup/" }, "Open Setup"),
      ),
      dismiss,
    ),
  );
}
