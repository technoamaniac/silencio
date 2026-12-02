// Admin sign in: a password form, or how to turn admin features on.
import { boot, h, icon, send } from "/shared.js";

const { status } = await boot("signin");
const params = new URLSearchParams(location.search);
// Only paths on this server are accepted, so the link can't send the admin elsewhere.
const next = /^\/(?!\/)/.test(params.get("next") ?? "") ? params.get("next") : "/";
const card = document.getElementById("card");

if (status?.admin?.signedIn) {
  location.replace(next);
} else if (status && !status.admin.configured) {
  card.replaceChildren(
    h(
      "section",
      { class: "card" },
      h("h1", {}, "Admin sign in"),
      h("p", { class: "muted" }, "Admin features are off: no admin password is set. To turn them on, set one on the machine running silencio and restart it:"),
      h("code", { class: "rule" }, "SILENCIO_ADMIN_PASSWORD=…"),
      h("p", { class: "muted small" }, "Put it in the .env file next to silencio, then restart silencio."),
      h("p", { class: "muted small" }, "Setting up a device? ", h("a", { href: "/setup/" }, "Setup"), " needs no sign-in."),
    ),
  );
} else {
  const error = h("p", { class: "error", id: "pw-error", role: "alert", hidden: true }, icon("warn"), "That password isn't right. Try again.");
  const input = h("input", { class: "input", id: "pw", type: "password", autocomplete: "current-password", required: true, "aria-describedby": "pw-error" });
  const form = h(
    "form",
    { class: "card", onsubmit: async (event) => {
      event.preventDefault();
      try {
        await send("POST", "/api/session", { password: input.value });
        location.assign(next);
      } catch {
        error.hidden = false;
        input.setAttribute("aria-invalid", "true");
        input.select();
      }
    } },
    h("h1", {}, "Admin sign in"),
    h("p", { class: "muted" }, "See the live feed and manage devices."),
    h("label", { class: "label", for: "pw" }, "Password"),
    input,
    error,
    h("button", { class: "button big", type: "submit" }, "Sign in"),
    h("p", { class: "muted small" }, "Setting up a device? ", h("a", { href: "/setup/" }, "Setup"), " needs no sign-in."),
  );
  card.replaceChildren(form);
  input.focus();
}
