// Admin sign in: a password form.
import { boot, h, icon, rememberSignIn, sameOriginPath, send } from "/shared.js";

const { status } = await boot("signin");
const params = new URLSearchParams(location.search);
const next = sameOriginPath(params.get("next"));
const card = document.getElementById("card");

if (status?.admin?.signedIn) {
  location.replace(next);
} else {
  const error = h("p", { class: "error", id: "pw-error", role: "alert", hidden: true }, icon("warn"), "That username or password isn't right. Try again.");
  const user = h("input", { class: "input", id: "user", type: "text", autocomplete: "username", required: true });
  const input = h("input", { class: "input", id: "pw", type: "password", autocomplete: "current-password", required: true, "aria-describedby": "pw-error" });
  const form = h(
    "form",
    { class: "card", onsubmit: async (event) => {
      event.preventDefault();
      try {
        await send("POST", "/api/session", { username: user.value, password: input.value });
        rememberSignIn();
        location.assign(next);
      } catch {
        error.hidden = false;
        input.setAttribute("aria-invalid", "true");
        input.select();
      }
    } },
    h("h1", {}, "Admin sign in"),
    h("p", { class: "muted" }, "See the live feed and manage devices."),
    h("label", { class: "label", for: "user" }, "Username"),
    user,
    h("label", { class: "label", for: "pw" }, "Password"),
    input,
    error,
    h("button", { class: "button big", type: "submit" }, "Sign in"),
    h("p", { class: "muted small" }, "Setting up a device? ", h("a", { href: "/setup/" }, "Setup"), " needs no sign-in."),
  );
  card.replaceChildren(form);
  user.focus();
}
