// Devices (admin only): names, today's counts, and the hosts a device made silencio stop decrypting.
import { ago, boot, getJSON, h, icon, number, send } from "/shared.js";

const { ok } = await boot("devices", { admin: true });
const list = document.getElementById("devices");
let open = new URLSearchParams(location.search).get("open");

const setups = {
  ok: ["state-badge ok", "ok", "Set up"],
  trust: ["state-badge warn", "warn", "Certificate not trusted"],
  dns: ["state-badge", "info", "DNS only so far"],
};

async function load() {
  let clients;
  try {
    clients = await getJSON("/api/clients");
  } catch {
    list.replaceChildren(h("p", { class: "note warn" }, icon("warn"), h("p", {}, "Couldn't load devices.")));

    return;
  }

  document.getElementById("none").hidden = clients.length > 0;
  list.replaceChildren(...clients.map(card));
}

function card(client) {
  const named = client.name && client.nameSource !== "none";
  const sources = { user: "named by you", "reverse-dns": "hostname", none: "no name found" };
  const setup = setups[client.setup];
  const details = h("details", { class: "accordion", open: open === client.ip });
  details.addEventListener("toggle", () => {
    if (details.open) open = client.ip;
    else if (open === client.ip) open = null;
  });

  const input = h("input", { class: "input", id: `name-${client.ip}`, value: client.nameSource === "user" ? client.name : "", placeholder: named ? client.name : client.ip });
  const form = h(
    "form",
    { onsubmit: async (event) => {
      event.preventDefault();
      await send("PUT", `/api/clients/${encodeURIComponent(client.ip)}`, { name: input.value.trim() });
      await load();
    } },
    h("label", { class: "label", for: input.id }, "Name"),
    h("div", { class: "form-row" }, input, h("button", { class: "button", type: "submit" }, "Save"), h("button", { class: "button plain", type: "button", onclick: () => (details.open = false) }, "Cancel")),
    h("span", { class: "muted small" }, client.nameSource === "user" ? "Clear the field to go back to the hostname." : "Leave it empty to keep the hostname."),
  );

  const pins = h(
    "div",
    {},
    h("h3", {}, "Passed through for this device"),
    h("p", { class: "muted small" }, "This device rejected silencio's certificate for these hosts, so silencio stopped decrypting them. Forget one to try again."),
    client.pinned?.length
      ? h(
          "ul",
          { class: "pins" },
          ...client.pinned.map((host) =>
            h(
              "li",
              {},
              h("span", { class: "host" }, icon("passthrough"), host),
              h("button", { class: "linkish", type: "button", "aria-label": `Forget ${host}`, onclick: async () => {
                await send("DELETE", `/api/pinned?client=${encodeURIComponent(client.ip)}&host=${encodeURIComponent(host)}`);
                await load();
              } }, icon("reload"), "Forget"),
            ),
          ),
        )
      : h("p", { class: "muted small" }, "None."),
  );

  details.append(
    h(
      "summary",
      {},
      h("span", { class: "cell main" }, h("strong", {}, client.name || client.ip), h("span", {}, h("span", { class: "mono" }, client.ip), ` · ${sources[client.nameSource] ?? ""}`)),
      h("span", { class: "cell" }, "Last seen", h("strong", {}, ago(client.lastSeen))),
      h("span", { class: "cell" }, "Today", h("strong", {}, `${number(client.today.blocked)} blocked · ${number(client.today.rewritten)} rewritten`)),
      setup ? h("span", { class: "cell" }, h("span", { class: setup[0] }, icon(setup[1]), setup[2])) : null,
      h("span", { class: "chev" }, icon("chevron")),
    ),
    h("div", { class: "detail" }, form, pins),
  );

  return h("li", {}, details);
}

if (ok) await load();
