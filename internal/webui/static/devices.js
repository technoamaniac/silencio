// Devices (admin only): names, today's counts, and the hosts a device made silencio stop decrypting.
import { ago, boot, getJSON, h, icon, number, send } from "/shared.js";

const { ok } = await boot("devices", { admin: true });
const list = document.getElementById("devices");

let clients = [];
let editing = null;

async function load() {
  try {
    clients = await getJSON("/api/clients");
  } catch {
    list.replaceChildren(h("p", { class: "note warn" }, icon("warn"), h("p", {}, "Couldn't load devices.")));

    return;
  }

  document.getElementById("none").hidden = clients.length > 0;
  render();
}

function render() {
  list.replaceChildren(...clients.map(row));
}

// row shows one device; while it is being edited, its name is a field and Edit becomes Save and Cancel.
function row(client) {
  const input =
    editing === client.ip
      ? h("input", { class: "input", id: `name-${client.ip}`, "aria-label": `Name for ${client.ip}`, title: "Leave empty to use the device's own hostname", value: client.nameSource === "user" ? client.name : "", placeholder: client.name || client.ip, maxlength: 64 })
      : null;
  const stop = () => {
    editing = null;
    render();
  };
  const save = async () => {
    await send("PUT", `/api/clients/${encodeURIComponent(client.ip)}`, { name: input.value.trim() });
    editing = null;
    await load();
  };
  input?.addEventListener("keydown", (event) => {
    if (event.key === "Enter") save();
    if (event.key === "Escape") stop();
  });

  return h(
    "li",
    { class: "device" },
    h("span", { class: "cell main" }, input ?? h("strong", {}, client.name || client.ip), h("span", { class: "mono" }, client.ip)),
    h("span", { class: "cell" }, "Last seen", h("strong", {}, ago(client.lastSeen))),
    h("span", { class: "cell" }, "Today", h("strong", {}, `${number(client.today.blocked)} blocked · ${number(client.today.rewritten)} rewritten`)),
    clients.some((c) => c.notDecrypting) ? h("span", { class: "cell alert" }, client.notDecrypting ? h("span", { class: "state-badge warn", title: "This device looked up hosts silencio intercepts, but none of its HTTPS has been decrypted. It may not trust silencio's certificate yet, or its apps ignore it." }, icon("warn"), "No decrypted traffic") : null) : null,
    input
      ? h("span", { class: "actions" }, h("button", { class: "button compact", type: "button", onclick: save }, "Save"), h("button", { class: "button plain compact", type: "button", onclick: stop }, "Cancel"))
      : h("span", { class: "actions" }, h("button", { class: "button plain compact", type: "button", "aria-label": `Edit ${client.name || client.ip}`, onclick: () => {
          editing = client.ip;
          render();
          document.getElementById(`name-${client.ip}`)?.select();
        } }, icon("edit"), "Edit")),
  );
}

if (ok) await load();
