// Devices (admin only): each device's hostname, when it was last seen and today's counts, and a way to forget one.
import { ago, boot, getJSON, h, icon, number, send, timeZone } from "/shared.js";

const { ok } = await boot("devices", { admin: true });
const list = document.getElementById("devices");

async function load() {
  let devices;
  try {
    devices = await getJSON(`/api/devices?tz=${encodeURIComponent(timeZone)}`);
  } catch {
    list.replaceChildren(h("p", { class: "note warn" }, icon("warn"), h("p", {}, "Couldn't load devices.")));

    return;
  }

  document.getElementById("none").hidden = devices.length > 0;
  list.replaceChildren(...devices.map(row));
}

// row shows one device; Forget drops it until it is seen again.
function row(device) {
  const forget = async () => {
    await send("DELETE", `/api/devices/${encodeURIComponent(device.ip)}`);
    await load();
  };

  return h(
    "li",
    { class: "device" },
    h("span", { class: "cell main" }, h("strong", {}, device.hostname || device.ip), device.hostname ? h("span", { class: "mono" }, device.ip) : null),
    h("span", { class: "cell" }, "Last seen", h("strong", {}, device.lastSeen ? ago(device.lastSeen) : "never")),
    h("span", { class: "cell" }, "Today", h("strong", {}, `${number(device.today.blocked)} blocked · ${number(device.today.rewritten)} rewritten`)),
    h("span", { class: "actions" }, h("button", { class: "button plain compact", type: "button", "aria-label": `Forget ${device.hostname || device.ip}`, onclick: forget }, icon("removed"), "Forget")),
  );
}

if (ok) await load();
