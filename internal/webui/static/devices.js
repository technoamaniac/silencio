// Devices (admin only): each device's hostname, when it was last seen and today's counts, and ways to have it bypass silencio or forget it.
import { ago, boot, bypassMenu, bypassUntil, endBypassButton, getJSON, h, icon, number, send, timeZone } from "/shared.js";

const { ok } = await boot("devices", { admin: true });
const list = document.getElementById("devices");
let bypassEnds;

async function load() {
  clearTimeout(bypassEnds);
  let devices, bypasses;
  try {
    [devices, bypasses] = await Promise.all([getJSON(`/api/devices?tz=${encodeURIComponent(timeZone)}`), getJSON("/api/bypasses")]);
  } catch {
    list.replaceChildren(h("p", { class: "note warn" }, icon("warn"), h("p", {}, "Couldn't load devices.")));

    return;
  }

  const forDevices = bypasses.filter((bypass) => bypass.kind === "device");
  const byDevice = new Map(forDevices.map((bypass) => [bypass.device, bypass]));
  document.getElementById("none").hidden = devices.length > 0;
  list.replaceChildren(...devices.map((device) => row(device, byDevice.get(device.ip))));

  // The list is loaded again when the first bypass ends, so its row changes back by itself.
  const ends = forDevices.filter((bypass) => bypass.endsAt).map((bypass) => new Date(bypass.endsAt) - Date.now());
  if (ends.length > 0) bypassEnds = setTimeout(load, Math.min(Math.max(0, Math.min(...ends)) + 1000, 2 ** 31 - 1));
}

// row shows one device, and whether it is bypassing silencio; Bypass lets it skip silencio for a while, End bypass stops that, Forget drops it until it is seen again.
function row(device, bypass) {
  const name = device.hostname || device.ip;
  const forget = async () => {
    await send("DELETE", `/api/devices/${encodeURIComponent(device.ip)}`);
    await load();
  };

  return h(
    "li",
    { class: "device" },
    h(
      "span",
      { class: "cell main" },
      h("strong", {}, name),
      device.hostname ? h("span", { class: "mono" }, device.ip) : null,
      bypass ? h("span", { class: "bypassing" }, icon("bypassed"), `Bypassing silencio ${bypassUntil(bypass)}`) : null,
    ),
    h("span", { class: "cell" }, "Last seen", h("strong", {}, device.lastSeen ? ago(device.lastSeen) : "never")),
    h("span", { class: "cell" }, "Today", h("strong", {}, `${number(device.today.blocked)} blocked · ${number(device.today.rewritten)} cleaned`)),
    h(
      "span",
      { class: "actions" },
      bypass ? endBypassButton(device.ip, `End bypass for ${name}`) : bypassMenu(device.ip, { label: "Bypass", title: `Bypass silencio for ${name}` }),
      h("button", { class: "button plain compact", type: "button", "aria-label": `Forget ${name}`, onclick: forget }, icon("removed"), "Forget"),
    ),
  );
}

if (ok) {
  addEventListener("bypasschange", load);
  await load();
}
