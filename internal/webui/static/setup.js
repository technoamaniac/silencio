// Setup: fills the page from /api/status and tests whether this device uses silencio for DNS and trusts its certificate.
import { boot, copy, deviceCheck } from "/shared.js";

const { status } = await boot("setup");
// setState shows one state in both the header pill and the check card.
const setState = (state) => {
  document.getElementById("summary").dataset.state = state;
  document.getElementById("check").dataset.state = state;
};

// Open the instructions for this device in both steps, and close the others; an unknown device keeps the defaults.
const ua = navigator.userAgent;
const touchMac = navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1;
const device = /iPhone|iPad|iPod/.test(ua) || touchMac ? "iPhone or iPad" : /Android/.test(ua) ? "Android" : /Windows/.test(ua) ? "Windows" : /Macintosh|Mac OS X/.test(ua) ? "Mac" : /Linux|X11|CrOS/.test(ua) ? "Linux" : "";
if (device) {
  for (const platform of document.querySelectorAll("details.platform")) {
    platform.open = platform.querySelector("summary span").firstChild.textContent === device;
  }
}

if (!status) {
  setState("error");
} else {
  document.getElementById("fingerprint").replaceChildren(
    ...status.certificate.sha256
      .split(":")
      .reduce((groups, byte, index) => {
        if (index % 8 === 0) groups.push([]);
        groups.at(-1).push(byte);

        return groups;
      }, [])
      .map((group) => Object.assign(document.createElement("span"), { textContent: group.join(":") })),
  );
  document.getElementById("ip").textContent = status.ip;

  const texts = { fingerprint: status.certificate.sha256, ip: status.ip };
  for (const button of document.querySelectorAll("[data-copy]")) {
    const label = button.querySelector("span");
    const original = label.textContent;
    button.addEventListener("click", () => {
      label.textContent = copy(texts[button.dataset.copy]) ? "Copied" : "Press and hold the text to copy";
      setTimeout(() => (label.textContent = original), 2500);
    });
  }

  const recheck = document.getElementById("recheck");
  const check = async () => {
    setState("checking");
    recheck.disabled = true;
    setState(await deviceCheck(status, { force: true }));
    recheck.disabled = false;
  };
  recheck.addEventListener("click", check);
  await check();
}
