// Setup: fills the page from /api/status and tests whether this device uses silencio for DNS and trusts its certificate.
import { boot, copy, deviceCheck } from "/shared.js";

const { status } = await boot("setup");
// setState shows one state in both the header pill and the check card.
const setState = (state) => {
  document.getElementById("summary").dataset.state = state;
  document.getElementById("check").dataset.state = state;
};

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
  document.getElementById("expires").textContent = `Valid until ${new Date(status.certificate.expires).toLocaleDateString(undefined, { dateStyle: "long" })}.`;
  document.getElementById("ip").textContent = status.ip;
  document.getElementById("version").textContent = status.version;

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
