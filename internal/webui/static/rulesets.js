// Rulesets (everyone): what is loaded, the hosts silencio acts on, and any lines it skipped.
import { boot, getJSON, h, icon, number } from "/shared.js";

await boot("rulesets");

let sets;
try {
  sets = await getJSON("/api/rulesets");
} catch {
  document.getElementById("sets").replaceChildren(h("p", { class: "note warn" }, icon("warn"), h("p", {}, "Couldn't load rulesets.")));
}

if (sets) {
  const hosts = [...new Set(sets.flatMap((set) => set.hosts))].sort();
  const rules = sets.reduce((sum, set) => sum + set.rules, 0);
  document.getElementById("summary").textContent = `${sets.length} ${sets.length === 1 ? "ruleset" : "rulesets"} · ${number(rules)} rules · ${hosts.length} hosts`;
  document.getElementById("hosts-lede").textContent = `silencio answers DNS for ${hosts.length === 1 ? "this host" : `these ${hosts.length} hosts`} and inspects their HTTPS. Every other host goes straight to your usual DNS and is never decrypted.`;
  document.getElementById("hosts").replaceChildren(...hosts.map((host) => h("li", {}, host)));
  document.getElementById("sets").replaceChildren(
    ...(sets.length === 0 ? [h("p", { class: "muted" }, "No rulesets are loaded, so silencio isn't acting on any host.")] : []),
    ...sets.map((set) =>
      h(
        "li",
        {},
        h(
          "details",
          { class: "accordion" },
          h(
            "summary",
            {},
            h("span", { class: "cell main" }, h("strong", {}, set.name)),
            h("span", { class: "cell" }, h("strong", {}, number(set.rules)), "rules"),
            h("span", { class: "cell" }, h("strong", {}, number(set.hosts.length)), "hosts"),
            h("span", { class: "cell" }, set.skipped.length ? h("span", { class: "state-badge warn" }, icon("warn"), `${set.skipped.length} lines skipped`) : h("span", { class: "state-badge ok" }, icon("ok"), "All lines loaded")),
            h("span", { class: "chev" }, icon("chevron")),
          ),
          h(
            "div",
            { class: "detail" },
            h("div", {}, h("h3", {}, "Intercepted hosts"), h("ul", { class: "hostlist" }, ...set.hosts.map((host) => h("li", {}, host)))),
            set.skipped.length
              ? h(
                  "div",
                  {},
                  h("h3", {}, "Skipped lines"),
                  h(
                    "div",
                    { class: "table-wrap" },
                    h(
                      "table",
                      {},
                      h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Line"), h("th", { scope: "col" }, "Text"), h("th", { scope: "col" }, "Reason"))),
                      h("tbody", {}, ...set.skipped.map((line) => h("tr", {}, h("td", {}, line.line), h("td", { class: "mono" }, line.text), h("td", {}, line.reason)))),
                    ),
                  ),
                )
              : null,
          ),
        ),
      ),
    ),
  );
}
