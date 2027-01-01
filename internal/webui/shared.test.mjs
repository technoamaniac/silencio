// Tests for the web UI's shared helpers, run with node --test.
import assert from "node:assert/strict";
import { test } from "node:test";

import { bypassUntil, copyrightYears, deviceCheck, sameOriginPath, versionURL } from "./static/shared.js";

test("copyrightYears runs from the first year to this one", () => {
  const cases = { 2026: "2026", 2027: "2026–2027", 2031: "2026–2031" };
  for (const [year, want] of Object.entries(cases)) {
    assert.equal(copyrightYears(new Date(Number(year), 5, 1)), want, `copyrightYears(${year})`);
  }
});

test("bypassUntil says when a bypass ends", () => {
  const ends = new Date(2026, 11, 3, 15, 5);
  const cases = [
    [{ kind: "every_device", endsAt: ends.toISOString() }, "until 3:05 PM"],
    [{ kind: "device", device: "10.0.0.2", endsAt: null }, "until you end it"],
  ];
  for (const [bypass, want] of cases) {
    assert.equal(bypassUntil(bypass), want, `bypassUntil(${JSON.stringify(bypass)})`);
  }
});

test("versionURL links releases and clean commits to GitHub", () => {
  const repository = "https://github.com/technoamaniac/silencio";
  const cases = {
    "0.9.0": `${repository}/releases/tag/v0.9.0`,
    "v0.9.0": `${repository}/releases/tag/v0.9.0`,
    "1.0.0-rc.1": `${repository}/releases/tag/v1.0.0-rc.1`,
    "v0.9.0-3-gabc1234": `${repository}/commit/abc1234`,
    "v1.0.0-rc.1-12-g0123456789ab": `${repository}/commit/0123456789ab`,
    abc1234: `${repository}/commit/abc1234`,
    "v0.9.0-dirty": null,
    "v0.9.0-3-gabc1234-dirty": null,
    dev: null,
    ci: null,
    "": null,
  };
  for (const [version, want] of Object.entries(cases)) {
    assert.equal(versionURL(version), want, `versionURL(${JSON.stringify(version)})`);
  }

  assert.equal(versionURL(undefined), null, "versionURL(undefined)");
});

test("sameOriginPath keeps pages on this server and sends anything else home", () => {
  const origin = "https://192.0.2.10:8443";
  const cases = {
    "/live/?range=7d#top": "/live/?range=7d#top",
    "/overview/": "/overview/",
    "//evil.example/": "/",
    "/\\evil.example/": "/",
    "/\t/evil.example/": "/",
    "/.//evil.example/": "/",
    "/live/..//evil.example/": "/",
    "https://192.0.2.10:8443//evil.example/": "/",
    "https://evil.example/": "/",
    "javascript:alert(1)": "/",
    "http://[": "/",
    "": "/",
  };
  for (const [next, want] of Object.entries(cases)) {
    assert.equal(sameOriginPath(next, origin), want, `sameOriginPath(${JSON.stringify(next)})`);
  }

  assert.equal(sameOriginPath(null, origin), "/", "sameOriginPath(null)");
});

test("deviceCheck tells this silencio, another one and none apart", async () => {
  const store = () => {
    const items = new Map();

    return { getItem: (key) => items.get(key) ?? null, setItem: (key, value) => items.set(key, String(value)) };
  };
  const fingerprint = (byte) => Array(32).fill(byte).join(":");
  const status = { checkHost: "check.example.internal", certificate: { sha256: fingerprint("AA") } };
  const other = fingerprint("CC");
  const cases = {
    "answers with this root's fingerprint": [async () => ({ ok: true, text: async () => status.certificate.sha256 }), "ok"],
    "answers with another root's fingerprint": [async () => ({ ok: true, text: async () => other }), "other"],
    "answers with a web page": [async () => ({ ok: true, text: async () => "<html>sign in to the wifi</html>" }), "dns"],
    "answers with an error": [async () => ({ ok: false, text: async () => other }), "dns"],
    "cannot connect or trust": [async () => Promise.reject(new TypeError("Load failed")), "dns"],
  };
  for (const [name, [fetchStub, want]] of Object.entries(cases)) {
    globalThis.sessionStorage = store();
    globalThis.localStorage = store();
    globalThis.fetch = fetchStub;
    assert.equal(await deviceCheck(status, { force: true }), want, `deviceCheck when it ${name}`);
  }
});
