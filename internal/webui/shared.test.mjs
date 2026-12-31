// Tests for the web UI's shared helpers, run with node --test.
import assert from "node:assert/strict";
import { test } from "node:test";

import { deviceCheck, sameOriginPath } from "./static/shared.js";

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
