// Tests for the web UI's shared helpers, run with node --test.
import assert from "node:assert/strict";
import { test } from "node:test";

import { sameOriginPath } from "./static/shared.js";

test("sameOriginPath keeps pages on this server and sends anything else home", () => {
  const origin = "https://192.0.2.10:8443";
  const cases = {
    "/live/?range=7d#top": "/live/?range=7d#top",
    "/overview/": "/overview/",
    "//evil.example/": "/",
    "/\\evil.example/": "/",
    "/\t/evil.example/": "/",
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
