import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("query.js", import.meta.url), "utf8");
const run = (...rows) => {
  const groups = rows.map(([clientRequestPath, edgeResponseStatus]) => ({ count: 3, dimensions: { clientRequestPath, edgeResponseStatus } }));
  const cloudflare = { request: async () => ({ data: { viewer: { zones: [{ httpRequestsAdaptiveGroups: groups }] } }, errors: null }) };
  return new Function("cloudflare", `return (${source.slice(source.indexOf("async () =>"))})`)(cloudflare)();
};

test("sorts paths into kinds", async () => {
  for (const [path, kind] of Object.entries({
    "/.env": ".env files",
    "/db/.ENV.bak": ".env files",
    "/env.development.js": ".env files",
    "/.git/config": ".git folders",
    "/.aws/credentials": "keys & logins",
    "/client_secret.json": "keys & logins",
    "/config.php.bak": "backups & dumps",
    "/www.sql": "backups & dumps",
    "/xmlrpc.php": "php & wordpress",
    "/wp-includes/css/buttons.css": "php & wordpress",
    "/docker-compose.yml": "config files",
  })) assert.deepEqual((await run([path, 404])).counts, { [kind]: 3 }, path);
  for (const path of ["/", "/en/writing/leaked-secrets-in-config", "/_next/static/chunks/config.js", "/.well-known/openid-configuration"])
    assert.deepEqual((await run([path, 404])).counts, {}, path);
});

test("counts refused requests once and stops when a probe is served", async () => {
  assert.deepEqual((await run(["/.env", 301], ["/.env", 403], ["/api/.env", 404], ["/en", 200])).counts, { ".env files": 6 });
  await assert.rejects(run(["/.env", 200]), (e) => !e.message.includes(".env"));
});

test("covers the last full Monday to Sunday", async (t) => {
  for (const [now, from, to] of [
    ["2026-12-20T23:59:00Z", "2026-12-07", "2026-12-13"], // Sunday, the week is not over
    ["2026-12-21T00:00:00Z", "2026-12-14", "2026-12-20"], // Monday
    ["2026-12-24T10:31:00Z", "2026-12-14", "2026-12-20"],
  ]) {
    t.mock.method(Date, "now", () => Date.parse(now));
    const got = await run();
    assert.deepEqual([got.from, got.to], [from, to], now);
  }
});
