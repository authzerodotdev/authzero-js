import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { request } from "node:https";
import { buffer } from "node:stream/consumers";
import { test } from "node:test";
import { Decisions, Management, Service, Verifier, Webhooks } from "../src/index.js";
import { codeOf } from "./issuer.js";

const fromFile = async (name) => JSON.parse(await readFile(process.env[name], "utf8"));
const without = (name) => (process.env[name] ? false : `${name} is not set`);

async function verifyAll(all, fetch) {
  assert.ok(all.length > 0);
  for (const { name, keys, key_set: keySet, now, times, headers, body, want } of all) {
    const w = new Webhooks({ keys: keys ?? [], ...(keySet && { keySet }), now: () => now * 1000, fetch });
    for (let i = 1; i < times; i++) await w.verify(headers, body);
    assert.equal(await codeOf(w.verify(headers, body)), want, name);
  }
}

const reach = ({ address, certificate }) => {
  const [host, port] = address.split(":");
  return (url, { method, headers, body }) =>
    new Promise((resolve, reject) => {
      const u = new URL(url);
      const options = { host, port, servername: u.hostname, ca: certificate, method, path: u.pathname + u.search, headers: { ...headers, host: u.host } };
      const sent = request(options, async (res) => {
        const raw = await buffer(res);
        resolve(new Response(raw.length ? raw : null, { status: res.statusCode, headers: Object.entries(res.headers).map(([k, v]) => [k, String(v)]) }));
      });
      sent.on("error", reject).end(body);
    });
};

test("deliveries of a server", { skip: without("AUTHZERO_TEST_DELIVERIES") }, async () => verifyAll(await fromFile("AUTHZERO_TEST_DELIVERIES")));

test("a real server", { skip: without("AUTHZERO_TEST_SERVER") }, async (t) => {
  const s = await fromFile("AUTHZERO_TEST_SERVER");
  const fetch = reach(s);
  const { issuer } = s;
  const base = { issuer, fetch, resource: s.audience, scopes: ["invoices:read"] };
  const withSecret = { ...base, clientId: s.with_secret.client_id, clientSecret: s.with_secret.client_secret };
  const withKey = { ...base, clientId: s.with_key.client_id, privateKey: s.with_key.private_key };
  const bound = { ...withKey, resource: s.strict_audience, dpop: true };

  await t.test("tokens", async () => {
    for (const [name, options, scope, status] of [
      ["with a secret", withSecret, "invoices:read", 200],
      ["with a key", withKey, "invoices:read", 200],
      ["bound", bound, "invoices:read", 200],
      ["without the scope", withSecret, "invoices:write", 403],
    ]) {
      const strict = !!options.dpop;
      const v = new Verifier({ issuer, audience: options.resource, requireDPoP: strict, fetch });
      const address = `${options.resource}/invoices?page=2`;
      const headers = await new Service(options).headers("GET", address);
      const res = await v.protect((_, token) => Response.json({ client: token.clientId, bound: !!token.keyThumbprint }), { scopes: [scope] })(new Request(address, { headers }));
      assert.equal(res.status, status, name);
      if (status === 200) assert.deepEqual(await res.json(), { client: options.clientId, bound: strict }, name);
    }
    await assert.rejects(new Service({ ...withSecret, clientSecret: "wrong" }).token(), { name: "Problem", status: 401, code: "invalid_client" });
  });

  await t.test("opaque tokens", async () => {
    const { client_id: clientId, client_secret: clientSecret } = s.reader;
    const { value: token } = await new Service({ ...withSecret, resource: s.opaque_audience }).token();
    assert.ok(!token.includes("."));
    let asked = 0;
    const counted = (url, options) => {
      if (new URL(url).pathname.endsWith("/introspect")) asked++;
      return fetch(url, options);
    };
    const v = new Verifier({ issuer, audience: s.opaque_audience, clientId, clientSecret, fetch: counted });
    for (let i = 0; i < 2; i++) assert.equal((await v.verify(token, { scopes: ["invoices:read"] })).clientId, withSecret.clientId);
    assert.equal(asked, 1);
    assert.equal(await codeOf(v.verify(`${token}x`)), "invalid_token");
    assert.equal(await codeOf(new Verifier({ issuer, audience: s.opaque_audience, fetch }).verify(token)), "invalid_token");
  });

  await t.test("decisions", async () => {
    const { resource, scopes, ...options } = withSecret;
    const d = new Decisions(options);
    assert.equal((await d.evaluate(s.allowed)).allowed, true);
    assert.equal((await d.evaluate(s.denied)).allowed, false);
    assert.deepEqual((await d.evaluateAll([s.denied, s.allowed])).map((x) => x.allowed), [false, true]);
    await assert.rejects(d.evaluate({}));
  });

  await t.test("management", async () => {
    const m = new Management({ issuer: s.console.issuer, clientId: s.console.client_id, privateKey: s.console.private_key, fetch });
    const path = `/applications/${s.console.application}/tenants`;
    const made = await m.call("POST", path, { name: "from-the-js-sdk" });
    assert.deepEqual((await m.call("GET", `${path}/${made.id}`)).name, "from-the-js-sdk");
    await m.call("DELETE", `${path}/${made.id}`);
    await assert.rejects(m.call("GET", `${path}/${made.id}`), { name: "Problem", status: 404, code: "tenant_not_found" });
  });

  await t.test("MCP servers", async () => {
    const m = new Management({ issuer: s.console.issuer, clientId: s.console.client_id, privateKey: s.console.private_key, fetch });
    const servers = m.mcpServers(s.console.application);
    await m.call("POST", `/applications/${s.console.application}/relay/routes`, { key: "js-orders", server: "https://orders.example", token: { api: s.audience, scopes: ["invoices:read"] } });
    assert.deepEqual((await servers.describeApi("js-orders", s.openapi)).operations.map((o) => o.tool), ["get_order"]);
    const made = await servers.create({ key: "js-support", name: "Support", plans: [{ route: "js-orders", operations: ["getOrder"] }] });
    assert.equal(made.url, `${issuer}/mcp/js-support`);
    const source = await servers.draft("js-orders", "getOrder");
    assert.deepEqual((await servers.check("js-orders", source)).problems, []);
    const better = { ...source, says: "One order with its state. Use it when the number is known." };
    for (const [next, version] of [[source, 1], [better, 2], [better, 2]]) {
      const tool = await servers.publish("js-support", "js-orders", next);
      assert.deepEqual([tool.published_version, tool.latest_version, tool.says], [version, version, next.says]);
    }
    assert.equal((await servers.version("js-support", "get_order", 1)).says, source.says);
    await assert.rejects(servers.publish("js-support", "js-orders", { name: "get_order" }), { name: "Problem", code: "invalid_tool", detail: /^\/language: / });
    await assert.rejects(servers.publish("js-support", "js-orders", {}), TypeError);
    await servers.allow("js-support", "js-orders", ["read"]);
    const changed = await servers.change("js-support", { paused: true, plans: [] });
    assert.deepEqual([changed.paused, changed.plans, changed.name, changed.routes.length, changed.tools[0].state], [true, [], "Support", 1, "open"]);
    assert.deepEqual(await servers.plans("js-support"), []);
    await assert.rejects(servers.forgetPlan("js-support", "a/b"), { name: "Problem", code: "mcp_plan_not_found" });
    await servers.disallow("js-support", "js-orders");
    await servers.unpublish("js-support", "get_order");
    await servers.deleteTool("js-support", "get_order");
    assert.deepEqual((await servers.get("js-support")).tools, []);
    await servers.delete("js-support");
    assert.deepEqual(await servers.list(), []);
  });

  await t.test("webhooks", () => verifyAll(s.deliveries, fetch));
});
