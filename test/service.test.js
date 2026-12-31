import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { test } from "node:test";
import { hash } from "../src/encoding.js";
import { Decisions, Management, MemoryStore, Service } from "../src/index.js";
import { SigningKey, parseToken, verified } from "../src/keys.js";
import { FakeIssuer, api, issuer, newKey } from "./issuer.js";

const bearer = (value) => ({ access_token: value, token_type: "Bearer", expires_in: 300, scope: "a b" });
const service = (f, change) => ({ issuer, clientId: "reports", clientSecret: "pa55word", fetch: f.fetch, now: f.now, ...change });

async function read(token, jwk) {
  const t = parseToken(token);
  assert.ok(await verified(t, jwk));
  return t;
}

test("a service gets a token and keeps it", async () => {
  const f = await FakeIssuer.create();
  f.answer = bearer("first");
  const s = new Service(service(f, { resource: api, scopes: ["a", "b"] }));
  const all = await Promise.all(Array.from({ length: 50 }, () => s.token()));
  assert.ok(all.every((t) => t.value === "first"));
  assert.equal(f.hits["/token"], 1);
  assert.equal(atob(f.sent.headers.authorization.split(" ")[1]), "reports:pa55word");
  assert.deepEqual(Object.fromEntries(f.form), { grant_type: "client_credentials", resource: api, scope: "a b" });
  f.answer = bearer("second");
  f.at += 239_000;
  assert.equal((await s.token()).value, "first");
  f.at += 1_000;
  const next = await s.token();
  assert.deepEqual(next, { value: "second", type: "Bearer", scopes: ["a", "b"], expiresAt: new Date(f.at + 300_000) });
});

test("a service signs with its key", async () => {
  const f = await FakeIssuer.create();
  const key = await newKey("key-1");
  const privateKey = { ...(await crypto.subtle.exportKey("jwk", key.pair.privateKey)), kid: "key-1" };
  f.answer = { access_token: "bound", token_type: "DPoP", expires_in: 300 };
  const s = new Service(service(f, { clientSecret: undefined, privateKey, dpop: true }));
  const headers = await s.headers("PUT", `${api}/a%20b?x=1`);
  const { header, claims } = await read(f.form.get("client_assertion"), key.jwk);
  assert.equal(header.kid, "key-1");
  const { jti, ...rest } = claims;
  assert.ok(jti.length > 20);
  assert.deepEqual(rest, { iss: "reports", sub: "reports", aud: issuer, iat: f.seconds(), exp: f.seconds() + 60 });
  assert.equal(f.form.get("client_id"), "reports");
  assert.equal(f.sent.headers.authorization, undefined);
  const { jwk } = parseToken(f.sent.headers.dpop).header;
  assert.equal(jwk.d, undefined);
  const first = await read(f.sent.headers.dpop, jwk);
  assert.deepEqual([first.claims.htm, first.claims.htu, first.claims.ath], ["POST", `${issuer}/token`, undefined]);
  const second = await read(headers.dpop, jwk);
  assert.equal(headers.authorization, "DPoP bound");
  assert.deepEqual([second.claims.htm, second.claims.htu, second.claims.ath], ["PUT", `${api}/a%20b`, await hash("bound")]);
});

test("no token is an error", async () => {
  const f = await FakeIssuer.create();
  const s = new Service(service(f));
  Object.assign(f, { answer: { error: "invalid_client", error_description: "No." }, status: 401 });
  await assert.rejects(s.token(), { name: "Problem", status: 401, code: "invalid_client", detail: "No." });
  f.status = 200;
  for (const answer of [{ ...bearer("a"), token_type: "DPoP" }, { ...bearer("a"), access_token: undefined }, { ...bearer("a"), expires_in: undefined }]) {
    f.answer = answer;
    await assert.rejects(s.token(), /without a usable token/);
  }
  for (const change of [{ clientId: "" }, { clientSecret: undefined }, { issuer: "http://north.example.com" }, { privateKey: "x" }]) {
    assert.throws(() => new Service(service(f, change)), TypeError, JSON.stringify(change));
  }
});

test("private keys", async () => {
  const pem = (type, options) => generateKeyPairSync(type, options).privateKey.export({ type: "pkcs8", format: "pem" });
  for (const [want, given] of [
    ["ES256", pem("ec", { namedCurve: "P-256" })],
    ["ES384", pem("ec", { namedCurve: "P-384" })],
    ["RS256", pem("rsa", { modulusLength: 2048 })],
    ["EdDSA", pem("ed25519")],
    ["RS256", generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "jwk" })],
    ["ES384", JSON.stringify(generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey.export({ format: "jwk" }))],
  ]) {
    const key = await SigningKey.read(given);
    assert.equal(key.algorithm, want);
    assert.equal((await key.sign({}, {})).split(".").length, 3);
  }
  const { d, ...open } = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "jwk" });
  for (const given of ["", "{}", open, pem("rsa", { modulusLength: 1024 }), pem("ec", { namedCurve: "secp521r1" })]) await assert.rejects(SigningKey.read(given), TypeError);
});

test("decisions", async () => {
  const f = await FakeIssuer.create();
  const said = {
    view: { decision: true, context: { reason: "role_grants_action" } },
    edit: { decision: false },
    text: { decision: "true" },
    nothing: {},
  };
  let calls = 0;
  f.respond = (path, init) => {
    if (path === "/token") return Response.json(bearer("first"));
    calls++;
    assert.equal(init.headers.authorization, "Bearer first");
    const body = JSON.parse(init.body);
    if (body.evaluations) return Response.json({ evaluations: [said.view, said.edit] });
    if (body.action.name === "broken") return Response.json({ decision: true }, { status: 500 });
    return Response.json(said[body.action.name]);
  };
  const d = new Decisions(service(f));
  const ask = (name) => ({ subject: { type: "user", id: "user-1" }, action: { name }, resource: { type: "document", id: "a" } });
  assert.deepEqual(await d.evaluate(ask("view")), { allowed: true, context: { reason: "role_grants_action" } });
  assert.deepEqual(await d.evaluate(ask("edit")), { allowed: false, context: {} });
  for (const name of ["text", "nothing", "broken"]) await assert.rejects(d.evaluate(ask(name)), undefined, name);
  assert.deepEqual((await d.evaluateAll([ask("view"), ask("edit")])).map((x) => x.allowed), [true, false]);
  await assert.rejects(d.evaluateAll([ask("view"), ask("edit"), ask("view")]), /no decision/);
  const was = calls;
  assert.deepEqual(await d.evaluateAll([]), []);
  assert.equal(calls, was);
});

test("the management API", async () => {
  const f = await FakeIssuer.create();
  let tokens = 0;
  let refused = 0;
  f.respond = (path, init) => {
    if (path === "/token") return Response.json({ access_token: `token-${++tokens}`, token_type: "DPoP", expires_in: 300 });
    if (!init.headers.dpop || init.headers.authorization === "DPoP token-1") {
      refused++;
      return new Response(null, { status: 401 });
    }
    if (path === "/api/v1/missing") {
      const problem = { title: "Not Found", status: 404, code: "not_found", detail: "There is no such application." };
      return Response.json(problem, { status: 404, headers: { "retry-after": "7" } });
    }
    if (init.method === "DELETE") return new Response(null, { status: 204 });
    return Response.json({ name: JSON.parse(init.body).name });
  };
  const m = new Management(service(f));
  assert.deepEqual(await m.call("POST", "/applications?limit=2", { name: "north" }), { name: "north" });
  assert.equal(f.sent.address, `${issuer}/api/v1/applications?limit=2`);
  assert.deepEqual([tokens, refused], [2, 1]);
  await assert.rejects(m.call("GET", "/missing"), { name: "Problem", status: 404, code: "not_found", retryAfter: 7, message: "404 not_found: There is no such application." });
  assert.equal(await m.call("DELETE", "/applications/north"), null);
  await assert.rejects(m.call("GET", "applications"), TypeError);
  const before = f.sent.address;
  for (const path of ["/", "/applications/", "/applications//users", "/applications/a/..", "/applications/a/%2E./b", "/a/./b", "/a/..?b=c", "/a\\..", "/a/..#b"]) await assert.rejects(m.call("DELETE", path), TypeError, path);
  for (const name of ["..", ".", ""]) await assert.rejects(m.mcpServers("north").deleteTool("support", name), TypeError);
  assert.equal(f.sent.address, before);
  assert.ok(new Management({ clientId: "a", clientSecret: "b" }));
});

test("the memory store forgets", async () => {
  let now = 0;
  const s = new MemoryStore(() => now);
  assert.deepEqual([await s.add("a", 60), await s.add("a", 60), await s.add("b", 60)], [true, false, true]);
  await s.remove("a");
  assert.equal(await s.add("a", 60), true);
  now = 60;
  assert.equal(await s.add("a", 120), true);
});
