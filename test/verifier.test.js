import assert from "node:assert/strict";
import { createServer } from "node:http";
import { test } from "node:test";
import { toBase64URL, utf8 } from "../src/encoding.js";
import { Verifier } from "../src/index.js";
import { thumbprint } from "../src/keys.js";
import { FakeIssuer, api, codeOf, issuer, newKey } from "./issuer.js";

const at = { typ: "at+jwt", kid: "one" };

test("a verified token says who calls", async () => {
  const f = await FakeIssuer.create();
  const token = await f.token({
    tenant_id: "tenant-1",
    entitlements: ["invoices:read"],
    aud: ["https://other.example.com", api],
    act: { sub: "agent-1", act: { sub: "agent-2" } },
    authorization_details: [{ type: "payment", amount: 12.5 }],
  });
  const got = await f.verifier().verify(token, { scopes: ["invoices:read"] });
  const { claims, ...rest } = got;
  assert.equal(claims.jti, "token-1");
  assert.deepEqual(rest, {
    id: "token-1",
    subject: "user-1",
    clientId: "web-app",
    tenant: "tenant-1",
    scopes: ["invoices:read", "invoices:write"],
    entitlements: ["invoices:read"],
    actors: ["agent-1", "agent-2"],
    authorizationDetails: [{ type: "payment", amount: 12.5 }],
    issuedAt: new Date(f.at),
    expiresAt: new Date(f.at + 3600_000),
    keyThumbprint: "",
  });
});

test("refused tokens", async () => {
  const f = await FakeIssuer.create();
  const now = f.seconds();
  const [stranger, edwards] = [await newKey("one"), await newKey("ed", "EdDSA")];
  f.keys.push(edwards);
  const good = await f.token();
  const parts = good.split(".");
  const none = toBase64URL(utf8('{"alg":"none","typ":"at+jwt","kid":"one"}'));
  const refused = {
    expired: await f.token({ exp: now - 60 }),
    "without an end": await f.token({ exp: null }),
    "from another issuer": await f.token({ iss: "https://other.example.com" }),
    "without an issuer": await f.token({ iss: null }),
    "for another audience": await f.token({ aud: "https://api.example.com" }),
    "without an audience": await f.token({ aud: null }),
    "issued in the future": await f.token({ iat: now + 60 }),
    "without the time of issue": await f.token({ iat: null }),
    "not valid yet": await f.token({ nbf: now + 60 }),
    "without a subject": await f.token({ sub: null }),
    "without a client": await f.token({ client_id: null }),
    "without an ID": await f.token({ jti: null }),
    "bound to a certificate": await f.token({ cnf: { "x5t#S256": "abc" } }),
    "bound in two ways": await f.token({ cnf: { jkt: "abc", "x5t#S256": "abc" } }),
    "with an end as text": await f.token({ exp: "tomorrow" }),
    "with an end far too large": await f.token({ exp: 1e300 }),
    "with a list as scope": await f.token({ scope: ["admin"] }),
    "with a number as subject": await f.token({ sub: 7 }),
    "with an actor as text": await f.token({ act: "agent" }),
    "with an actor without a name in it": await f.token({ act: { sub: "a", act: { sub: 7 } } }),
    "with entitlements as text": await f.token({ entitlements: "admin" }),
    "an ID token": await f.signed(f.key, { typ: "JWT", kid: "one" }),
    "without a type": await f.signed(f.key, { kid: "one" }),
    "without the ID of the key": await f.signed(f.key, { typ: "at+jwt" }),
    "with an unknown key": await f.signed(stranger, { ...at, kid: "two" }),
    "signed by a stranger": await f.signed(stranger, at),
    "with an algorithm not listed": await f.signed(edwards, { ...at, kid: "ed" }),
    "with a critical header": await f.signed(f.key, { ...at, crit: ["b64"] }),
    "without a signature": `${parts[0]}.${parts[1]}.`,
    "with the algorithm none": `${none}.${parts[1]}.`,
    "with other claims": `${parts[0]}.${(await f.token({ scope: "admin" })).split(".")[1]}.${parts[2]}`,
    "not a JWT": "abc",
    empty: "",
    "three empty parts": "..",
    "far too long": good + "A".repeat(20_000),
    "no text": undefined,
  };
  const v = f.verifier();
  for (const [name, token] of Object.entries(refused)) {
    await assert.rejects(v.verify(token), (e) => e.code === "invalid_token" && (!token || token.length < 6 || !e.message.includes(token)), name);
  }
  await v.verify(good);
  assert.equal(await codeOf(v.verify(good, { scopes: ["invoices:read", "admin"] })), "insufficient_scope");
  await v.verify(await f.token({ exp: now - 20, iat: now + 20, nbf: now + 20 }));
});

test("RS256 and nothing else", async () => {
  const f = await FakeIssuer.create();
  const key = await newKey("rsa", "RS256");
  f.keys.push(key);
  const token = await f.signed(key, { typ: "application/at+jwt", kid: "rsa" });
  await f.verifier().verify(token);
  assert.equal(await codeOf(f.verifier({ algorithms: ["ES256"] }).verify(token)), "invalid_token");
  assert.throws(() => f.verifier({ algorithms: ["none"] }), TypeError);
  assert.throws(() => f.verifier({ algorithms: [] }), TypeError);
});

test("keys are kept and loaded again", async () => {
  const f = await FakeIssuer.create();
  const v = f.verifier();
  const check = async (token, want, loads) => {
    assert.equal(await codeOf(v.verify(await token)), want);
    assert.equal(f.hits["/keys"], loads);
  };
  await Promise.all(Array.from({ length: 50 }, () => check(f.token(), "", 1)));
  const next = await newKey("two");
  const rotated = (kid = "two") => f.signed(next, { typ: "at+jwt", kid });
  await check(rotated(), "invalid_token", 1);
  f.keys = [next, f.key];
  f.at += 60_000;
  await check(rotated(), "", 2);
  for (let i = 0; i < 3; i++) await check(rotated("three"), "invalid_token", 2);
  f.keys = [next];
  f.at += 300_000;
  await check(f.token(), "invalid_token", 3);
  f.down = true;
  f.at += 300_000;
  await check(rotated(), "", 4);
  await check(rotated(), "", 4);
  f.at += 3600_000;
  assert.match(await codeOf(v.verify(await rotated())), /^another error/);
  f.down = false;
  f.at += 5_000;
  await check(rotated(), "", f.hits["/keys"] + 1);
});

test("the issuer has to be the right one", async () => {
  for (const change of [{ issuer: "https://other.example.com" }, { jwks_uri: undefined }, { jwks_uri: "http://keys.example.com/" }]) {
    const f = await FakeIssuer.create();
    Object.assign(f.metadata, change);
    assert.match(await codeOf(f.verifier().verify(await f.token())), /^another error/, JSON.stringify(change));
  }
  for (const name of ["", "north.example.com", "http://north.example.com", `${issuer}/`, "https://a:b@north.example.com", `${issuer}?x=1`]) {
    assert.throws(() => new Verifier({ issuer: name, audience: api }), TypeError, name);
  }
});

test("opaque tokens are introspected", async () => {
  const f = await FakeIssuer.create();
  const said = (change) => ({ ...f.claims(change), active: true, token_type: "Bearer" });
  assert.equal(await codeOf(f.verifier().verify("opaque")), "invalid_token");
  assert.equal(f.hits["/introspect"], undefined);
  const v = f.verifier({ clientId: "my api", clientSecret: "a:b c" });
  f.answer = said();
  for (let i = 0; i < 3; i++) assert.equal((await v.verify("opaque", { scopes: ["invoices:read"] })).subject, "user-1");
  assert.equal(f.hits["/introspect"], 1);
  assert.equal(f.form.get("token"), "opaque");
  assert.equal(atob(f.sent.headers.authorization.split(" ")[1]), "my+api:a%3Ab+c");
  f.answer = { active: false };
  f.at += 10_000;
  for (let i = 0; i < 2; i++) assert.equal(await codeOf(v.verify("opaque")), "invalid_token");
  assert.equal(f.hits["/introspect"], 2);
  f.answer = said({ exp: f.seconds() + 4 });
  await v.verify("short");
  f.at += 4_000;
  assert.equal(await codeOf(v.verify("short")), "invalid_token");
  assert.equal(f.hits["/introspect"], 4);
  for (const change of [{ aud: "https://other.example.com" }, { aud: null }, { iss: "https://other.example.com" }, { exp: null }, { cnf: { "x5t#S256": "a" } }]) {
    f.answer = said(change);
    assert.equal(await codeOf(v.verify(JSON.stringify(change))), "invalid_token", JSON.stringify(change));
  }
  Object.assign(f, { answer: { error: "invalid_client" }, status: 401 });
  await assert.rejects(v.verify("failed"), { name: "Problem", code: "invalid_client", status: 401 });
  assert.throws(() => f.verifier({ clientSecret: "x" }), TypeError);
});

test("proofs", async () => {
  const f = await FakeIssuer.create();
  const [device, other] = [await newKey(), await newKey()];
  const token = await f.token({ cnf: { jkt: await thumbprint(device.jwk) } });
  const plain = await f.token();
  let v = f.verifier();
  const check = (scheme, sent, ...proofs) => {
    const headers = new Headers({ authorization: `${scheme} ${sent}` });
    for (const p of proofs) headers.append("dpop", p);
    return codeOf(v.verifyRequest(new Request("https://api.example.com/v1/invoices?page=2", { headers })));
  };
  const prove = (change = {}, key = device) => f.proof(key, { token, ...change });
  const bad = "invalid_dpop_proof";
  for (const [name, want, scheme, sent, ...proofs] of [
    ["good", "", "DPoP", token, await prove()],
    ["small letters", "", "dpop", token, await prove()],
    ["another writing of the host", "", "DPoP", token, await prove({ address: "HTTPS://API.example.com:443/v1/invoices?a=b" })],
    ["no proof", bad, "DPoP", token],
    ["two proofs", bad, "DPoP", token, await prove(), await prove()],
    ["as a Bearer token", "invalid_token", "Bearer", token, await prove()],
    ["an unbound token as DPoP", "invalid_token", "DPoP", plain, await prove()],
    ["another key", bad, "DPoP", token, await prove({}, other)],
    ["another method", bad, "DPoP", token, await prove({ method: "POST" })],
    ["another path", bad, "DPoP", token, await prove({ address: "https://api.example.com/v1/users" })],
    ["another host", bad, "DPoP", token, await prove({ address: "https://10.0.0.1/v1/invoices" })],
    ["another token", bad, "DPoP", token, await prove({ token: "other" })],
    ["no token", bad, "DPoP", token, await prove({ token: "" })],
    ["too old", bad, "DPoP", token, await prove({ at: f.at - 61_000 })],
    ["too new", bad, "DPoP", token, await prove({ at: f.at + 61_000 })],
    ["no ID", bad, "DPoP", token, await prove({ claims: { jti: "" } })],
    ["a long ID", bad, "DPoP", token, await prove({ claims: { jti: "a".repeat(201) } })],
    ["another type", bad, "DPoP", token, await prove({ header: { typ: "JWT" } })],
    ["a private key", bad, "DPoP", token, await prove({ header: { jwk: { ...device.jwk, d: "AAAA" } } })],
    ["the token as its own proof", bad, "DPoP", token, token],
    ["two tokens in one header", "invalid_token", "Bearer", `${plain}, Bearer x`],
    ["a user name and password", "invalid_token", "Basic", "YTpi"],
    ["an unbound token as a bearer", "", "Bearer", plain],
  ]) {
    assert.equal(await check(scheme, sent, ...proofs), want, name);
  }
  const once = await prove();
  assert.equal(await check("DPoP", token, once), "");
  assert.equal(await check("DPoP", token, once), bad);
  assert.equal(await codeOf(v.verify(token)), bad);
  v = f.verifier({ requireDPoP: true });
  assert.equal(await check("Bearer", plain), "invalid_token");
  assert.equal(await check("DPoP", token, await prove()), "");
});

const metadata = 'resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/v1"';
const document = {
  resource: api,
  authorization_servers: [issuer],
  scopes_supported: ["invoices:read"],
  bearer_methods_supported: ["header"],
  dpop_signing_alg_values_supported: ["ES256", "ES384", "RS256", "PS256", "EdDSA"],
};

const answers = async (f) => [
  ["a good token", `Bearer ${await f.token()}`, 200, null, "user-1"],
  ["no token", null, 401, `Bearer scope="invoices:read", ${metadata}`, '{"error":"missing_token"}'],
  ["a bad token", "Bearer abc", 401, `Bearer error="invalid_token", scope="invoices:read", ${metadata}`, '{"error":"invalid_token"}'],
  [
    "too few scopes",
    `Bearer ${await f.token({ scope: "openid" })}`,
    403,
    `Bearer error="insufficient_scope", scope="invoices:read", ${metadata}`,
    '{"error":"insufficient_scope"}',
  ],
  [
    "no proof",
    `DPoP ${await f.token({ cnf: { jkt: "a" } })}`,
    401,
    `DPoP algs="ES256 ES384 RS256 PS256 EdDSA", error="invalid_dpop_proof", scope="invoices:read", ${metadata}`,
    '{"error":"invalid_dpop_proof"}',
  ],
];

test("a protected handler for Fetch answers", async () => {
  const f = await FakeIssuer.create();
  const v = f.verifier({ scopes: ["invoices:read"] });
  const handler = v.protect((_, token) => new Response(token.subject), { scopes: ["invoices:read"] });
  for (const [name, authorization, status, challenge, body] of await answers(f)) {
    const res = await handler(new Request(`${api}/invoices`, { headers: authorization ? { authorization } : {} }));
    assert.deepEqual([res.status, res.headers.get("www-authenticate"), await res.text()], [status, challenge, body], name);
  }
  assert.equal(v.metadataPath, "/.well-known/oauth-protected-resource/v1");
  const res = v.serveMetadata(new Request(`https://api.example.com${v.metadataPath}`));
  assert.deepEqual(await res.json(), document);
  assert.equal(v.serveMetadata(new Request(api, { method: "POST" })).status, 405);
  f.down = true;
  const down = await f.verifier().protect(() => new Response())(new Request(api, { headers: { authorization: `Bearer ${await f.token()}` } }));
  assert.deepEqual([down.status, down.headers.get("www-authenticate")], [503, null]);
});

test("a protected handler for node:http answers", async (t) => {
  const f = await FakeIssuer.create();
  const v = f.verifier({ scopes: ["invoices:read"] });
  const protect = v.protectNode({ scopes: ["invoices:read"] });
  const server = createServer((req, res) => {
    if (req.url === v.metadataPath) return v.serveMetadataNode(req, res);
    return protect(req, res, () => res.end(req.token.subject));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  for (const [name, authorization, status, challenge, body] of await answers(f)) {
    const res = await fetch(`${base}/v1/invoices`, { headers: authorization ? { authorization } : {} });
    assert.deepEqual([res.status, res.headers.get("www-authenticate"), await res.text()], [status, challenge, body], name);
  }
  assert.deepEqual(await (await fetch(base + v.metadataPath)).json(), document);
  const device = await newKey();
  const token = await f.token({ cnf: { jkt: await thumbprint(device.jwk) } });
  const headers = { authorization: `DPoP ${token}`, dpop: await f.proof(device, { token }) };
  assert.equal((await fetch(`${base}/v1/invoices?a=b`, { headers })).status, 200);
  assert.equal((await fetch(`${base}/v1/invoices?a=b`, { headers })).status, 401);
});
