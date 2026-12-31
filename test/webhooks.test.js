import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { createServer } from "node:http";
import { test } from "node:test";
import { Webhooks } from "../src/index.js";
import { codeOf, start } from "./issuer.js";

const delivered = JSON.stringify({ id: "e1", type: "io.authzero.user.created.v1", subject: "user-1", data: { email: "person@example.com" } });

function newSender() {
  const secret = randomBytes(32);
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  return {
    secret: `whsec_${secret.toString("base64")}`,
    public: `whpk_${Buffer.from(jwk.x, "base64url").toString("base64")}`,
    jwk: { ...jwk, use: "sig" },
    delivery(id, at, body = delivered) {
      const timestamp = String(Math.floor(at / 1000));
      const message = Buffer.from(`${id}.${timestamp}.${body}`);
      const mac = createHmac("sha256", secret).update(message).digest("base64");
      return {
        "webhook-id": id,
        "webhook-timestamp": timestamp,
        "webhook-signature": `v2,AAAA v1,${mac} v1a,${sign(null, message, privateKey).toString("base64")}`,
      };
    },
  };
}

test("deliveries are verified", async () => {
  const [s, stranger] = [newSender(), newSender()];
  const at = start * 1000;
  const now = () => at;
  for (const key of [s.secret, s.public]) {
    const w = new Webhooks({ keys: [stranger.secret, stranger.public, key], now });
    const other = new Webhooks({ keys: [stranger.secret, stranger.public], now });
    const { "webhook-signature": _, ...unsigned } = s.delivery("e2", at);
    for (const [name, want, by, headers, body = delivered] of [
      ["a changed body", "bad_signature", w, s.delivery("e1", at), `${delivered} `],
      ["another ID", "bad_signature", w, { ...s.delivery("e2", at), "webhook-id": "e3" }],
      ["no signature", "bad_signature", w, unsigned],
      ["no headers", "bad_signature", w, {}],
      ["another key", "bad_signature", other, s.delivery("e1", at)],
      ["too old", "timestamp_too_old", w, s.delivery("e1", at - 360_000)],
      ["too new", "timestamp_too_new", w, s.delivery("e1", at + 360_000)],
      ["good", "", w, s.delivery("e1", at - 240_000)],
      ["again", "duplicate_id", w, s.delivery("e1", at)],
      ["the next one, as bytes", "", w, new Headers(s.delivery("e2", at)), Buffer.from(delivered)],
    ]) {
      assert.equal(await codeOf(by.verify(headers, body)), want, `${key.slice(0, 5)}, ${name}`);
    }
  }
  for (const key of ["", "whsec_", "whsec_YWJj", "whsk_AAAA", "whpk_AAAA", s.public.slice(5)]) assert.throws(() => new Webhooks({ keys: [key] }), TypeError, key);
  assert.throws(() => new Webhooks({}), TypeError);
  assert.throws(() => new Webhooks({ keySet: "http://example.com/keys" }), TypeError);
});

test("published keys need no change after a rotation", async () => {
  const [first, second] = [newSender(), newSender()];
  let at = start * 1000;
  let loads = 0;
  let down = false;
  let published = [first];
  const answer = async () => {
    loads++;
    return down ? new Response(null, { status: 503 }) : Response.json({ keys: published.map((s) => s.jwk) });
  };
  const w = new Webhooks({ keySet: "https://north.example.com/keys", fetch: answer, now: () => at });
  let n = 0;
  const check = async (s, want, wantLoads) => {
    assert.equal(await codeOf(w.verify(s.delivery(`e${++n}`, at), delivered)), want);
    assert.equal(loads, wantLoads);
  };
  await check(first, "", 1);
  await check(first, "", 1);
  published = [second, first];
  at += 60_000;
  await check(second, "", 2);
  await check(first, "", 2);
  await check(newSender(), "bad_signature", 2);
  down = true;
  at += 300_000;
  await check(second, "", 3);
  at += 3600_000;
  assert.match(await codeOf(w.verify(second.delivery("late", at), delivered)), /^another error/);
});

test("handlers of deliveries", async (t) => {
  const s = newSender();
  const at = start * 1000;
  for (const kind of ["fetch", "node"]) {
    const w = new Webhooks({ keys: [s.public], now: () => at });
    const got = [];
    let fails = true;
    const handle = async (event) => {
      if (fails) throw new Error("the database is away");
      got.push(event);
    };
    let post;
    if (kind === "fetch") {
      const handler = w.handler(handle);
      post = async (init) => (await handler(new Request("https://app.example.com/hooks", init))).status;
    } else {
      const server = createServer(w.nodeHandler(handle));
      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      t.after(() => server.close());
      post = async (init) => (await fetch(`http://127.0.0.1:${server.address().port}`, init)).status;
    }
    const send = (id, signed = delivered, body = signed) => post({ method: "POST", headers: s.delivery(id, at, signed), body });
    assert.equal(await send("e1"), 500, kind);
    fails = false;
    assert.deepEqual([await send("e1"), await send("e1"), got.length], [204, 204, 1], kind);
    assert.equal(got[0].data.email, "person@example.com");
    assert.equal(await send("e2", delivered, `${delivered} `), 401, kind);
    assert.equal(await post({ method: "GET" }), 405, kind);
    if (kind === "fetch") assert.equal(await send("e3", " ".repeat((1 << 20) + 1)), 400);
  }
});
