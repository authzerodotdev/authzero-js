import { fromBase64, join, parseObject, toBase64URL, utf8 } from "./encoding.js";
import { Refusal } from "./errors.js";
import { parseAddress, readAll, transport } from "./http.js";
import { KeySet } from "./issuer.js";
import { MemoryStore } from "./store.js";

const tolerance = 300;
const remembered = 73 * 3600_000;
const maxDelivery = 1 << 20;
const minSecret = 16;

const seenID = (id) => `webhook:${id}`;
const header = (headers, name) => (typeof headers.get === "function" ? headers.get(name) : headers[name]) ?? "";
const raw = (body) => (typeof body === "string" ? utf8(body) : new Uint8Array(body.buffer, body.byteOffset, body.byteLength));

const importSecret = (bytes) => crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
const importPublic = (jwk) => crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x }, { name: "Ed25519" }, false, ["verify"]);

function parseKey(key) {
  const [, prefix, encoded] = /^(whsec_|whpk_)(.*)$/.exec(key) ?? [];
  const bytes = encoded && fromBase64(encoded);
  if (prefix === "whsec_" && bytes?.length >= minSecret) return { version: "v1", name: "HMAC", key: importSecret(bytes) };
  if (prefix === "whpk_" && bytes?.length === 32) return { version: "v1a", name: "Ed25519", key: importPublic({ x: toBase64URL(bytes) }) };
  throw new TypeError("the key of a webhook begins with whsec_ or whpk_");
}

export class Webhooks {
  #keys;
  #published;
  #seen;
  #now;

  constructor({ keys = [], keySet, seen, fetch, now = Date.now }) {
    this.#keys = keys.map(parseKey);
    this.#now = now;
    this.#seen = seen ?? new MemoryStore(now);
    if (keySet) {
      parseAddress("the key set", keySet);
      this.#published = new KeySet(transport(fetch), now, async () => keySet);
    }
    if (!keys.length && !keySet) throw new TypeError("webhooks need a key or the address of a key set");
  }

  async verify(headers, body) {
    const id = header(headers, "webhook-id");
    const timestamp = header(headers, "webhook-timestamp");
    const now = this.#now();
    const sent = /^\d{1,12}$/.test(timestamp) ? Number(timestamp) : null;
    if (!id || sent === null) throw new Refusal("bad_signature", "a header is missing");
    if (sent < Math.floor(now / 1000) - tolerance) throw new Refusal("timestamp_too_old", "it was signed more than 5 minutes ago");
    if (sent > Math.floor(now / 1000) + tolerance) throw new Refusal("timestamp_too_new", "it was signed in the future");
    const message = join(utf8(`${id}.${timestamp}.`), raw(body));
    if (!(await this.#signed(message, header(headers, "webhook-signature")))) throw new Refusal("bad_signature", "no signature fits a key");
    if (!(await this.#seen.add(seenID(id), now + remembered))) throw new Refusal("duplicate_id", "it arrived before");
  }

  async #signed(message, sent) {
    const signatures = sent
      .split(" ")
      .map((s) => s.split(","))
      .map(([version, encoded = ""]) => ({ version, bytes: fromBase64(encoded) }))
      .filter((s) => s.bytes);
    for (const k of this.#keys) {
      for (const s of signatures) {
        if (s.version === k.version && (await crypto.subtle.verify(k.name, await k.key, s.bytes, message))) return true;
      }
    }
    const asymmetric = signatures.filter((s) => s.version === "v1a");
    if (!this.#published || !asymmetric.length) return false;
    return !!(await this.#published.find(async (keys) => {
      for (const jwk of keys) {
        if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || (jwk.use ?? "sig") !== "sig") continue;
        const key = await importPublic(jwk).catch(() => null);
        for (const s of asymmetric) if (key && (await crypto.subtle.verify("Ed25519", key, s.bytes, message))) return true;
      }
      return false;
    }));
  }

  async #handle(headers, body, handle) {
    if (!body) return 400;
    try {
      await this.verify(headers, body);
    } catch (e) {
      if (!(e instanceof Refusal)) return 503;
      return e.code === "duplicate_id" ? 204 : 401;
    }
    try {
      const event = parseObject(body);
      if (!event) throw new TypeError("the body is not an event");
      await handle(event);
      return 204;
    } catch {
      await this.#seen.remove(seenID(header(headers, "webhook-id")));
      return 500;
    }
  }

  handler(handle) {
    return async (request) => {
      if (request.method !== "POST") return new Response(null, { status: 405, headers: { allow: "POST" } });
      return new Response(null, { status: await this.#handle(request.headers, await readAll(request.body, maxDelivery), handle) });
    };
  }

  nodeHandler(handle) {
    return async (req, res) => {
      if (req.method !== "POST") {
        res.writeHead(405, { allow: "POST" }).end();
        return;
      }
      const body = await readAll(req, maxDelivery).catch(() => null);
      res.writeHead(await this.#handle(req.headers, body, handle)).end();
    };
  }
}
