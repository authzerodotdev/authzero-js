import { hash } from "../src/encoding.js";
import { SigningKey } from "../src/keys.js";
import { Verifier } from "../src/index.js";

export const api = "https://api.example.com/v1";
export const issuer = "https://north.example.com";
export const start = 1_800_000_000;

const curves = { ES256: { name: "ECDSA", namedCurve: "P-256" }, EdDSA: { name: "Ed25519" } };
const rsa = { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };

export async function newKey(id, algorithm = "ES256") {
  const pair = await crypto.subtle.generateKey(curves[algorithm] ?? rsa, true, ["sign", "verify"]);
  const { ext, key_ops, alg, ...jwk } = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const key = new SigningKey(algorithm, pair.privateKey, id, jwk);
  key.pair = pair;
  return key;
}

export class FakeIssuer {
  static async create() {
    const f = new FakeIssuer();
    f.key = await newKey("one");
    f.keys = [f.key];
    return f;
  }

  at = start * 1000;
  hits = {};
  down = false;
  status = 200;
  answer = {};
  metadata = {
    issuer,
    jwks_uri: `${issuer}/keys`,
    token_endpoint: `${issuer}/token`,
    introspection_endpoint: `${issuer}/introspect`,
  };

  now = () => this.at;
  seconds = () => Math.floor(this.at / 1000);

  fetch = async (address, init) => {
    const { pathname } = new URL(address);
    this.hits[pathname] = (this.hits[pathname] ?? 0) + 1;
    if (this.down) return new Response(null, { status: 502 });
    if (pathname === "/.well-known/oauth-authorization-server") return Response.json(this.metadata);
    if (pathname === "/keys") return Response.json({ keys: this.keys.map((k) => ({ ...k.jwk, kid: k.id, use: "sig", alg: k.algorithm })) });
    this.sent = { ...init, address };
    this.form = new URLSearchParams(init.body);
    return this.respond ? this.respond(pathname, init) : Response.json(this.answer, { status: this.status });
  };

  claims(change = {}) {
    const c = {
      iss: issuer,
      sub: "user-1",
      aud: api,
      client_id: "web-app",
      scope: "invoices:read invoices:write",
      jti: "token-1",
      iat: this.seconds(),
      exp: this.seconds() + 3600,
      ...change,
    };
    return Object.fromEntries(Object.entries(c).filter(([, v]) => v !== null));
  }

  signed(key, header, change) {
    return key.sign(header, this.claims(change));
  }

  token(change) {
    return this.signed(this.key, { typ: "at+jwt", kid: "one" }, change);
  }

  verifier(change = {}) {
    return new Verifier({ issuer, audience: api, fetch: this.fetch, now: this.now, ...change });
  }

  async proof(key, { method = "GET", address = `${api}/invoices`, token, at = this.at, header = {}, claims = {} } = {}) {
    const c = { htm: method, htu: address, jti: crypto.randomUUID(), iat: Math.floor(at / 1000), ...(token && { ath: await hash(token) }), ...claims };
    return key.sign({ typ: "dpop+jwt", jwk: key.jwk, ...header }, c);
  }
}

export const codeOf = (promise) =>
  promise.then(
    () => "",
    (e) => e.code ?? `another error: ${e.message}`,
  );
