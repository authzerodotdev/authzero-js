import { fromBase64, fromBase64URL, hash, parseObject, toBase64URL, utf8 } from "./encoding.js";

const maxToken = 16 << 10;
const minRSABytes = 256;

const curve = (name, digest) => ({
  fits: (k) => k.kty === "EC" && k.crv === name,
  key: { name: "ECDSA", namedCurve: name },
  use: { name: "ECDSA", hash: digest },
});
const rsa = (name, use) => ({ fits: (k) => k.kty === "RSA" && strong(k), key: { name, hash: "SHA-256" }, use });
const strong = (k) => {
  const n = fromBase64URL(k.n);
  return !!n && n.length >= minRSABytes && n[0] >= 0x80;
};

const algorithms = new Map([
  ["ES256", curve("P-256", "SHA-256")],
  ["ES384", curve("P-384", "SHA-384")],
  ["RS256", rsa("RSASSA-PKCS1-v1_5", { name: "RSASSA-PKCS1-v1_5" })],
  ["PS256", rsa("RSA-PSS", { name: "RSA-PSS", saltLength: 32 })],
  ["EdDSA", { fits: (k) => k.kty === "OKP" && k.crv === "Ed25519", key: { name: "Ed25519" }, use: { name: "Ed25519" } }],
]);

export const provedWith = [...algorithms.keys()];
export const knows = (algorithm) => algorithms.has(algorithm);

const members = { EC: ["crv", "kty", "x", "y"], OKP: ["crv", "kty", "x"], RSA: ["e", "kty", "n"] };
const pick = (jwk, names) => Object.fromEntries(names.filter((n) => jwk[n] !== undefined).map((n) => [n, jwk[n]]));

export const thumbprint = (jwk) => hash(JSON.stringify(pick(jwk, members[jwk.kty] ?? [])));

const imported = new WeakMap();

async function publicKey(jwk, algorithm) {
  const a = algorithms.get(algorithm);
  if (!a?.fits(jwk)) return null;
  const known = imported.get(jwk);
  if (known?.algorithm === algorithm) return known.key;
  const key = await crypto.subtle.importKey("jwk", pick(jwk, members[jwk.kty]), a.key, false, ["verify"]).catch(() => null);
  imported.set(jwk, { algorithm, key });
  return key;
}

export const looksSigned = (token) => token.split(".").length === 3;

export function parseToken(token) {
  const parts = token.split(".");
  if (parts.length !== 3 || token.length > maxToken) return null;
  const [head, payload, signature] = parts.map(fromBase64URL);
  const header = head && parseObject(head);
  const claims = payload && parseObject(payload);
  if (!header || !claims || !signature || header.crit !== undefined) return null;
  return { header, claims, signature, message: utf8(`${parts[0]}.${parts[1]}`) };
}

export const isType = (token, type) => typeof token.header.typ === "string" && token.header.typ.toLowerCase().replace(/^application\//, "") === type;

export async function verified(token, jwk) {
  const key = await publicKey(jwk, token.header.alg);
  return !!key && crypto.subtle.verify(algorithms.get(token.header.alg).use, key, token.signature, token.message);
}

export class SigningKey {
  constructor(algorithm, key, id, jwk) {
    Object.assign(this, { algorithm, key, id, jwk });
  }

  static async fresh() {
    const { privateKey, publicKey } = await crypto.subtle.generateKey(algorithms.get("ES256").key, false, ["sign", "verify"]);
    return new SigningKey("ES256", privateKey, undefined, pick(await crypto.subtle.exportKey("jwk", publicKey), members.EC));
  }

  static async read(given) {
    const pem = typeof given === "string" && /-----BEGIN PRIVATE KEY-----([\s\w+/=]+)-----END PRIVATE KEY-----/.exec(given);
    const der = pem && fromBase64(pem[1].replace(/\s/g, ""));
    const jwk = pem ? null : typeof given === "string" ? parseObject(given) : given;
    for (const [name, a] of algorithms) {
      if (name === "PS256" || (!der && !(jwk?.d && a.fits(jwk)))) continue;
      const key = await crypto.subtle
        .importKey(der ? "pkcs8" : "jwk", der || pick(jwk, [...members[jwk.kty], "d", "p", "q", "dp", "dq", "qi"]), a.key, false, ["sign"])
        .catch(() => null);
      if (key && !(key.algorithm.modulusLength < minRSABytes * 8)) return new SigningKey(name, key, jwk?.kid);
    }
    throw new TypeError("the private key has to be PKCS #8 PEM or a JWK with an EC P-256 or P-384, Ed25519 or RSA key of at least 2048 bits");
  }

  async sign(header, claims) {
    const part = (v) => toBase64URL(utf8(JSON.stringify(v)));
    const message = `${part({ ...header, alg: this.algorithm })}.${part(claims)}`;
    const signature = await crypto.subtle.sign(algorithms.get(this.algorithm).use, this.key, utf8(message));
    return `${message}.${toBase64URL(new Uint8Array(signature))}`;
  }

  async proof(method, address, token, now) {
    const u = new URL(address);
    const claims = { htm: method, htu: u.origin + u.pathname, jti: crypto.randomUUID(), iat: Math.floor(now / 1000) };
    if (token) claims.ath = await hash(token);
    return this.sign({ typ: "dpop+jwt", jwk: this.jwk }, claims);
  }
}
