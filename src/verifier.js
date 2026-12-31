import { hash } from "./encoding.js";
import { Refusal } from "./errors.js";
import { parseAddress } from "./http.js";
import { Credential, Issuer, KeySet } from "./issuer.js";
import { isType, knows, looksSigned, parseToken, provedWith, thumbprint, verified } from "./keys.js";
import { MemoryStore } from "./store.js";

const leeway = 30;
const latest = 2 ** 40;
const answerKept = 10_000;
const maxAnswers = 10_000;
const proofMaxAge = 60;
const proofMaxID = 200;

const refuse = (code, reason) => {
  throw new Refusal(code, reason);
};
const invalid = (reason) => refuse("invalid_token", reason);
const unproved = (reason) => refuse("invalid_dpop_proof", reason);
const seconds = (v) => (typeof v === "number" && v > 0 && v < latest ? Math.floor(v) : null);
const words = (s) => (typeof s === "string" ? s.split(" ").filter(Boolean) : []);
const list = (v) => (Array.isArray(v) ? v : []);
const text = (v) => (typeof v === "string" ? v : "");

const absent = (v) => v === undefined || v === null;
const isText = (v) => absent(v) || typeof v === "string";
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isList = (v, of) => absent(v) || (Array.isArray(v) && v.every(of));
const isActor = (v) => absent(v) || (isObject(v) && isText(v.sub) && isActor(v.act));
const readable = (c) =>
  ["sub", "client_id", "jti", "tenant_id", "scope"].every((n) => isText(c[n])) &&
  isList(c.entitlements, (v) => typeof v === "string") &&
  isList(c.authorization_details, isObject) &&
  isActor(c.act);

function chain(actor) {
  const out = [];
  for (let a = actor; a && typeof a === "object"; a = a.act) out.push(text(a.sub));
  return out;
}

export class Verifier {
  #issuer;
  #keys;
  #origin;
  #credential;
  #answers = new Map();
  #algorithms;
  #proofs;
  #requires;
  #scopes;

  constructor({ issuer, audience, scopes = [], algorithms = ["ES256", "RS256"], requireDPoP = false, proofs, ...options }) {
    this.#issuer = new Issuer(issuer, options);
    this.#origin = parseAddress("the audience", audience);
    this.#credential = new Credential(options);
    this.#keys = new KeySet(this.#issuer.send, this.#issuer.now, () => this.#issuer.endpoint("jwks_uri"));
    if (!algorithms.length || !algorithms.every(knows)) throw new TypeError("an algorithm is not known");
    this.#algorithms = algorithms;
    this.#proofs = proofs ?? new MemoryStore(this.#issuer.now);
    this.#requires = requireDPoP;
    this.#scopes = scopes;
    this.audience = audience;
    this.metadataPath = `/.well-known/oauth-protected-resource${this.#origin.pathname.replace(/\/$/, "")}`;
  }

  async verify(token, { scopes = [] } = {}) {
    const t = await this.#read(token);
    if (t.keyThumbprint || this.#requires) unproved("the token needs a proof, so the whole request has to be checked");
    return allowed(t, scopes);
  }

  verifyRequest(request, options) {
    const { authorization, dpop } = Object.fromEntries(["authorization", "dpop"].map((n) => [n, request.headers.get(n)]));
    return this.#check(request.method, new URL(request.url).pathname, authorization, dpop, options);
  }

  verifyNode(req, options) {
    const one = (name) => [req.headersDistinct?.[name] ?? req.headers[name] ?? []].flat().join(", ") || null;
    const [path] = (req.originalUrl ?? req.url).split("?");
    return this.#check(req.method, path, one("authorization"), one("dpop"), options);
  }

  protect(handler, options = {}) {
    return async (request, ...rest) => {
      let token;
      try {
        token = await this.verifyRequest(request, options);
      } catch (e) {
        const { status, headers, body } = this.refusal(e, { ...options, authorization: request.headers.get("authorization") });
        return new Response(body, { status, headers });
      }
      return handler(request, token, ...rest);
    };
  }

  protectNode(options = {}) {
    return async (req, res, next) => {
      try {
        req.token = await this.verifyNode(req, options);
      } catch (e) {
        const { status, headers, body } = this.refusal(e, { ...options, authorization: req.headers.authorization });
        res.writeHead(status, headers).end(body);
        return;
      }
      next();
    };
  }

  refusal(error, { scopes = [], authorization } = {}) {
    const headers = { "content-type": "application/json", "cache-control": "no-store" };
    if (!(error instanceof Refusal)) return { status: 503, headers, body: '{"error":"temporarily_unavailable"}' };
    const { code } = error;
    const bound = this.#requires || code === "invalid_dpop_proof" || /^dpop /i.test(authorization ?? "");
    const params = [
      bound && `algs="${provedWith.join(" ")}"`,
      code !== "missing_token" && `error="${code}"`,
      scopes.length && `scope="${scopes.join(" ")}"`,
      `resource_metadata="${this.#origin.origin}${this.metadataPath}"`,
    ];
    headers["www-authenticate"] = `${bound ? "DPoP" : "Bearer"} ${params.filter(Boolean).join(", ")}`;
    return { status: code === "insufficient_scope" ? 403 : 401, headers, body: JSON.stringify({ error: code }) };
  }

  metadata() {
    return {
      resource: this.audience,
      authorization_servers: [this.#issuer.name],
      ...(this.#scopes.length && { scopes_supported: this.#scopes }),
      bearer_methods_supported: ["header"],
      ...(this.#requires && { dpop_bound_access_tokens_required: true }),
      dpop_signing_alg_values_supported: provedWith,
    };
  }

  #metadataAnswer(method) {
    if (method !== "GET" && method !== "HEAD") return { status: 405, headers: { allow: "GET, HEAD" }, body: null };
    const headers = { "content-type": "application/json", "cache-control": "max-age=300", "access-control-allow-origin": "*" };
    return { status: 200, headers, body: method === "HEAD" ? null : JSON.stringify(this.metadata()) };
  }

  serveMetadata(request) {
    const { body, ...init } = this.#metadataAnswer(request.method);
    return new Response(body, init);
  }

  serveMetadataNode(req, res) {
    const { status, headers, body } = this.#metadataAnswer(req.method);
    res.writeHead(status, headers).end(body ?? undefined);
  }

  async #check(method, path, authorization, dpop, { scopes = [] } = {}) {
    if (!authorization) refuse("missing_token", "there is no token");
    const sent = /^(bearer|dpop) +([^\s,]+)$/i.exec(authorization);
    if (!sent) invalid("the Authorization header holds no token");
    const token = sent[2];
    const t = await this.#read(token);
    const bound = !!t.keyThumbprint;
    if (bound !== (sent[1].toLowerCase() === "dpop")) invalid("the scheme does not fit the token");
    if (this.#requires && !bound) invalid("the token is not bound to a key");
    if (bound) await this.#prove(dpop, method, path, token, t.keyThumbprint);
    return allowed(t, scopes);
  }

  async #read(token) {
    if (typeof token !== "string" || !token) invalid("it is not a signed JWT");
    if (!looksSigned(token)) return this.#introspect(token);
    const t = parseToken(token) ?? invalid("it is not a signed JWT");
    if (!isType(t, "at+jwt")) invalid("it is not an access token");
    if (!this.#algorithms.includes(t.header.alg)) invalid("the algorithm is not allowed");
    if (typeof t.header.kid !== "string" || !t.header.kid) invalid("the token names no key");
    const key = await this.#keys.find((keys) => keys.find((k) => k.kid === t.header.kid && (k.use ?? "sig") === "sig"));
    if (!key) invalid("the key of the token is unknown");
    if ((key.alg ?? t.header.alg) !== t.header.alg || !(await verified(t, key))) invalid("the signature is not valid");
    return this.#claims(t.claims, true);
  }

  #claims(c, signed) {
    if (!readable(c)) invalid("the claims cannot be read");
    const now = this.#issuer.now() / 1000;
    const [exp, iat, nbf] = [seconds(c.exp), seconds(c.iat), seconds(c.nbf)];
    const jkt = c.cnf?.jkt;
    if (c.iss !== this.#issuer.name && (signed || c.iss !== undefined)) invalid("it is from another issuer");
    if (![c.aud].flat().includes(this.audience)) invalid("it is for another audience");
    if (!exp || now >= exp + (signed ? leeway : 0)) invalid("it has expired");
    if (iat ? iat > now + leeway : signed || c.iat !== undefined) invalid("it was not issued yet");
    if (nbf ? nbf > now + leeway : c.nbf) invalid("it is not valid yet");
    if (signed && !(text(c.sub) && text(c.client_id) && text(c.jti))) invalid("a claim is missing");
    if (c.cnf !== undefined && (!text(jkt) || Object.keys(c.cnf).length !== 1)) invalid("it is bound in a way that cannot be checked");
    return {
      id: text(c.jti),
      subject: text(c.sub),
      clientId: text(c.client_id),
      tenant: text(c.tenant_id),
      scopes: words(c.scope),
      entitlements: list(c.entitlements),
      actors: chain(c.act),
      authorizationDetails: list(c.authorization_details),
      issuedAt: iat ? new Date(iat * 1000) : null,
      expiresAt: new Date(exp * 1000),
      keyThumbprint: text(jkt),
      claims: c,
    };
  }

  async #introspect(token) {
    if (!this.#credential.present || token.length > 16 << 10) invalid("it is not a signed JWT");
    const now = this.#issuer.now();
    const id = await hash(token);
    const kept = this.#answers.get(id);
    if (kept && now < kept.until) return kept.token ?? invalid("it is not active");
    const address = await this.#issuer.endpoint("introspection_endpoint");
    const said = await this.#credential.post(this.#issuer, address, { token, token_type_hint: "access_token" });
    if (typeof said?.active !== "boolean") throw new Error("the token could not be introspected");
    const t = said.active ? this.#claims(said, false) : null;
    for (const [k, old] of this.#answers.size >= maxAnswers ? this.#answers : []) if (now >= old.until) this.#answers.delete(k);
    if (this.#answers.size >= maxAnswers) this.#answers.clear();
    this.#answers.set(id, { token: t, until: Math.min(now + answerKept, t ? t.expiresAt.getTime() : Infinity) });
    return t ?? invalid("it is not active");
  }

  async #prove(sent, method, path, token, bound) {
    if (!sent || sent.includes(",")) unproved("the request needs exactly one proof");
    const p = parseToken(sent) ?? unproved("it is not a signed JWT");
    const jwk = p.header.jwk;
    if (!isType(p, "dpop+jwt") || !jwk || typeof jwk !== "object" || ["d", "k", "p", "q"].some((n) => n in jwk)) unproved("it is not a proof with a public key");
    if (!(await verified(p, jwk))) unproved("the signature is not valid");
    if ((await thumbprint(jwk)) !== bound) unproved("the token is bound to another key");
    const c = p.claims;
    const at = seconds(c.iat);
    if (c.htm !== method) unproved("the proof is for another method");
    if (!same(c.htu, this.#origin.origin + path)) unproved("the proof is for another address");
    if (!at || Math.abs(this.#issuer.now() / 1000 - at) > proofMaxAge) unproved("the proof is too old or too new");
    if (c.ath !== (await hash(token))) unproved("the proof is for another token");
    if (!text(c.jti) || c.jti.length > proofMaxID) unproved("the proof has no usable ID");
    const fresh = await this.#proofs.add(`proof:${await hash(`${bound} ${c.jti}`)}`, (at + proofMaxAge + 1) * 1000);
    if (!fresh) unproved("the proof was used before");
  }
}

function allowed(token, scopes) {
  const missing = scopes.find((s) => !token.scopes.includes(s));
  if (missing) refuse("insufficient_scope", `the token does not have the scope ${missing}`);
  return token;
}

function same(proved, address) {
  if (typeof proved !== "string" || !URL.canParse(proved) || !URL.canParse(address)) return false;
  const [a, b] = [new URL(proved), new URL(address)];
  return !a.username && !a.password && a.origin === b.origin && a.pathname === b.pathname;
}
