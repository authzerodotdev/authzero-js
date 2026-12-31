import { toBase64, utf8 } from "./encoding.js";
import { Problem } from "./errors.js";
import { Gate, parseAddress, transport } from "./http.js";
import { SigningKey } from "./keys.js";

const minute = 60_000;
const metadataFresh = 60 * minute;
const keysFresh = 5 * minute;
const keysUsable = 60 * minute;
const keysRetry = 5_000;
const maxKeys = 100;

export class KeySet {
  #gate = new Gate();
  #keys = null;
  #loaded = 0;
  #tried = -Infinity;
  #failure = null;

  constructor(send, now, locate) {
    Object.assign(this, { send, now, locate });
  }

  find(matches) {
    return this.#gate.run(async () => {
      const now = this.now();
      const fresh = this.#keys && now - this.#loaded < keysFresh;
      const found = fresh ? await matches(this.#keys) : null;
      if (found) return found;
      if (now - this.#tried >= (fresh ? minute : keysRetry)) {
        this.#tried = now;
        try {
          this.#keys = await this.#load();
          this.#loaded = now;
          this.#failure = null;
        } catch (e) {
          this.#failure = e;
        }
      }
      if (this.#keys && now - this.#loaded < keysUsable) return matches(this.#keys);
      throw this.#failure ?? new Error("the keys are too old");
    });
  }

  async #load() {
    const address = await this.locate();
    const { status, body } = await this.send(address);
    if (status !== 200 || !Array.isArray(body?.keys) || body.keys.length > maxKeys) throw new Error(`${address} answered ${status} and no key set`);
    return body.keys.filter((k) => k !== null && typeof k === "object");
  }
}

export class Issuer {
  #gate = new Gate();
  #metadata = null;
  #loaded = 0;

  constructor(name, options) {
    this.name = name;
    this.url = parseAddress("the issuer", name);
    if (this.url.search || name.endsWith("/")) throw new TypeError("the issuer is the address of the application without a slash at the end");
    this.send = transport(options.fetch);
    this.now = options.now ?? Date.now;
  }

  metadata() {
    return this.#gate.run(async () => {
      if (this.#metadata && this.now() - this.#loaded < metadataFresh) return this.#metadata;
      const path = this.url.pathname === "/" ? "" : this.url.pathname;
      let answer = await this.send(`${this.url.origin}/.well-known/oauth-authorization-server${path}`);
      if (answer.status === 404) answer = await this.send(`${this.name}/.well-known/openid-configuration`);
      if (answer.status !== 200 || !answer.body) throw new Error(`${this.name} answered ${answer.status} and no metadata`);
      if (answer.body.issuer !== this.name) throw new Error(`the metadata at ${this.name} belongs to another issuer`);
      this.#metadata = answer.body;
      this.#loaded = this.now();
      return this.#metadata;
    });
  }

  async endpoint(member) {
    const address = parseAddress(`${member} of the issuer`, (await this.metadata())[member]);
    if (address.protocol !== "https:" && this.url.protocol === "https:") throw new Error(`${member} of the issuer has to be an https address`);
    return address.href;
  }
}

const form = (s) => new URLSearchParams([["", s]]).toString().slice(1);

export class Credential {
  #secret;
  #given;
  #key;

  constructor({ clientId, clientSecret, privateKey }) {
    this.#secret = clientSecret;
    this.#given = privateKey;
    this.clientId = clientId;
    this.present = !!(clientSecret || privateKey);
    if (this.present && !clientId) throw new TypeError("a credential needs its clientId");
    if (clientSecret && privateKey) throw new TypeError("give clientSecret or privateKey, not both");
  }

  async post(issuer, address, values, headers = {}) {
    const body = new URLSearchParams(values);
    const sent = { "content-type": "application/x-www-form-urlencoded", ...headers };
    if (this.#secret) {
      sent.authorization = `Basic ${toBase64(utf8(`${form(this.clientId)}:${form(this.#secret)}`))}`;
    } else {
      this.#key ??= SigningKey.read(this.#given);
      const key = await this.#key;
      const now = Math.floor(issuer.now() / 1000);
      const claims = { iss: this.clientId, sub: this.clientId, aud: issuer.name, jti: crypto.randomUUID(), iat: now, exp: now + 60 };
      body.set("client_id", this.clientId);
      body.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
      body.set("client_assertion", await key.sign({ typ: "JWT", kid: key.id }, claims));
    }
    const answer = await issuer.send(address, { method: "POST", headers: sent, body: body.toString() });
    if (answer.status !== 200) throw new Problem(answer);
    return answer.body;
  }
}
