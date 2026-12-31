import { Problem } from "./errors.js";
import { Gate } from "./http.js";
import { Credential, Issuer } from "./issuer.js";
import { SigningKey } from "./keys.js";
import { McpServers } from "./mcpservers.js";

const refreshBefore = 60_000;

export class Service {
  #issuer;
  #credential;
  #resource;
  #scopes;
  #key;
  #gate = new Gate();
  #token = null;
  #until = 0;

  constructor({ issuer, resource, scopes = [], dpop = false, ...options }) {
    this.#issuer = new Issuer(issuer, options);
    this.#credential = new Credential(options);
    if (!this.#credential.present) throw new TypeError("a service needs its clientId and a credential");
    this.#resource = resource;
    this.#scopes = scopes;
    this.#key = dpop ? SigningKey.fresh() : null;
  }

  token() {
    return this.#get(null);
  }

  #get(refused) {
    return this.#gate.run(async () => {
      if (this.#token && this.#token.value !== refused && this.#issuer.now() < this.#until) return this.#token;
      this.#token = null;
      const address = await this.#issuer.endpoint("token_endpoint");
      const now = this.#issuer.now();
      const values = { grant_type: "client_credentials", ...(this.#resource && { resource: this.#resource }), ...(this.#scopes.length && { scope: this.#scopes.join(" ") }) };
      const said = await this.#credential.post(this.#issuer, address, values, await this.#proof("POST", address));
      const type = this.#key ? "DPoP" : "Bearer";
      const lifetime = said?.expires_in * 1000;
      if (typeof said?.access_token !== "string" || !said.access_token || String(said.token_type).toLowerCase() !== type.toLowerCase() || !(lifetime >= 0)) {
        throw new Error("the token endpoint answered without a usable token");
      }
      this.#token = { value: said.access_token, type, scopes: String(said.scope ?? "").split(" ").filter(Boolean), expiresAt: new Date(now + lifetime) };
      this.#until = now + lifetime - Math.min(refreshBefore, lifetime / 5);
      return this.#token;
    });
  }

  async #proof(method, address, token) {
    return this.#key ? { dpop: await (await this.#key).proof(method, address, token, this.#issuer.now()) } : {};
  }

  async headers(method, address, refused = null) {
    const { type, value } = await this.#get(refused);
    return { authorization: `${type} ${value}`, ...(await this.#proof(method, address, value)) };
  }

  async call(method, address, body) {
    const send = async (refused) => {
      const headers = await this.headers(method, address, refused);
      const json = body === undefined ? {} : { "content-type": "application/json" };
      const answer = await this.#issuer.send(address, { method, headers: { ...headers, ...json }, body: body === undefined ? undefined : JSON.stringify(body) });
      return { answer, used: headers.authorization.split(" ")[1] };
    };
    let { answer, used } = await send(null);
    if (answer.status === 401) ({ answer } = await send(used));
    if (answer.status < 200 || answer.status > 299) throw new Problem(answer);
    if (!answer.body && !answer.empty) throw new Error("the answer is not the expected JSON");
    return answer.body;
  }
}

const decisionOf = (said) => {
  if (typeof said?.decision !== "boolean") throw new Error("the answer holds no decision");
  return { allowed: said.decision, context: said.context ?? {} };
};

export class Decisions {
  #service;
  #base;

  constructor({ issuer, resource = `${issuer}/access`, scopes = ["authzero:evaluate"], ...options }) {
    this.#service = new Service({ issuer, resource, scopes, ...options });
    this.#base = `${issuer}/access/v1`;
  }

  async evaluate(question) {
    return decisionOf(await this.#service.call("POST", `${this.#base}/evaluation`, question));
  }

  async evaluateAll(questions) {
    if (!questions.length) return [];
    const said = await this.#service.call("POST", `${this.#base}/evaluations`, { evaluations: questions });
    if (!Array.isArray(said?.evaluations) || said.evaluations.length !== questions.length) throw new Error("the answer holds no decision");
    return said.evaluations.map(decisionOf);
  }
}

const hollow = /^(\.|%2e){0,2}$/i;

export class Management {
  #service;
  #base;

  constructor({ issuer = "https://console.authzero.dev", resource = `${issuer}/api`, scopes = ["op:manage"], ...options }) {
    this.#service = new Service({ issuer, resource, scopes, ...options, dpop: true });
    this.#base = `${issuer}/api/v1`;
  }

  async call(method, path, body) {
    if (!path.startsWith("/")) throw new TypeError("the path has to begin with a slash, such as /applications");
    if (path.split(/[?#]/)[0].slice(1).split(/[/\\]/).some((part) => hollow.test(part))) throw new TypeError("a part of the path cannot be empty or only dots");
    return this.#service.call(method, this.#base + path, body);
  }

  mcpServers(application) {
    return new McpServers(this, application);
  }
}
