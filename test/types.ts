import { Decisions, Management, MemoryStore, Problem, Refusal, Service, Verifier, Webhooks } from "@authzerodotdev/authzero";
import type { AccessToken, Decision, Event, SeenStore, Token } from "@authzerodotdev/authzero";

const issuer = "https://north.example.com";
const audience = "https://api.example.com";
const client = { clientId: "reports", clientSecret: "pa55word" };

const verifier = new Verifier({ issuer, audience, scopes: ["a"], algorithms: ["ES256"], requireDPoP: true, proofs: new MemoryStore() });
new Verifier({ issuer, audience, ...client });
new Verifier({ issuer, audience, clientId: "reports", privateKey: { kty: "EC" }, fetch: (a, i) => fetch(a, i), now: () => Date.now() });
// @ts-expect-error
new Verifier({ issuer });
// @ts-expect-error
new Verifier({ issuer, audience, algorithms: ["none"] });
// @ts-expect-error
new Verifier({ issuer, audience, clientSecret: "pa55word" });

const token: Token = await verifier.verify("a", { scopes: ["a"] });
const actors: string[] = token.actors;
const kind: string | undefined = token.authorizationDetails[0]?.type;
await verifier.verifyRequest(new Request(audience));
const answer: Response = await verifier.protect((_request, t) => new Response(t.subject), { scopes: ["a"] })(new Request(audience));
const withRest: Response = await verifier.protect((_r, _t, env: { name: string }) => new Response(env.name))(new Request(audience), { name: "a" });
const served: Response = verifier.serveMetadata(new Request(audience + verifier.metadataPath));
const status: number = verifier.refusal(new Refusal("invalid_token", "a"), { authorization: null }).status;

const seen: SeenStore = { add: async (id, until) => id.length > until, remove: async () => {} };
const webhooks = new Webhooks({ keys: ["whpk_"], keySet: issuer, seen });
await webhooks.verify(new Headers(), "a");
await webhooks.verify({ "webhook-id": "a" }, new Uint8Array());
const handled: Response = await webhooks.handler(async (event: Event) => event.data)(new Request(audience));

const service = new Service({ issuer, ...client, resource: audience, scopes: ["a"], dpop: true });
const access: AccessToken = await service.token();
await fetch(audience, { headers: await service.headers("GET", audience) });
// @ts-expect-error
new Service({ issuer, clientId: "reports" });
// @ts-expect-error
new Service({ issuer, ...client, privateKey: "a" });

const decisions = new Decisions({ issuer, ...client });
const question = { subject: { type: "user", id: "a" }, action: { name: "view" }, resource: { type: "document", id: "b" } };
const decision: Decision = await decisions.evaluate(question);
const all: Decision[] = await decisions.evaluateAll([question]);
// @ts-expect-error
await decisions.evaluate({ subject: question.subject });

const management = new Management(client);
const applications = await management.call<{ items: { name: string }[] }>("GET", "/applications").catch((e: unknown) => {
  if (e instanceof Problem && e.code === "not_found") return { items: [] };
  throw e;
});
const servers = management.mcpServers("north");
const source = await servers.draft("orders", "getOrder");
const tool = await servers.publish("support", "orders", { ...source, name: "get_order" });
const state: "draft" | "open" | "not_given" = tool.state;
// @ts-expect-error
await servers.create({ name: "a server without a key" });
const names: string[] = applications.items.map((t) => t.name);

export { access, actors, all, answer, decision, handled, kind, names, served, state, status, withRest };
