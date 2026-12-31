<a href="https://authzero.dev"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/authzerodotdev/authzerodotdev/main/logo-light.png"><img src="https://raw.githubusercontent.com/authzerodotdev/authzerodotdev/main/logo-dark.png" alt="AuthZero" width="228"></picture></a>

# AuthZero for JavaScript

This library connects a JavaScript or TypeScript program to [AuthZero](https://authzero.dev). It has six parts, and each works alone. It has no dependencies.

| Part | What it does |
| --- | --- |
| `Verifier` | Checks the access tokens your API receives, with scopes, DPoP and the metadata that MCP clients look for |
| `Webhooks` | Checks deliveries with a secret, a public key or the published keys of the endpoint |
| `Service` | Gets access tokens for a service with a secret or a private key, and keeps them until shortly before they end |
| `Decisions` | Asks whether somebody may do something, with AuthZEN |
| `Management` | Calls the management API and turns its problems into errors |
| `Management.mcpServers` | Turns APIs into MCP servers and publishes their tools |

The package is not on npm yet. npm installs it from GitHub:

```sh
npm install github:authzerodotdev/authzero-js#v0.1.0
```

## Protect an API

```js
import { Verifier } from "@authzerodotdev/authzero";

const verifier = new Verifier({
  issuer: "https://YOUR-APPLICATION.authzero.dev",
  audience: "https://api.example.com",
  scopes: ["invoices:read"],
});

export default {
  fetch: verifier.protect((request, token) => Response.json({ readBy: token.subject }), { scopes: ["invoices:read"] }),
};
```

With `node:http` and frameworks built on it:

```js
app.get(verifier.metadataPath, (req, res) => verifier.serveMetadataNode(req, res));
app.get("/invoices", verifier.protectNode({ scopes: ["invoices:read"] }), (req, res) => res.json({ readBy: req.token.subject }));
```

The other parts are shown in the [documentation](https://developers.authzero.dev/sdks).

## What it checks

- The token has the type `at+jwt`, so an ID token is refused. It is signed with `ES256` or `RS256` by a key that the issuer publishes. `algorithms` changes the list.
- The issuer and the audience are exactly the ones you named. The token has not ended. Clocks may differ by 30 seconds.
- A token that is bound to a key comes with a proof for this request, and the proof was not used before. `requireDPoP` refuses all other tokens.
- A token that is not a JWT is sent to the introspection endpoint if you gave a `clientId` with a `clientSecret` or a `privateKey`. Otherwise it is refused.

The address in a proof is compared with the origin of `audience` and the path of the request. If a proxy in front of your API changes the path, proofs do not fit.

## Errors

A `Refusal` means that a token or a delivery is not good. Its `code` is stable. A `Problem` is an answer of AuthZero with an error, with `status`, `code` and, after a `429`, `retryAfter` in seconds. Every other error means that AuthZero could not be asked. No error contains a token or a secret.

A decision with an error is never a yes: `evaluate` throws.

## Webhooks need the unchanged body

Give `verify` the body as it arrived, as text or bytes. A framework that has parsed the JSON already has thrown it away. `handler` and `nodeHandler` read the body themselves.

## More than one process

Used proofs and the IDs of webhooks are kept in memory. If your service runs more than once, give `proofs` and `seen` a store that all of them share. It has two functions: `add(id, until)` answers whether the ID is new and remembers it in the same step, `remove(id)` forgets it.

## Requirements

Node.js 20 or later, or another runtime with `fetch` and WebCrypto that knows Ed25519. Private keys are PKCS #8 PEM or JWK. Addresses have to use HTTPS, except on your own computer. There is no build step: the files in `src` are what runs, and `index.d.ts` describes them.

Questions and security reports: [isroil@authzero.dev](mailto:isroil@authzero.dev). The license is [Apache 2.0](LICENSE).
