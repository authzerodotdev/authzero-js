import { join, parseObject } from "./encoding.js";

const timeout = 10_000;
const maxAnswer = 4 << 20;

const local = (host) => host === "localhost" || host === "[::1]" || /^127\.\d+\.\d+\.\d+$/.test(host);

export function parseAddress(name, address) {
  const u = URL.canParse(address) ? new URL(address) : null;
  if (!u || u.username || u.password || u.hash || (u.protocol !== "https:" && !(u.protocol === "http:" && local(u.hostname)))) {
    throw new TypeError(`${name} has to be an https address`);
  }
  return u;
}

export async function readAll(stream, limit) {
  const parts = [];
  let size = 0;
  for await (const part of stream ?? []) {
    size += part.length;
    if (size > limit) return null;
    parts.push(part);
  }
  return join(...parts);
}

export function transport(given) {
  const send = given ?? ((address, init) => fetch(address, init));
  return async (address, { method = "GET", headers = {}, body } = {}) => {
    const response = await send(String(address), {
      method,
      headers: { accept: "application/json", "user-agent": "authzero-js", ...headers },
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(timeout),
    });
    const raw = await readAll(response.body, maxAnswer);
    if (!raw) throw new Error(`the answer of ${new URL(address).host} is too long`);
    return { status: response.status, headers: response.headers, empty: raw.length === 0, body: parseObject(raw) };
  };
}

export class Gate {
  #last = Promise.resolve();

  run(work) {
    const next = this.#last.then(work);
    this.#last = next.catch(() => {});
    return next;
  }
}
