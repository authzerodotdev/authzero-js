const text = new TextEncoder();

export const utf8 = (s) => text.encode(s);

export function join(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function toBase64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function fromBase64(s) {
  try {
    const bytes = Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
    return toBase64(bytes) === s ? bytes : null;
  } catch {
    return null;
  }
}

export const toBase64URL = (bytes) => toBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

export function fromBase64URL(s) {
  if (typeof s !== "string" || !/^[\w-]*$/.test(s)) return null;
  const padded = s.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (s.length % 4)) % 4);
  return fromBase64(padded);
}

export function parseObject(s) {
  try {
    const v = JSON.parse(typeof s === "string" ? s : new TextDecoder("utf-8", { fatal: true }).decode(s));
    return v !== null && typeof v === "object" && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
}

export const hash = async (s) => toBase64URL(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(s))));
