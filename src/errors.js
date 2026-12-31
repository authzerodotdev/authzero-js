export class Refusal extends Error {
  constructor(code, reason) {
    super(`${code}: ${reason}`);
    this.name = "Refusal";
    this.code = code;
    this.reason = reason;
  }
}

export class Problem extends Error {
  constructor({ status, headers, body }) {
    const code = String(body?.code ?? body?.error ?? "unknown");
    const problems = Array.isArray(body?.problems) ? body.problems.map((p) => `${p?.at}: ${p?.message}`).join("; ") : "";
    const detail = String(body?.detail ?? body?.error_description ?? problems);
    const title = String(body?.title ?? "");
    super(`${status} ${code}${detail || title ? `: ${detail || title}` : ""}`);
    this.name = "Problem";
    this.status = status;
    this.code = code;
    this.title = title;
    this.detail = detail;
    const seconds = Number(headers.get("retry-after"));
    this.retryAfter = seconds > 0 ? seconds : 0;
    this.body = body;
  }
}
