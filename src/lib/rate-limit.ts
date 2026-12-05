type Window = { resetAt: number; used: number };

// In-memory fixed windows. On serverless platforms each instance keeps its own counters,
// so treat this as a first line of defense and back it with a shared store or platform firewall.
const windows = new Map<string, Window>();
const MAX_KEYS = 5000;

export type Limit = { ok: true } | { ok: false; retryAfterSeconds: number };

export function consume(key: string, cost: number, limit: number, windowMs: number): Limit {
  const now = Date.now();

  if (windows.size > MAX_KEYS) {
    for (const [k, w] of windows) if (w.resetAt <= now) windows.delete(k);
  }

  let w = windows.get(key);
  if (!w || w.resetAt <= now) {
    w = { resetAt: now + windowMs, used: 0 };
    windows.set(key, w);
  }
  if (w.used + cost > limit) {
    return { ok: false, retryAfterSeconds: Math.max(1, Math.ceil((w.resetAt - now) / 1000)) };
  }
  w.used += cost;
  return { ok: true };
}

export function clientIp(req: Request): string {
  const forwarded = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  return forwarded || req.headers.get("x-real-ip") || "unknown";
}

export function tooManyRequests(retryAfterSeconds: number): Response {
  return Response.json(
    { error: `Too many requests. Try again in ${retryAfterSeconds}s.` },
    { status: 429, headers: { "Retry-After": String(retryAfterSeconds) } },
  );
}

/** Host-probe budget per client, shared by the scan endpoint and the chat tools. */
export const PROBE_BUDGET = { limit: 50, windowMs: 60_000 };
export function consumeProbes(ip: string, hosts: number): Limit {
  return consume(`probe:${ip}`, hosts, PROBE_BUDGET.limit, PROBE_BUDGET.windowMs);
}
