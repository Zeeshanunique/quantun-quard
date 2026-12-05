import { createHash, timingSafeEqual } from "node:crypto";
import { clientIp, consume, tooManyRequests } from "../rate-limit";

function digest(value: string) {
  return createHash("sha256").update(value).digest();
}

function matches(provided: string, secret: string) {
  return timingSafeEqual(digest(provided), digest(secret));
}

/**
 * Returns a Response when the caller must be rejected, or null when allowed.
 * `secrets` are the env var names whose values are accepted as the bearer token.
 */
export function authorize(req: Request, secrets: string[]): Response | null {
  const configured = secrets.map((name) => process.env[name]).filter((v): v is string => !!v);
  if (configured.length === 0) {
    return Response.json(
      { error: `Monitoring is disabled. Set ${secrets.join(" or ")} to enable it.` },
      { status: 503 },
    );
  }

  const provided = req.headers.get("authorization")?.replace(/^Bearer\s+/i, "") ?? "";
  if (provided && configured.some((secret) => matches(provided, secret))) return null;

  // Throttle guessing: only failed attempts count.
  const limit = consume(`authfail:${clientIp(req)}`, 1, 10, 60_000);
  if (!limit.ok) return tooManyRequests(limit.retryAfterSeconds);
  return Response.json({ error: "Unauthorized" }, { status: 401 });
}
