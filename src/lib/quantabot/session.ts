import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";

/**
 * Sign-in with GitHub. The session lives in one encrypted cookie (AES-256-GCM, key derived from
 * QUANTABOT_SESSION_SECRET), so the server stores nothing. It holds the user's GitHub App user token, which
 * GitHub expires after 8 hours, so the cookie does too. The cookie is HttpOnly: page scripts never see it.
 */
export const SESSION_COOKIE = "qg_session";
export const STATE_COOKIE = "qg_oauth_state";
/** GitHub expires App user tokens after 8 hours. Stop a little earlier so a token never dies mid-request. */
export const SESSION_TTL_SECONDS = 7 * 3600;

export type Session = { login: string; token: string; exp: number };

export const siteUrl = () => (process.env.QUANTABOT_SITE_URL?.trim() || "https://sec.quanta.co.in").replace(/\/$/, "");

export function oauthConfigured(): boolean {
  return !!(process.env.QUANTABOT_CLIENT_ID && process.env.QUANTABOT_CLIENT_SECRET && (process.env.QUANTABOT_SESSION_SECRET?.length ?? 0) >= 32);
}

const key = () => createHash("sha256").update(process.env.QUANTABOT_SESSION_SECRET ?? "").digest();

export function seal(session: Session): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key(), iv);
  const body = Buffer.concat([cipher.update(JSON.stringify(session), "utf8"), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64url");
}

/** The session in a cookie value, or null if it is missing, tampered with, from another key, or expired. */
export function unseal(value: string | undefined | null): Session | null {
  if (!value) return null;
  try {
    const raw = Buffer.from(value, "base64url");
    if (raw.length < 29) return null;
    const decipher = createDecipheriv("aes-256-gcm", key(), raw.subarray(0, 12));
    decipher.setAuthTag(raw.subarray(12, 28));
    const json = Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString("utf8");
    const session = JSON.parse(json) as Session;
    return session.login && session.token && session.exp > Date.now() ? session : null;
  } catch {
    return null;
  }
}

export function readCookie(req: Request, name: string): string | undefined {
  for (const part of (req.headers.get("cookie") ?? "").split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return rest.join("=");
  }
  return undefined;
}

export const sessionFrom = (req: Request): Session | null => (oauthConfigured() ? unseal(readCookie(req, SESSION_COOKIE)) : null);

export function setCookie(name: string, value: string, maxAgeSeconds: number): string {
  const secure = siteUrl().startsWith("https://") ? "; Secure" : "";
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}${secure}`;
}

export const clearCookie = (name: string) => setCookie(name, "", 0);

/** State-changing requests must come from this site: a form on another origin must not trigger a run. */
export function sameOrigin(req: Request): boolean {
  const origin = req.headers.get("origin");
  if (!origin) return true;
  try {
    return new URL(origin).host === (req.headers.get("host") ?? new URL(siteUrl()).host);
  } catch {
    return false;
  }
}
