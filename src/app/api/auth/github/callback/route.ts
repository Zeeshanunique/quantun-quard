import { connection } from "next/server";
import { timingSafeEqual } from "node:crypto";
import { exchangeCode, githubLogin } from "@/lib/quantabot/oauth";
import {
  SESSION_COOKIE,
  SESSION_TTL_SECONDS,
  STATE_COOKIE,
  clearCookie,
  oauthConfigured,
  readCookie,
  seal,
  setCookie,
  siteUrl,
} from "@/lib/quantabot/session";

function back(result: string, cookies: string[] = []): Response {
  const headers = new Headers({ Location: `${siteUrl()}/?auth=${result}` });
  for (const cookie of cookies) headers.append("Set-Cookie", cookie);
  return new Response(null, { status: 302, headers });
}

/** GitHub sends the browser back here with a one-time code. Trade it for the user's token and start a session. */
export async function GET(req: Request) {
  await connection();
  if (!oauthConfigured()) return back("unavailable");
  const params = new URL(req.url).searchParams;
  const state = params.get("state") ?? "";
  const expected = readCookie(req, STATE_COOKIE) ?? "";
  const stateOk = state.length > 0 && state.length === expected.length && timingSafeEqual(Buffer.from(state), Buffer.from(expected));
  const code = params.get("code");
  if (!stateOk || !code) return back("failed", [clearCookie(STATE_COOKIE)]);

  try {
    const token = await exchangeCode(code);
    const login = await githubLogin(token);
    const session = seal({ login, token, exp: Date.now() + SESSION_TTL_SECONDS * 1000 });
    return back("ok", [setCookie(SESSION_COOKIE, session, SESSION_TTL_SECONDS), clearCookie(STATE_COOKIE)]);
  } catch (error) {
    console.error("GitHub sign-in failed", error instanceof Error ? error.message : error);
    return back("failed", [clearCookie(STATE_COOKIE)]);
  }
}
