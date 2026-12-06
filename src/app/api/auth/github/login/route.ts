import { connection } from "next/server";
import { randomBytes } from "node:crypto";
import { authorizeUrl } from "@/lib/quantabot/oauth";
import { STATE_COOKIE, oauthConfigured, setCookie, siteUrl } from "@/lib/quantabot/session";

/** Starts "Sign in with GitHub": sends the browser to GitHub with a one-time state value to check on return. */
export async function GET() {
  await connection();
  if (!oauthConfigured()) return new Response(null, { status: 302, headers: { Location: `${siteUrl()}/?auth=unavailable` } });
  const state = randomBytes(16).toString("hex");
  return new Response(null, {
    status: 302,
    headers: { Location: authorizeUrl(state), "Set-Cookie": setCookie(STATE_COOKIE, state, 600) },
  });
}
