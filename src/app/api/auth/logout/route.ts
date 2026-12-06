import { SESSION_COOKIE, clearCookie, sameOrigin } from "@/lib/quantabot/session";

export async function POST(req: Request) {
  if (!sameOrigin(req)) return Response.json({ error: "Cross-site request refused." }, { status: 403 });
  return new Response(null, { status: 204, headers: { "Set-Cookie": clearCookie(SESSION_COOKIE) } });
}
