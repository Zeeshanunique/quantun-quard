import { z } from "zod";
import { POLICY_VERSION } from "@/lib/policy";
import { clientIp, consumeProbes, tooManyRequests } from "@/lib/rate-limit";
import { cleanHosts, scanHosts } from "@/lib/scan";

const bodySchema = z.object({
  hosts: z.array(z.string().max(300)).min(1).max(100),
});

export async function POST(req: Request) {
  const parsed = bodySchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return Response.json({ error: "Send { hosts: string[] }" }, { status: 400 });
  }

  const hosts = cleanHosts(parsed.data.hosts);
  const limit = consumeProbes(clientIp(req), hosts.length);
  if (!limit.ok) return tooManyRequests(limit.retryAfterSeconds);

  const entries = await scanHosts(hosts);
  return Response.json({ policyVersion: POLICY_VERSION, entries });
}
