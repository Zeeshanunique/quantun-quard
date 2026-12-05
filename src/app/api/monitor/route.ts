import { z } from "zod";
import { GuardError, parseHostInput } from "@/lib/net-guard";
import { authorize } from "@/lib/monitor/auth";
import { loadState, saveState } from "@/lib/monitor/store";
import { MAX_WATCHED_HOSTS, type MonitorState } from "@/lib/monitor/types";
import { view } from "@/lib/monitor/view";
import { assertWebhookUrl } from "@/lib/monitor/webhook";

const SECRETS = ["MONITOR_TOKEN"];

function failure(error: unknown) {
  const message = error instanceof Error ? error.message : "Monitoring storage error";
  return Response.json({ error: message }, { status: 500 });
}

export async function GET(req: Request) {
  const denied = authorize(req, SECRETS);
  if (denied) return denied;
  try {
    return Response.json(view(await loadState()));
  } catch (error) {
    return failure(error);
  }
}

const putSchema = z.object({
  hosts: z.array(z.string().max(300)).max(100),
  /** string = set, null = clear, omitted = keep */
  webhookUrl: z.string().max(500).nullable().optional(),
});

export async function PUT(req: Request) {
  const denied = authorize(req, SECRETS);
  if (denied) return denied;

  const parsed = putSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return Response.json({ error: "Send { hosts: string[], webhookUrl?: string | null }" }, { status: 400 });
  }

  const hosts: string[] = [];
  const errors: string[] = [];
  for (const input of parsed.data.hosts) {
    if (!input.trim()) continue;
    try {
      const { host, port } = parseHostInput(input);
      const canonical = port === 443 ? host : `${host}:${port}`;
      if (!hosts.includes(canonical)) hosts.push(canonical);
    } catch (error) {
      errors.push(`${input.trim()}: ${error instanceof GuardError ? error.message : "invalid"}`);
    }
  }
  if (hosts.length > MAX_WATCHED_HOSTS) {
    errors.push(`Watch at most ${MAX_WATCHED_HOSTS} hosts`);
  }

  let webhookUrl: string | null | undefined;
  if (parsed.data.webhookUrl === null) {
    webhookUrl = null;
  } else if (typeof parsed.data.webhookUrl === "string" && parsed.data.webhookUrl.trim()) {
    try {
      webhookUrl = (await assertWebhookUrl(parsed.data.webhookUrl.trim())).toString();
    } catch (error) {
      errors.push(`Webhook: ${error instanceof GuardError ? error.message : "invalid URL"}`);
    }
  }

  if (errors.length > 0) return Response.json({ error: errors.join("; ") }, { status: 400 });

  try {
    const state = await loadState();
    const snapshots = Object.fromEntries(Object.entries(state.snapshots).filter(([h]) => hosts.includes(h)));
    const next: MonitorState = {
      ...state,
      hosts,
      snapshots,
      webhookUrl: webhookUrl === undefined ? state.webhookUrl : webhookUrl,
      lastWebhookError: null,
    };
    await saveState(next);
    return Response.json(view(next));
  } catch (error) {
    return failure(error);
  }
}
