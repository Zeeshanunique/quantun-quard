import { authorize } from "@/lib/monitor/auth";
import { runMonitor } from "@/lib/monitor/run";

export const maxDuration = 120;

/** Called on a schedule by Vercel Cron, which sends `Authorization: Bearer $CRON_SECRET`. */
export async function GET(req: Request) {
  const denied = authorize(req, ["CRON_SECRET", "MONITOR_TOKEN"]);
  if (denied) return denied;

  try {
    const { summary } = await runMonitor();
    return Response.json(summary);
  } catch (error) {
    const message = error instanceof Error ? error.message : "Monitoring run failed";
    return Response.json({ error: message }, { status: 500 });
  }
}
