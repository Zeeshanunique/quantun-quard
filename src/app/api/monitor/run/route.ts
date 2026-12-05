import { authorize } from "@/lib/monitor/auth";
import { runMonitor } from "@/lib/monitor/run";
import { view } from "@/lib/monitor/view";
import { consume, tooManyRequests } from "@/lib/rate-limit";

export const maxDuration = 120;

export async function POST(req: Request) {
  const denied = authorize(req, ["MONITOR_TOKEN"]);
  if (denied) return denied;

  const limit = consume("monitor-run", 1, 1, 15_000);
  if (!limit.ok) return tooManyRequests(limit.retryAfterSeconds);

  try {
    const { state, summary } = await runMonitor();
    return Response.json({ ...view(state), summary });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Monitoring run failed";
    return Response.json({ error: message }, { status: 500 });
  }
}
