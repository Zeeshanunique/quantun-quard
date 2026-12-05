import { isScannable } from "@/lib/file-kinds";
import { consume, clientIp, tooManyRequests } from "@/lib/rate-limit";
import { scanUploaded } from "@/lib/repo-scan";

export const maxDuration = 30;

const MAX_FILES = 400;
/** Vercel rejects request bodies over 4.5 MB, so stay under it. */
const MAX_TOTAL_BYTES = 4_000_000;

const bad = (error: string, status = 400) => Response.json({ error }, { status });

export async function POST(req: Request) {
  const limit = consume(`repo:${clientIp(req)}`, 1, 6, 60_000);
  if (!limit.ok) return tooManyRequests(limit.retryAfterSeconds);

  let form: FormData;
  try {
    form = await req.formData();
  } catch {
    return bad("Send multipart form data with `paths` and `files`.");
  }

  const paths = form.getAll("paths").map(String);
  const files = form.getAll("files").filter((f): f is File => typeof f !== "string");
  if (files.length === 0 || files.length !== paths.length) return bad("Send one path per file.");
  if (files.length > MAX_FILES) return bad(`Upload at most ${MAX_FILES} files. Use the CLI for larger repositories.`);
  if (files.reduce((sum, f) => sum + f.size, 0) > MAX_TOTAL_BYTES) {
    return bad("Upload is over 4 MB. Narrow the selection, or use the CLI for larger repositories.", 413);
  }

  const accepted: { path: string; data: Buffer }[] = [];
  for (const [i, file] of files.entries()) {
    const label = paths[i].replace(/\\/g, "/").replace(/^\/+/, "").slice(0, 300);
    if (isScannable(label)) accepted.push({ path: label, data: Buffer.from(await file.arrayBuffer()) });
  }

  return Response.json(scanUploaded(accepted));
}
