import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import { emptyState, type MonitorState } from "./types";

const KEY = "quantumguard:monitor:v1";

type Backend = {
  read: () => Promise<string | null>;
  write: (value: string) => Promise<void>;
};

/** Upstash Redis over its REST API. Works with the Vercel Marketplace integration (KV_* or UPSTASH_* names). */
function redisBackend(url: string, token: string): Backend {
  const call = async (command: string[]) => {
    const res = await fetch(url, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify(command),
      cache: "no-store",
    });
    if (!res.ok) throw new Error(`Redis request failed (${res.status})`);
    return ((await res.json()) as { result: string | null }).result;
  };
  return {
    read: () => call(["GET", KEY]),
    write: async (value) => {
      await call(["SET", KEY, value]);
    },
  };
}

function fileBackend(file: string): Backend {
  return {
    read: async () => {
      try {
        return await readFile(file, "utf8");
      } catch {
        return null;
      }
    },
    write: async (value) => {
      await mkdir(path.dirname(file), { recursive: true });
      const tmp = `${file}.${process.pid}.tmp`;
      await writeFile(tmp, value, "utf8");
      await rename(tmp, file);
    },
  };
}

function backend(): Backend {
  const url = process.env.UPSTASH_REDIS_REST_URL ?? process.env.KV_REST_API_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN ?? process.env.KV_REST_API_TOKEN;
  if (url && token) return redisBackend(url, token);

  if (process.env.VERCEL) {
    throw new Error("Monitoring on Vercel needs an Upstash Redis store (UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN).");
  }
  return fileBackend(process.env.MONITOR_DATA_FILE ?? path.join(process.cwd(), ".data", "monitor.json"));
}

export async function loadState(): Promise<MonitorState> {
  const raw = await backend().read();
  if (!raw) return emptyState();
  try {
    return { ...emptyState(), ...(JSON.parse(raw) as Partial<MonitorState>) };
  } catch {
    return emptyState();
  }
}

export async function saveState(state: MonitorState): Promise<void> {
  await backend().write(JSON.stringify(state));
}
