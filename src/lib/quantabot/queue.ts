/**
 * QuantaBot runs one at a time on this server (each downloads and scans a repository), whether a person
 * pressed the button or GitHub sent a webhook. A short queue absorbs bursts such as an installation that
 * lists many repositories; beyond it, callers are told the server is busy.
 */
const MAX_PENDING = 8;
let pending = 0;
let chain: Promise<void> = Promise.resolve();

/** Queues `job`. Returns null when too many runs are already waiting. */
export function enqueue<T>(job: () => Promise<T>): Promise<T> | null {
  if (pending >= MAX_PENDING) return null;
  pending++;
  const result = chain.then(job);
  chain = result.then(
    () => undefined,
    () => undefined,
  ).then(() => {
    pending--;
  });
  return result;
}

const lastRun = new Map<string, number>();

/** Starts the cooldown for a repository. Returns the milliseconds left if it ran too recently, else 0. */
export function claim(repo: string, cooldownMs: number): number {
  const key = repo.toLowerCase();
  const wait = (lastRun.get(key) ?? 0) + cooldownMs - Date.now();
  if (wait > 0) return wait;
  if (lastRun.size > 2000) lastRun.clear();
  lastRun.set(key, Date.now());
  return 0;
}
