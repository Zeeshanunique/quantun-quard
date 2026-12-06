import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, beforeEach, describe, it } from "node:test";
import { POST } from "@/app/api/quantabot/fix/route";
import { SESSION_COOKIE, seal } from "./session";

const keyFile = join(mkdtempSync(join(tmpdir(), "quantabot-")), "app.pem");
writeFileSync(keyFile, generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs8", format: "pem" }));
Object.assign(process.env, {
  QUANTABOT_APP_ID: "1",
  QUANTABOT_PRIVATE_KEY_FILE: keyFile,
  QUANTABOT_CLIENT_ID: "id",
  QUANTABOT_CLIENT_SECRET: "secret",
  QUANTABOT_SESSION_SECRET: "z".repeat(40),
});

const cookie = `${SESSION_COOKIE}=${seal({ login: "octo", token: "ghu_user", exp: Date.now() + 3600_000 })}`;
const fix = (init: { cookie?: string; origin?: string; body?: unknown } = {}) =>
  POST(
    new Request("https://sec.quanta.co.in/api/quantabot/fix", {
      method: "POST",
      headers: { host: "sec.quanta.co.in", "Content-Type": "application/json", ...(init.cookie ? { cookie: init.cookie } : {}), ...(init.origin ? { origin: init.origin } : {}) },
      body: JSON.stringify(init.body ?? { repo: "o/r" }),
    }),
  );

let permissions: { push?: boolean } | null;
const calls: string[] = [];
const realFetch = globalThis.fetch;
globalThis.fetch = (async (input: string | URL | Request) => {
  const path = new URL(String(input)).pathname;
  calls.push(path);
  if (path === "/repos/o/r") return permissions ? Response.json({ permissions }) : Response.json({ message: "Not Found" }, { status: 404 });
  throw new Error(`Unexpected request: ${path}`);
}) as typeof fetch;
after(() => {
  globalThis.fetch = realFetch;
});
beforeEach(() => {
  calls.length = 0;
  permissions = { push: true };
});

describe("POST /api/quantabot/fix access control", () => {
  it("requires a signed-in user", async () => {
    assert.equal((await fix()).status, 401);
    assert.equal((await fix({ cookie: `${SESSION_COOKIE}=garbage` })).status, 401);
    assert.deepEqual(calls, [], "no GitHub call before authentication");
  });

  it("refuses requests from another origin", async () => {
    assert.equal((await fix({ cookie, origin: "https://evil.example" })).status, 403);
    assert.deepEqual(calls, []);
  });

  it("refuses a user who cannot see the repository", async () => {
    permissions = null;
    assert.equal((await fix({ cookie })).status, 404);
  });

  it("refuses a user with read-only access", async () => {
    permissions = { push: false };
    const res = await fix({ cookie });
    assert.equal(res.status, 403);
    assert.match((await res.json()).error, /write access/);
  });

  it("rejects a malformed body", async () => {
    assert.equal((await fix({ cookie, body: { nope: 1 } })).status, 400);
  });
});
