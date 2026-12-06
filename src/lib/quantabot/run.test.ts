import assert from "node:assert/strict";
import { createVerify, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, beforeEach, describe, it } from "node:test";
import { gzipSync } from "node:zlib";
import { GithubError } from "../github";
import { runQuantabot } from "./run";

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const keyFile = join(mkdtempSync(join(tmpdir(), "quantabot-")), "app.pem");
writeFileSync(keyFile, privateKey.export({ type: "pkcs8", format: "pem" }));
process.env.QUANTABOT_APP_ID = "12345";
process.env.QUANTABOT_PRIVATE_KEY_FILE = keyFile;
delete process.env.GITHUB_TOKEN;

const BAD_NGINX = `server {
    listen 443 ssl;
    ssl_certificate /etc/ssl/site.crt;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ecdh_curve prime256v1:secp384r1;
}
`;
const GOOD_NGINX = `server {
    listen 443 ssl;
    ssl_certificate /etc/ssl/site.crt;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;
}
`;
const SSHD = "Protocol 2\nKexAlgorithms curve25519-sha256\n";

/** A minimal gzipped tar, shaped like GitHub's: everything under one top-level folder. */
function tarball(files: Record<string, string>): Buffer {
  const blocks: Buffer[] = [];
  for (const [path, content] of Object.entries(files)) {
    const data = Buffer.from(content);
    const header = Buffer.alloc(512);
    header.write(`o-r-abc/${path}`, 0, 100);
    header.write("0000644\0", 100);
    header.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124);
    header.write("0", 156);
    header.write("ustar\0", 257);
    blocks.push(header, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}

type Call = { method: string; path: string; query: string; body: Record<string, unknown> | null; auth: string };
type Scenario = {
  installed: boolean;
  files: Record<string, string>;
  botBranch: { sha: string; login: string | null } | null;
  openPr: boolean;
};

let calls: Call[] = [];
let scenario: Scenario;
const realFetch = globalThis.fetch;

const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });

globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
  const url = new URL(String(input));
  const method = init?.method ?? "GET";
  const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : null;
  const auth = String((init?.headers as Record<string, string> | undefined)?.Authorization ?? "");
  calls.push({ method, path: url.pathname, query: url.search, body, auth });

  const route = `${method} ${url.pathname}`;
  if (route === "GET /app") return json({ slug: "quantabot" });
  if (route === "GET /repos/o/r/installation") return scenario.installed ? json({ id: 7 }) : json({ message: "Not Found" }, 404);
  if (route === "POST /app/installations/7/access_tokens") return json({ token: "ghs_installation" }, 201);
  if (route === "GET /repos/o/r") return json({ default_branch: "main" });
  if (route === "GET /repos/o/r/git/ref/heads/main") return json({ object: { sha: "basesha" } });
  if (route === "GET /repos/o/r/git/commits/basesha") return json({ tree: { sha: "basetree" } });
  if (route === "GET /repos/o/r/tarball/basesha") return new Response(new Uint8Array(tarball(scenario.files)), { status: 200 });
  if (route === "GET /repos/o/r/git/ref/heads/quantaguard/pqc-fixes") {
    return scenario.botBranch ? json({ object: { sha: scenario.botBranch.sha } }) : json({ message: "Not Found" }, 404);
  }
  if (scenario.botBranch && route === `GET /repos/o/r/commits/${scenario.botBranch.sha}`) {
    return json({ author: scenario.botBranch.login ? { login: scenario.botBranch.login } : null });
  }
  if (route === "POST /repos/o/r/git/trees") return json({ sha: "newtree" }, 201);
  if (route === "POST /repos/o/r/git/commits") return json({ sha: "newcommit" }, 201);
  if (route === "POST /repos/o/r/git/refs") return json({ ref: "refs/heads/quantaguard/pqc-fixes" }, 201);
  if (route === "PATCH /repos/o/r/git/refs/heads/quantaguard/pqc-fixes") return json({});
  if (route === "GET /repos/o/r/pulls") return json(scenario.openPr ? [{ number: 5, html_url: "https://github.com/o/r/pull/5" }] : []);
  if (route === "PATCH /repos/o/r/pulls/5") return json({});
  if (route === "POST /repos/o/r/pulls") return json({ number: 6, html_url: "https://github.com/o/r/pull/6" }, 201);
  if (route === "POST /repos/o/r/issues/6/labels") return json([]);
  throw new Error(`Unexpected request: ${route}`);
}) as typeof fetch;

after(() => {
  globalThis.fetch = realFetch;
});

beforeEach(() => {
  calls = [];
  scenario = { installed: true, files: { "nginx/default.conf": BAD_NGINX, "sshd_config": SSHD, "README.md": "# hi\n" }, botBranch: null, openPr: false };
});

const writes = () => calls.filter((c) => c.method !== "GET" && !c.path.startsWith("/app/installations"));
const find = (method: string, path: string) => calls.find((c) => c.method === method && c.path === path);

describe("runQuantabot", () => {
  it("opens a pull request with one commit on its own branch", async () => {
    const result = await runQuantabot("https://github.com/o/r");
    assert.deepEqual(result, { status: "opened", pullRequest: "https://github.com/o/r/pull/6", changes: 2, files: 1, skipped: 0 });

    const tree = find("POST", "/repos/o/r/git/trees")!.body as { base_tree: string; tree: { path: string; mode: string; content: string }[] };
    assert.equal(tree.base_tree, "basetree");
    assert.equal(tree.tree.length, 1);
    assert.equal(tree.tree[0].path, "nginx/default.conf");
    assert.equal(tree.tree[0].mode, "100644");
    assert.match(tree.tree[0].content, /ssl_protocols TLSv1\.2 TLSv1\.3;/);
    assert.match(tree.tree[0].content, /ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;/);

    assert.deepEqual((find("POST", "/repos/o/r/git/commits")!.body as { parents: string[] }).parents, ["basesha"]);
    assert.deepEqual(find("POST", "/repos/o/r/git/refs")!.body, { ref: "refs/heads/quantaguard/pqc-fixes", sha: "newcommit" });

    const pr = find("POST", "/repos/o/r/pulls")!.body as { head: string; base: string; title: string; body: string };
    assert.equal(pr.head, "quantaguard/pqc-fixes");
    assert.equal(pr.base, "main");
    assert.match(pr.body, /Before merging/);
    assert.match(pr.body, /sshd_config/, "unfixable findings are listed for a person");
    assert.deepEqual(find("POST", "/repos/o/r/issues/6/labels")!.body, { labels: ["quantaguard"] });
  });

  it("only ever writes to its own branch and the pull request", async () => {
    await runQuantabot("o/r");
    for (const c of writes()) {
      const ok =
        c.path.endsWith("/git/trees") || c.path.endsWith("/git/commits") || c.path.endsWith("/git/refs") || c.path.endsWith("/pulls") || c.path.endsWith("/labels");
      assert.ok(ok, `unexpected write: ${c.method} ${c.path}`);
    }
    assert.equal((find("POST", "/repos/o/r/git/refs")!.body as { ref: string }).ref, "refs/heads/quantaguard/pqc-fixes");
  });

  it("mints a token for one repository with minimal permissions, and uses it for repo calls", async () => {
    await runQuantabot("o/r");
    assert.deepEqual(find("POST", "/app/installations/7/access_tokens")!.body, {
      repositories: ["r"],
      permissions: { contents: "write", pull_requests: "write", metadata: "read" },
    });
    for (const c of calls.filter((c) => c.path.startsWith("/repos/o/r/") && c.path !== "/repos/o/r/installation")) {
      assert.equal(c.auth, "Bearer ghs_installation", `${c.method} ${c.path}`);
    }
  });

  it("signs the app JWT with the app key", async () => {
    await runQuantabot("o/r");
    const jwt = find("POST", "/app/installations/7/access_tokens")!.auth.replace("Bearer ", "");
    const [header, payload, signature] = jwt.split(".");
    assert.equal(JSON.parse(Buffer.from(header, "base64url").toString()).alg, "RS256");
    const claims = JSON.parse(Buffer.from(payload, "base64url").toString()) as { iss: string; iat: number; exp: number };
    assert.equal(claims.iss, "12345");
    assert.ok(claims.exp - claims.iat <= 600, "GitHub rejects JWTs valid for more than 10 minutes");
    assert.ok(createVerify("RSA-SHA256").update(`${header}.${payload}`).verify(publicKey, Buffer.from(signature, "base64url")));
  });

  it("force-updates its own branch and the open pull request", async () => {
    scenario.botBranch = { sha: "oldbot", login: "quantabot[bot]" };
    scenario.openPr = true;
    const result = await runQuantabot("o/r");
    assert.equal(result.status, "updated");
    assert.deepEqual(find("PATCH", "/repos/o/r/git/refs/heads/quantaguard/pqc-fixes")!.body, { sha: "newcommit", force: true });
    assert.ok(find("PATCH", "/repos/o/r/pulls/5"));
    assert.ok(!find("POST", "/repos/o/r/pulls"));
  });

  it("refuses to overwrite a bot branch that someone else committed to", async () => {
    scenario.botBranch = { sha: "theirs", login: "alice" };
    await assert.rejects(runQuantabot("o/r"), (e: unknown) => e instanceof GithubError && e.status === 409 && /alice/.test(e.message));
    assert.deepEqual(writes(), []);
  });

  it("does nothing when the app is not installed", async () => {
    scenario.installed = false;
    await assert.rejects(runQuantabot("o/r"), (e: unknown) => e instanceof GithubError && e.status === 409 && /not installed/.test(e.message));
    assert.deepEqual(writes(), []);
  });

  it("opens no pull request when there is nothing to fix", async () => {
    scenario.files = { "nginx/default.conf": GOOD_NGINX, "test/nginx.conf": BAD_NGINX, "sshd_config": SSHD };
    const result = await runQuantabot("o/r");
    assert.equal(result.status, "nothing-to-fix");
    assert.deepEqual(writes(), []);
  });
});
