import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { describe, it } from "node:test";
import { targetsFor, verifySignature } from "./webhook";

const BOT = "quantumguard-bot[bot]";
const sign = (secret: string, body: string) => `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`;

describe("verifySignature", () => {
  const body = '{"zen":"hi"}';
  it("accepts GitHub's signature", () => assert.ok(verifySignature("s3cret", body, sign("s3cret", body))));
  it("rejects a wrong secret, a changed body, and a missing or malformed header", () => {
    assert.ok(!verifySignature("s3cret", body, sign("other", body)));
    assert.ok(!verifySignature("s3cret", body + " ", sign("s3cret", body)));
    assert.ok(!verifySignature("s3cret", body, null));
    assert.ok(!verifySignature("s3cret", body, "sha256=abc"));
    assert.ok(!verifySignature("s3cret", body, sign("s3cret", body).replace("sha256=", "sha1=")));
    assert.ok(!verifySignature("", body, sign("", body)));
  });
});

describe("targetsFor", () => {
  const repo = { full_name: "o/r", default_branch: "main" };
  const push = (over: object = {}) => ({
    ref: "refs/heads/main",
    repository: repo,
    sender: { login: "alice" },
    commits: [{ added: [], modified: ["deploy/nginx/default.conf"] }],
    ...over,
  });

  it("checks repositories when the App is installed or given more", () => {
    assert.deepEqual(targetsFor("installation", { action: "created", repositories: [{ full_name: "o/a" }, { full_name: "o/b" }] }, BOT), ["o/a", "o/b"]);
    assert.deepEqual(targetsFor("installation_repositories", { action: "added", repositories_added: [{ full_name: "o/c" }] }, BOT), ["o/c"]);
  });

  it("ignores uninstalls, removals and other actions", () => {
    assert.deepEqual(targetsFor("installation", { action: "deleted", repositories: [{ full_name: "o/a" }] }, BOT), []);
    assert.deepEqual(targetsFor("installation_repositories", { action: "removed", repositories_added: [{ full_name: "o/c" }] }, BOT), []);
  });

  it("caps how many repositories one event can start", () => {
    const many = Array.from({ length: 100 }, (_, i) => ({ full_name: `o/r${i}` }));
    assert.equal(targetsFor("installation", { action: "created", repositories: many }, BOT).length, 25);
  });

  it("checks a push of a web-server config to the default branch", () => {
    assert.deepEqual(targetsFor("push", push(), BOT), ["o/r"]);
    assert.deepEqual(targetsFor("push", push({ commits: [{ added: ["haproxy.cfg"] }] }), BOT), ["o/r"]);
  });

  it("ignores other branches, deletions, and pushes with no config file", () => {
    assert.deepEqual(targetsFor("push", push({ ref: "refs/heads/quantaguard/pqc-fixes" }), BOT), []);
    assert.deepEqual(targetsFor("push", push({ deleted: true }), BOT), []);
    assert.deepEqual(targetsFor("push", push({ commits: [{ modified: ["src/app.ts", "README.md"] }] }), BOT), []);
  });

  it("ignores pushes made by the bot itself, and unknown events", () => {
    assert.deepEqual(targetsFor("push", push({ sender: { login: "QuantumGuard-Bot[bot]" } }), BOT), []);
    assert.deepEqual(targetsFor("issues", { action: "opened" }, BOT), []);
  });
});
