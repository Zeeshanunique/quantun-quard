import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { scanConfig } from "../config-scan";
import { planFileFix, planFixes, type FileFix, type SkippedFix } from "./fixes";

const sample = (name: string) => readFileSync(new URL(`../../../samples/${name}`, import.meta.url), "utf8");

function fixed(path: string, content: string): FileFix {
  const result = planFileFix(path, content);
  assert.ok(result && !("reason" in result), `expected a fix for ${path}, got ${JSON.stringify(result)}`);
  return result;
}

const NGINX = `server {
    listen 443 ssl;
    ssl_certificate /etc/ssl/site.crt;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ecdh_curve prime256v1:secp384r1;
}
`;

describe("planFileFix", () => {
  it("fixes nginx protocols and groups, and nothing else", () => {
    const fix = fixed("conf/nginx.conf", NGINX);
    assert.equal(
      fix.content,
      NGINX.replace("TLSv1 TLSv1.1 TLSv1.2", "TLSv1.2 TLSv1.3").replace("prime256v1:secp384r1", "X25519MLKEM768:X25519:secp384r1"),
    );
    assert.deepEqual(fix.changes.map((c) => c.line), [4, 5]);
  });

  it("recognizes an nginx server by content when the filename does not say so", () => {
    for (const path of ["conf.d/default.conf", "nginx/default.conf", "sites-available/site.conf"]) {
      assert.equal(fixed(path, NGINX).kind, "nginx", path);
    }
    // HAProxy also has `listen`, but its blocks have no braces.
    assert.equal(fixed("site.cfg", `frontend https\n    bind :443 ssl crt /etc/haproxy/site.pem\n`).kind, "haproxy");
  });

  it("fixes Apache protocols and groups", () => {
    const fix = fixed(
      "conf/ssl.conf",
      `<VirtualHost *:443>\n    SSLCertificateFile /etc/ssl/site.crt\n    SSLProtocol -all +TLSv1 +TLSv1.1 +TLSv1.2\n    SSLOpenSSLConfCmd Curves prime256v1\n</VirtualHost>\n`,
    );
    assert.match(fix.content, /^ {4}SSLProtocol -all \+TLSv1\.2 \+TLSv1\.3$/m);
    assert.match(fix.content, /^ {4}SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp384r1$/m);
  });

  it("fixes HAProxy min version and curves", () => {
    const fix = fixed(
      "haproxy.cfg",
      `global\n    ssl-default-bind-options ssl-min-ver TLSv1.0 no-tlsv13\n    ssl-default-bind-curves prime256v1:secp384r1\n`,
    );
    assert.match(fix.content, /^ {4}ssl-default-bind-options ssl-min-ver TLSv1\.2$/m);
    assert.match(fix.content, /^ {4}ssl-default-bind-curves X25519MLKEM768:X25519:P-384$/m);
  });

  it("adds missing groups after the certificate line, keeping indentation", () => {
    const fix = fixed("nginx.conf", `server {\n    ssl_certificate /etc/ssl/site.crt;\n    ssl_protocols TLSv1.3;\n}\n`);
    assert.equal(
      fix.content,
      `server {\n    ssl_certificate /etc/ssl/site.crt;\n    ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;\n    ssl_protocols TLSv1.3;\n}\n`,
    );
  });

  it("adds curves to the HAProxy bind line when none are set", () => {
    const fix = fixed("haproxy.cfg", `frontend https\n    bind :443 ssl crt /etc/haproxy/site.pem\n`);
    assert.match(fix.content, /bind :443 ssl crt \/etc\/haproxy\/site\.pem curves X25519MLKEM768:X25519:P-384/);
  });

  it("keeps a trailing comment on an edited line", () => {
    const fix = fixed("nginx.conf", NGINX.replace("TLSv1.2;\n    ssl_ecdh", "TLSv1.2; # keep me\n    ssl_ecdh"));
    assert.match(fix.content, /ssl_protocols TLSv1\.2 TLSv1\.3; # keep me/);
  });

  it("preserves CRLF line endings", () => {
    const fix = fixed("nginx.conf", NGINX.replace(/\n/g, "\r\n"));
    assert.equal(fix.content.split("\r\n").length, NGINX.split("\n").length);
    assert.ok(!/[^\r]\n/.test(fix.content), "found a bare LF");
  });

  it("is idempotent: a patched file needs no further fixes", () => {
    for (const [path, content] of [
      ["nginx.conf", NGINX],
      ["nginx.conf", sample("nginx-bad.conf")],
      ["ssl.conf", sample("ssl-apache.conf")],
      ["haproxy.cfg", sample("haproxy.cfg")],
    ] as const) {
      const first = fixed(path, content);
      assert.equal(planFileFix(path, first.content), null, `${path} still has fixable findings after patching`);
    }
  });

  it("removes every finding it targeted and adds none", () => {
    for (const [path, content] of [
      ["nginx-bad.conf", sample("nginx-bad.conf")],
      ["ssl-apache.conf", sample("ssl-apache.conf")],
      ["haproxy.cfg", sample("haproxy.cfg")],
    ] as const) {
      const fix = fixed(path, content);
      const key = (f: { ruleId: string; title: string }) => `${f.ruleId}|${f.title}`;
      const before = scanConfig(content, fix.kind);
      const after = scanConfig(fix.content, fix.kind);
      const targeted = new Set(before.filter((f) => f.autofix?.length).map(key));
      assert.ok(after.every((f) => !targeted.has(key(f))), `${path}: a targeted finding is still reported`);
      const beforeKeys = new Set(before.map(key));
      assert.ok(after.every((f) => beforeKeys.has(key(f))), `${path}: the patch introduced a finding`);
    }
  });

  it("leaves unfixable and already-good configs alone", () => {
    assert.equal(planFileFix("sshd_config", sample("sshd_config")), null);
    assert.equal(planFileFix("main.tf", sample("main.tf")), null);
    assert.equal(planFileFix("nginx.conf", sample("nginx-good.conf")), null);
  });

  it("never edits files in sample folders", () => {
    for (const dir of ["samples", "sample", "docs/Samples", "deploy/samples/nginx"]) {
      assert.equal(planFileFix(`${dir}/nginx.conf`, NGINX), null, dir);
    }
    // A file merely named like a sample is still fixed.
    assert.ok(planFileFix("conf/samples.nginx.conf", NGINX));
  });

  it("never edits test, example or third-party copies", () => {
    for (const dir of ["test", "tests", "examples", "third_party", "testdata"]) {
      assert.equal(planFileFix(`${dir}/nginx.conf`, NGINX), null, dir);
    }
  });
});

describe("planFixes", () => {
  it("plans each fixable file and skips files that are not valid UTF-8", () => {
    const latin1 = Buffer.concat([Buffer.from(NGINX.replace("server {", "# caf")), Buffer.from([0xe9]), Buffer.from("\nserver {")]);
    const plan = planFixes([
      { path: "a/nginx.conf", data: Buffer.from(NGINX) },
      { path: "sshd_config", data: Buffer.from(sample("sshd_config")) },
      { path: "b/nginx.conf", data: latin1 },
    ]);
    assert.deepEqual(plan.fixes.map((f) => f.path), ["a/nginx.conf"]);
    assert.deepEqual(plan.skipped.map((s: SkippedFix) => s.path), ["b/nginx.conf"]);
    assert.match(plan.skipped[0].reason, /UTF-8/);
  });
});

describe("comments and insert-only changes", () => {
  it("keeps the spacing before a trailing comment and reports the comment for review", () => {
    const conf = "server {\n    ssl_certificate /x.pem;\n    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;  # legacy clients\n    ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;\n}\n";
    const fix = planFileFix("deploy/nginx.conf", conf);
    assert.ok(fix && !("reason" in fix));
    assert.equal(fix.content.split("\n")[2], "    ssl_protocols TLSv1.2 TLSv1.3;  # legacy clients");
    assert.equal(fix.changes[0].comment, "# legacy clients");
    assert.equal(fix.changes[0].lineChanged, true);
  });

  it("marks a line that only gets an insertion after it as unchanged", () => {
    const conf = "<VirtualHost *:443>\n    SSLCertificateFile /etc/ssl/t.pem\n    SSLProtocol -all +TLSv1.2 +TLSv1.3\n</VirtualHost>\n";
    const fix = planFileFix("deploy/apache-ssl.conf", conf);
    assert.ok(fix && !("reason" in fix));
    const change = fix.changes.find((c) => c.line === 2)!;
    assert.equal(change.lineChanged, false);
    assert.deepEqual(change.inserted, ["SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp384r1"]);
    assert.equal(change.comment, undefined);
  });
});
