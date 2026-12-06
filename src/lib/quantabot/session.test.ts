import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";
import { SESSION_COOKIE, readCookie, sameOrigin, seal, sessionFrom, unseal } from "./session";

const SECRET = "x".repeat(40);
const future = () => Date.now() + 3600_000;

beforeEach(() => {
  process.env.QUANTABOT_SESSION_SECRET = SECRET;
  process.env.QUANTABOT_CLIENT_ID = "id";
  process.env.QUANTABOT_CLIENT_SECRET = "secret";
});

describe("session cookie", () => {
  it("round-trips", () => {
    const session = { login: "octo", token: "ghu_abc", exp: future() };
    assert.deepEqual(unseal(seal(session)), session);
  });

  it("does not contain the token in the clear", () => {
    const value = seal({ login: "octo", token: "ghu_supersecret", exp: future() });
    assert.ok(!Buffer.from(value, "base64url").toString("latin1").includes("ghu_supersecret"));
  });

  it("rejects a tampered cookie", () => {
    const raw = Buffer.from(seal({ login: "octo", token: "t", exp: future() }), "base64url");
    raw[raw.length - 1] ^= 1;
    assert.equal(unseal(raw.toString("base64url")), null);
  });

  it("rejects a cookie sealed with another secret", () => {
    const value = seal({ login: "octo", token: "t", exp: future() });
    process.env.QUANTABOT_SESSION_SECRET = "y".repeat(40);
    assert.equal(unseal(value), null);
  });

  it("rejects an expired session, garbage, and nothing", () => {
    assert.equal(unseal(seal({ login: "octo", token: "t", exp: Date.now() - 1 })), null);
    assert.equal(unseal("not-a-cookie"), null);
    assert.equal(unseal(undefined), null);
  });

  it("is read from the Cookie header, and only when sign-in is configured", () => {
    const value = seal({ login: "octo", token: "t", exp: future() });
    const req = new Request("https://x.test/", { headers: { cookie: `a=1; ${SESSION_COOKIE}=${value}; b=2` } });
    assert.equal(readCookie(req, SESSION_COOKIE), value);
    assert.equal(sessionFrom(req)?.login, "octo");
    process.env.QUANTABOT_SESSION_SECRET = "short";
    assert.equal(sessionFrom(req), null);
  });
});

describe("sameOrigin", () => {
  const req = (origin?: string) =>
    new Request("https://sec.quanta.co.in/api/x", { method: "POST", headers: { host: "sec.quanta.co.in", ...(origin ? { origin } : {}) } });
  it("accepts this site and requests without an Origin header", () => {
    assert.ok(sameOrigin(req("https://sec.quanta.co.in")));
    assert.ok(sameOrigin(req()));
  });
  it("refuses another site", () => {
    assert.ok(!sameOrigin(req("https://evil.example")));
    assert.ok(!sameOrigin(req("not a url")));
  });
});
