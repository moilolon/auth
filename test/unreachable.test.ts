// What `updateSession` tells the page when Supabase does not answer in time. That the page then makes no
// call needs Next.js's request, so `next-build.test.ts` proves it.
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { NextRequest } from "next/server.js";
import { createSessionClient } from "../src/client.ts";
import { readConfig } from "../src/config.ts";
import { SKIP_RENEWAL_HEADER, UNREACHABLE_HEADER, updateSession } from "../src/next.ts";
import { readSession } from "../src/session.ts";
import { COOKIE_NAME, fakeSupabase, hang, json, makeKey, memoryStore, sessionCookie, signToken, SUPABASE_URL, type FakeSupabaseOptions, type TestKey } from "./helpers.ts";

const saved = { ...process.env };
beforeEach(() => {
  process.env.SUPABASE_URL = SUPABASE_URL;
  process.env.SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
});
afterEach(() => {
  process.env = { ...saved };
});

// `lifetime` is the seconds the access token has left; `null` sends no session.
async function proxy(lifetime: number | null, options: (key: TestKey) => FakeSupabaseOptions, path = "/messages") {
  const key = await makeKey();
  const headers: Record<string, string> = { [UNREACHABLE_HEADER]: "forged", [SKIP_RENEWAL_HEADER]: "forged" };
  if (lifetime !== null) {
    const exp = Math.floor(Date.now() / 1000) + lifetime;
    const cookie = sessionCookie(await signToken(key, { user_role: "owner", exp }), { expires_at: exp });
    headers.cookie = `${cookie.name}=${cookie.value}`;
  }
  const supabase = fakeSupabase(options(key));
  const request = new NextRequest(`https://dashboard.moilolon.com${path}`, { headers });
  const response = await updateSession(request, { fetch: supabase.fetch, timeoutMs: 20 });
  const overridden = (response.headers.get("x-middleware-override-headers") ?? "").split(",");
  const told = response.headers.get(`x-middleware-request-${UNREACHABLE_HEADER}`);
  // Next.js drops from the request every header that is not listed here.
  assert.equal(overridden.includes(UNREACHABLE_HEADER), told !== null);
  const skip = response.headers.get(`x-middleware-request-${SKIP_RENEWAL_HEADER}`);
  assert.equal(overridden.includes(SKIP_RENEWAL_HEADER), skip !== null);
  assert.ok(overridden.includes("x-moilolon-next"));
  return { key, response, told, skip, calls: supabase.calls.length, supabase, cookie: headers.cookie };
}

const renewed = (key: TestKey) => async () =>
  json(200, {
    access_token: await signToken(key, { user_role: "owner" }),
    refresh_token: "refresh-token-2",
    token_type: "bearer",
    expires_in: 3600,
    expires_at: Math.floor(Date.now() / 1000) + 3600,
    user: { id: "11111111-1111-4111-8111-111111111111" },
  });

describe("updateSession tells the page that Supabase did not answer in time", () => {
  const told: [string, number, number, (key: TestKey) => FakeSupabaseOptions][] = [
    ["the keys hang", 3600, 1, () => ({ jwks: hang })],
    ["the refresh of an expired token hangs", -60, 1, (key) => ({ keys: [key], token: hang })],
    ["the refresh and the keys both hang", 60, 2, () => ({ jwks: hang, token: hang })],
  ];
  for (const [name, lifetime, calls, options] of told) {
    it(`when ${name}: the header, after ${calls} time limit(s), and no cookie`, { timeout: 5000 }, async () => {
      const result = await proxy(lifetime, options);
      assert.equal(result.told, "1");
      assert.equal(result.skip, null);
      assert.equal(result.calls, calls);
      assert.deepEqual(result.response.headers.getSetCookie(), []);
    });
  }

  it("keeps the renewed cookie when the refresh answers and the keys hang", { timeout: 5000 }, async () => {
    const { response, told } = await proxy(-60, (key) => ({ jwks: hang, token: renewed(key) }));
    assert.equal(told, "1");
    assert.ok(response.headers.getSetCookie().some((line) => line.startsWith(`${COOKIE_NAME}=base64-`)));
    assert.match(response.headers.get("cache-control") ?? "", /no-store/);
    assert.ok(response.headers.get("x-middleware-request-cookie")?.includes(COOKIE_NAME));
  });

  const silent: [string, number | null, (key: TestKey) => FakeSupabaseOptions, string?][] = [
    ["the token is verified", 3600, (key) => ({ keys: [key] })],
    ["the refresh of a token still valid gets a 503", 60, (key) => ({ keys: [key], token: () => json(503, {}) })],
    ["there is no session", null, () => ({})],
    ["the refresh gets a 429", -60, () => ({ token: () => json(429, {}) })],
    ["the refresh gets a 503", -60, () => ({ token: () => json(503, {}) })],
    ["Supabase calls the token invalid", -60, () => ({ token: () => json(400, { code: "refresh_token_not_found" }) })],
    ["the path is a file", 3600, () => ({}), "/nav.js"],
  ];
  for (const [name, lifetime, options, path] of silent) {
    it(`says nothing, and removes the forged headers, when ${name}`, { timeout: 5000 }, async () => {
      const { told, skip } = await proxy(lifetime, options, path);
      assert.equal(told, null);
      assert.equal(skip, null);
    });
  }

  it("says only not to renew when the refresh hangs and the token is still valid", { timeout: 5000 }, async () => {
    const { told, skip, calls, response } = await proxy(60, (key) => ({ keys: [key], token: hang }));
    assert.equal(told, null);
    assert.equal(skip, "1");
    assert.equal(calls, 2);
    assert.deepEqual(response.headers.getSetCookie(), []);
    // The page gets the cookie it came with.
    assert.equal(response.headers.get("x-middleware-request-cookie")?.includes(COOKIE_NAME), true);
  });

  // Fails the first call at once, then answers.
  const once = (answer: () => Response | Promise<Response>) => {
    let failed = false;
    return () => {
      if (failed) return answer();
      failed = true;
      throw new TypeError("fetch failed");
    };
  };
  const blips: [string, number, (key: TestKey) => FakeSupabaseOptions][] = [
    ["the keys", 3600, (key) => ({ jwks: once(() => json(200, { keys: [key.jwk] })) })],
    ["the refresh of an expired token", -60, (key) => ({ keys: [key], token: once(renewed(key)) })],
    ["the refresh of a token still valid", 60, (key) => ({ keys: [key], token: once(renewed(key)) })],
  ];
  for (const [name, lifetime, options] of blips) {
    it(`says nothing on an instant network error of ${name}: the page tries again and succeeds`, async () => {
      const { told, skip, response, supabase, cookie } = await proxy(lifetime, options);
      assert.equal(told, null);
      assert.equal(skip, null);
      assert.deepEqual(response.headers.getSetCookie(), []);
      const [cookieName = "", value = ""] = (cookie ?? "").split("=");
      const page = createSessionClient(readConfig(), memoryStore([{ name: cookieName, value }]).store, {
        fetch: supabase.fetch,
      });
      const refreshes = () => supabase.calls.filter(({ url }) => url.includes("grant_type=refresh_token")).length;
      const before = refreshes();
      assert.equal((await readSession(page.client))?.role, "owner");
      // The page tries the renewal that failed again.
      assert.equal(refreshes() - before, lifetime < 90 ? 1 : 0);
    });
  }
});
