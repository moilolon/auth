// What `updateSession` tells the page when Supabase does not answer in time. That the page then
// makes no call needs Next.js's request, so `next-build.test.ts` proves it.
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { NextRequest, NextResponse } from "next/server.js";
import { AUTH_TIMEOUT_MS, createSessionClient } from "../src/client.ts";
import { readConfig } from "../src/config.ts";
import { createRouteClient, SKIP_RENEWAL_HEADER, UNREACHABLE_HEADER, updateSession } from "../src/next.ts";
import { readSession } from "../src/session.ts";
import { COOKIE_NAME, fakeSupabase, forgetKeys, giveKeys, hang, json, makeKey, memoryStore, sessionCookie, signToken, standStill, SUPABASE_URL, timed, type FakeSupabaseOptions, type TestKey } from "./helpers.ts";

standStill();

const saved = { ...process.env };
beforeEach(() => {
  process.env.SUPABASE_URL = SUPABASE_URL;
  process.env.SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
});
afterEach(() => {
  process.env = { ...saved };
});

// What Supabase answers. `fresh` is a token to renew with, signed beforehand.
type Options = (key: TestKey, fresh: string) => FakeSupabaseOptions;

// `lifetime` is the seconds the access token has left; `null` sends no session.
async function proxy(lifetime: number | null, options: Options, path = "/p/panel") {
  const key = await makeKey();
  const headers: Record<string, string> = { [UNREACHABLE_HEADER]: "forged", [SKIP_RENEWAL_HEADER]: "forged" };
  if (lifetime !== null) {
    const exp = Math.floor(Date.now() / 1000) + lifetime;
    const cookie = sessionCookie(await signToken(key, { user_role: "owner", exp }), { expires_at: exp });
    headers.cookie = `${cookie.name}=${cookie.value}`;
  }
  const supabase = fakeSupabase(options(key, await signToken(key, { user_role: "owner" })));
  const request = new NextRequest(`https://dashboard.moilolon.com${path}`, { headers });
  const { value: response, took } = await timed(() => updateSession(request, { fetch: supabase.fetch }));
  const overridden = (response.headers.get("x-middleware-override-headers") ?? "").split(",");
  const told = response.headers.get(`x-middleware-request-${UNREACHABLE_HEADER}`);
  // Next.js drops from the request every header that is not listed here.
  assert.equal(overridden.includes(UNREACHABLE_HEADER), told !== null);
  const skip = response.headers.get(`x-middleware-request-${SKIP_RENEWAL_HEADER}`);
  assert.equal(overridden.includes(SKIP_RENEWAL_HEADER), skip !== null);
  assert.ok(overridden.includes("x-moilolon-next"));
  return { key, response, told, skip, took, calls: supabase.calls.length, supabase, cookie: headers.cookie };
}

const renewed = (fresh: string) => () =>
  json(200, {
    access_token: fresh,
    refresh_token: "refresh-token-2",
    token_type: "bearer",
    expires_in: 3600,
    expires_at: Math.floor(Date.now() / 1000) + 3600,
    user: { id: "11111111-1111-4111-8111-111111111111" },
  });

describe("updateSession tells the page that Supabase did not answer in time", () => {
  // With a token that has not run out, the keys are asked for again once the refresh has hung, with a time of their own.
  const told: [string, number, number, number, Options][] = [
    ["the keys hang", 3600, 1, 1, () => ({ jwks: hang })],
    ["the refresh of an expired token hangs", -60, 2, 1, (key) => ({ keys: [key], token: hang })],
    ["the refresh and the keys both hang", 60, 3, 2, () => ({ jwks: hang, token: hang })],
  ];
  for (const [name, lifetime, calls, limits, options] of told) {
    it(`when ${name}: the header, after ${calls} call(s), and no cookie`, async () => {
      const result = await proxy(lifetime, options);
      assert.equal(result.told, "1");
      assert.equal(result.took, limits * AUTH_TIMEOUT_MS);
      assert.equal(result.skip, null);
      assert.equal(result.calls, calls);
      assert.deepEqual(result.response.headers.getSetCookie(), []);
    });
  }

  it("keeps the renewed cookie when the refresh answers and the keys hang", async () => {
    const { response, told, took } = await proxy(-60, (_key, fresh) => ({ jwks: hang, token: renewed(fresh) }));
    assert.equal(took, AUTH_TIMEOUT_MS);
    assert.equal(told, "1");
    assert.ok(response.headers.getSetCookie().some((line) => line.startsWith(`${COOKIE_NAME}=base64-`)));
    assert.match(response.headers.get("cache-control") ?? "", /no-store/);
    assert.ok(response.headers.get("x-middleware-request-cookie")?.includes(COOKIE_NAME));
  });

  const silent: [string, number | null, Options, string?][] = [
    ["the token is verified", 3600, (key) => ({ keys: [key] })],
    ["the refresh of a token still valid gets a 503", 60, (key) => ({ keys: [key], token: () => json(503, {}) })],
    ["there is no session", null, () => ({})],
    ["the refresh gets a 429", -60, () => ({ token: () => json(429, {}) })],
    ["the refresh gets a 503", -60, () => ({ token: () => json(503, {}) })],
    ["Supabase calls the token invalid", -60, () => ({ token: () => json(400, { code: "refresh_token_not_found" }) })],
    ["the path is a file", 3600, () => ({}), "/nav.js"],
  ];
  for (const [name, lifetime, options, path] of silent) {
    it(`says nothing, and removes the forged headers, when ${name}`, async () => {
      const { told, skip, took } = await proxy(lifetime, options, path);
      assert.equal(took, 0);
      assert.equal(told, null);
      assert.equal(skip, null);
    });
  }

  it("says only not to renew when the refresh hangs and the token is still valid", async () => {
    const { told, skip, took, calls, response } = await proxy(60, (key) => ({ keys: [key], token: hang }));
    assert.equal(told, null);
    assert.equal(skip, "1");
    assert.equal(took, AUTH_TIMEOUT_MS);
    assert.equal(calls, 2);
    assert.deepEqual(response.headers.getSetCookie(), []);
    // The page gets the cookie it came with.
    assert.equal(response.headers.get("x-middleware-request-cookie")?.includes(COOKIE_NAME), true);
  });

  it("asks for the keys together with the renewal, not after it", async () => {
    const asked: string[] = [];
    let answerRenewal = () => {};
    const { told, skip, took } = await proxy(-60, (key, fresh) => ({
      token: () => {
        asked.push("renewal");
        return new Promise((resolve) => (answerRenewal = () => resolve(renewed(fresh)())));
      },
      jwks: () => {
        asked.push("keys");
        // The renewal is answered only once the keys have been asked for.
        queueMicrotask(() => answerRenewal());
        return json(200, { keys: [key.jwk] });
      },
    }));
    assert.deepEqual(asked.sort(), ["keys", "renewal"]);
    assert.equal(took, 0);
    assert.equal(told, null);
    assert.equal(skip, null);
  });

  // The client of a route, after `proxy.ts` found that Supabase does not answer.
  const signOuts: [string, number, Options, string[]][] = [
    ["only the renewal hangs", 60, (key) => ({ keys: [key], token: hang }), ["/auth/v1/logout"]],
    ["everything hangs and the token is about to expire", 60, () => ({ jwks: hang, token: hang }), ["/auth/v1/logout"]],
    ["everything hangs and the token is valid", 3600, () => ({ jwks: hang }), ["/auth/v1/logout"]],
  ];
  for (const [name, lifetime, options, expected] of signOuts) {
    it(`a sign-out tries no renewal when ${name}`, async (t) => {
      const { response, told, skip, cookie = "" } = await proxy(lifetime, options);
      const headers: Record<string, string> = { cookie };
      if (told) headers[UNREACHABLE_HEADER] = told;
      if (skip) headers[SKIP_RENEWAL_HEADER] = skip;
      assert.deepEqual(response.headers.getSetCookie(), []);
      const supabase = fakeSupabase({ token: hang, logout: () => json(500, {}) });
      t.mock.method(globalThis, "fetch", supabase.fetch);
      const answer = NextResponse.json(null);
      const route = createRouteClient(new NextRequest("https://moilolon.com/logout", { headers }), answer);
      assert.equal((await timed(() => route.auth.signOut())).took, 0);
      assert.deepEqual(supabase.calls.map(({ url }) => new URL(url).pathname), expected);
      assert.ok(answer.headers.getSetCookie().some((line) => line.startsWith(`${COOKIE_NAME}=;`)));
    });
  }

  it("a sign-out reads the expiry of a cookie in chunks too", async (t) => {
    const exp = Math.floor(Date.now() / 1000) + 60;
    const { name, value } = sessionCookie(await signToken(await makeKey(), { exp }), { expires_at: exp });
    const cookie = `${name}.0=${value.slice(0, 300)}; ${name}.1=${value.slice(300)}`;
    const supabase = fakeSupabase({ token: hang, logout: () => new Response(null, { status: 204 }) });
    t.mock.method(globalThis, "fetch", supabase.fetch);
    const request = new NextRequest("https://moilolon.com/logout", { headers: { cookie, [UNREACHABLE_HEADER]: "1" } });
    assert.equal((await timed(() => createRouteClient(request, NextResponse.json(null)).auth.signOut())).took, 0);
    assert.deepEqual(supabase.calls.map(({ url }) => new URL(url).pathname), ["/auth/v1/logout"]);
  });

  it("a sign-out with an expired token revokes it when Supabase answers again after the proxy", async (t) => {
    await forgetKeys(); // It asks for none, not even then.
    const { key, told, skip, cookie = "" } = await proxy(-60, () => ({ jwks: hang, token: hang }));
    assert.equal(told, "1");
    assert.equal(skip, null);
    const fresh = await signToken(key, { user_role: "owner" });
    const supabase = fakeSupabase({ token: renewed(fresh), logout: () => new Response(null, { status: 204 }) });
    let revoked: string | null = null;
    t.mock.method(globalThis, "fetch", (async (input, init) => {
      if (String(input).includes("/logout")) revoked = new Headers(init?.headers).get("authorization");
      return supabase.fetch(input, init);
    }) as typeof fetch);
    const answer = NextResponse.json(null);
    const request = new NextRequest("https://moilolon.com/logout", { headers: { cookie, [UNREACHABLE_HEADER]: "1" } });
    const { value, took } = await timed(() => createRouteClient(request, answer).auth.signOut());
    assert.equal(value.error, null);
    assert.equal(took, 0);
    assert.deepEqual(supabase.calls.map(({ url }) => new URL(url).pathname), ["/auth/v1/token", "/auth/v1/logout"]);
    assert.equal(revoked, `Bearer ${fresh}`);
    const session = answer.headers.getSetCookie().filter((line) => line.startsWith(`${COOKIE_NAME}=`));
    assert.equal(session.length, 1);
    assert.ok(session[0]?.startsWith(`${COOKIE_NAME}=;`));
  });

  const renewals: [string, boolean, string[]][] = [
    ["", true, ["/auth/v1/token"]],
    [", and asks for the signing keys at once when the process has none", false, ["/auth/v1/.well-known/jwks.json", "/auth/v1/token"]],
  ];
  for (const [more, hasTheKeys, expected] of renewals) it(`the client of a route renews when no header says otherwise${more}`, async (t) => {
    const key = await makeKey();
    await (hasTheKeys ? giveKeys(key) : forgetKeys());
    const exp = Math.floor(Date.now() / 1000) + 60;
    const { name, value } = sessionCookie(await signToken(key, { exp }), { expires_at: exp });
    const supabase = fakeSupabase({ token: () => json(429, {}) });
    t.mock.method(globalThis, "fetch", supabase.fetch);
    const request = new NextRequest("https://moilolon.com/logout", { headers: { cookie: `${name}=${value}` } });
    await createRouteClient(request, NextResponse.json(null)).auth.getSession();
    assert.deepEqual(supabase.calls.map(({ url }) => new URL(url).pathname), expected);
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
  const blips: [string, number, Options][] = [
    ["the keys", 3600, (key) => ({ jwks: once(() => json(200, { keys: [key.jwk] })) })],
    ["the refresh of an expired token", -60, (key, fresh) => ({ keys: [key], token: once(renewed(fresh)) })],
    ["the refresh of a token still valid", 60, (key, fresh) => ({ keys: [key], token: once(renewed(fresh)) })],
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
