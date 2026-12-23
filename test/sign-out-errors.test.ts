// What a sign-out returns: an error when Supabase did not say that a session is over, whatever the
// status, and none when all of them are.
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { NextRequest, NextResponse } from "next/server.js";
import { createSessionClient } from "../src/client.ts";
import { createRouteClient, updateSession } from "../src/next.ts";
import {
  COOKIE_NAME,
  decodeCookie,
  fakeSupabase,
  forwarded,
  json,
  makeKey,
  memoryStore,
  sessionCookie,
  sessionsAtSupabase,
  signToken,
  SUPABASE_URL,
  testConfig,
} from "./helpers.ts";

const saved = { ...process.env };
beforeEach(() => {
  process.env.SUPABASE_URL = SUPABASE_URL;
  process.env.SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
});
afterEach(() => {
  process.env = { ...saved };
});

/** Signs out from a browser that sends those cookies. */
async function signOut(cookies: { name: string; value: string }[], scope?: "local") {
  const cookie = cookies.map(({ name, value }) => `${name}=${value}`).join("; ");
  const request = new NextRequest("https://moilolon.com/logout", { headers: { cookie } });
  return createRouteClient(request, NextResponse.json(null)).auth.signOut(scope && { scope });
}

describe("a sign-out whose renewal is refused", () => {
  // [status, body, whether the session is over]
  const answers: [number, Record<string, unknown>, boolean][] = [
    [400, { code: "refresh_token_not_found", message: "Invalid Refresh Token: Refresh Token Not Found" }, true],
    [400, { code: "refresh_token_already_used", message: "Invalid Refresh Token: Already Used" }, true],
    [400, { code: "session_expired", message: "Invalid Refresh Token: Session Expired" }, true],
    [403, { code: "session_not_found", message: "Session from session_id claim in JWT does not exist" }, true],
    [403, { code: "user_not_found", message: "User from sub claim in JWT does not exist" }, true],
    [400, { code: "user_banned", message: "Invalid Refresh Token: User Banned" }, false],
    // A `custom_access_token_hook` that refuses the token of somebody taken off the list.
    [403, { code: "unknown", message: "This account may not sign in" }, false],
    // Not of Supabase Auth: a gateway, or a wrong URL.
    [400, { message: "Bad Request" }, false],
    [401, { message: "Invalid API key" }, false],
    [403, { message: "Forbidden" }, false],
    [404, { message: "no Route matched with those values" }, false],
  ];
  for (const [status, body, over] of answers) {
    for (const beside of [false, true]) {
      const what = `${status} ${body.code ?? "without a code"}${beside ? ", beside a session that is revoked" : ""}`;
      it(`${over ? "says nothing" : "says so"}: ${what}`, async (t) => {
        const supabase = await sessionsAtSupabase();
        const refused = await supabase.issue("a", "expired");
        const other = await supabase.issue("b", "live", { user: "somebody else" });
        supabase.start([refused, other]);
        t.mock.method(globalThis, "fetch", async (...args: Parameters<typeof fetch>) =>
          String(args[0]).includes("/auth/v1/token") ? json(status, body) : supabase.fetch(...args));
        const { error } = await signOut([...refused.cookies, ...(beside ? other.cookies : [])]);
        assert.equal(error?.status, over ? undefined : status);
        assert.deepEqual(supabase.revoked, beside ? ["b"] : []);
      });
    }
  }

  it("says so when a client signs out, gets another session of the same person and cannot end it", async () => {
    const key = await makeKey();
    const [first, second] = [await signToken(key, { session_id: "a" }), await signToken(key, { session_id: "b" })];
    const supabase = fakeSupabase({
      token: () => json(200, decodeCookie(sessionCookie(second).value)),
      logout: (token) => (token === first ? new Response(null, { status: 204 }) : json(429, {})),
    });
    const { store } = memoryStore([sessionCookie(first)]);
    const { client } = createSessionClient(testConfig(), store, { fetch: supabase.fetch });
    assert.equal((await client.auth.signOut()).error, null);
    await client.auth.refreshSession({ refresh_token: "refresh-token-b" });
    assert.equal((await client.auth.signOut()).error?.status, 429);
  });

  it("says nothing when proxy.ts was refused the renewal: there is no session left to find", async (t) => {
    // The README says so. supabase-js takes any refusal for the end of the session.
    const supabase = await sessionsAtSupabase();
    const session = await supabase.issue("a", "expired");
    const url = "https://moilolon.com/logout";
    for (const status of [401, 403, 404]) {
      supabase.start([session]);
      t.mock.method(globalThis, "fetch", async () => json(status, { message: "Refused" }));
      const cookie = session.cookies.map(({ name, value }) => `${name}=${value}`).join("; ");
      const request = forwarded(url, await updateSession(new NextRequest(url, { headers: { cookie } })));
      const fetch = t.mock.method(globalThis, "fetch", supabase.fetch);
      assert.equal((await createRouteClient(request, NextResponse.json(null)).auth.signOut()).error, null);
      assert.equal(fetch.mock.callCount(), 0);
      assert.deepEqual([...supabase.valid.keys()], ["a"]);
    }
  });

  it("says nothing when it is the sign-out that is refused: supabase-js takes it for done", async (t) => {
    // The README says so: with a publishable key that is refused, nothing is revoked.
    const supabase = await sessionsAtSupabase();
    const session = await supabase.issue("a", "live");
    for (const status of [401, 403, 404]) {
      supabase.start([session]);
      t.mock.method(globalThis, "fetch", async () => json(status, { message: "Invalid API key" }));
      assert.equal((await signOut(session.cookies)).error, null);
      assert.deepEqual([...supabase.valid.keys()], ["a"]);
    }
  });
});

describe("a sign-out from two live sessions, when Supabase fails for one", () => {
  type Claims = Record<string, unknown>;
  // [what, the scope, the claims of the one that ends, those of the other, whether that is over]
  const cases: [string, "local" | undefined, Claims, Claims, boolean][] = [
    ["of one person, everywhere", undefined, { sub: "p", session_id: "a" }, { sub: "p", session_id: "b" }, true],
    ["of one person, here only", "local", { sub: "p", session_id: "a" }, { sub: "p", session_id: "b" }, false],
    ["of two people, everywhere", undefined, { sub: "p", session_id: "a" }, { sub: "q", session_id: "b" }, false],
    ["the same one, here only", "local", { sub: "p", session_id: "a" }, { sub: "p", session_id: "a" }, true],
    ["whose tokens do not say which", "local", { session_id: undefined }, { session_id: undefined }, false],
    ["whose tokens do not say whose", undefined, { sub: undefined }, { sub: undefined }, false],
  ];
  for (const [what, scope, ended, failed, over] of cases) {
    for (const status of [429, 500, 0]) {
      for (const order of ["first", "last"]) {
        it(`${over ? "says nothing" : "says so"}: ${what}, ${status || "network error"}, the ${order}`, async (t) => {
          const key = await makeKey();
          const good = await signToken(key, { ...ended, jti: 1 });
          const bad = await signToken(key, { ...failed, jti: 2 });
          const supabase = fakeSupabase({
            logout: async (token) => {
              if (token === good) return new Response(null, { status: 204 });
              if (status === 0) throw new TypeError("fetch failed");
              return json(status, {});
            },
          });
          t.mock.method(globalThis, "fetch", supabase.fetch);
          const cookies = (order === "first" ? [bad, good] : [good, bad]).map((token) => sessionCookie(token));
          const { error } = await signOut(cookies.map(({ value }) => ({ name: COOKIE_NAME, value })), scope);
          assert.equal(supabase.calls.length, 2);
          assert.equal(error === null, over);
          if (!over && status) assert.equal(error?.status, status);
        });
      }
    }
  }
});
