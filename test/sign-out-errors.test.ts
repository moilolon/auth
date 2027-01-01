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
  standStill,
  SUPABASE_URL,
  testConfig,
} from "./helpers.ts";

standStill();

const saved = { ...process.env };
beforeEach(() => {
  process.env.SUPABASE_URL = SUPABASE_URL;
  process.env.SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
});
afterEach(() => {
  process.env = { ...saved };
});

/** Signs out from a browser that sends those cookies. */
async function signOut(cookies: { name: string; value: string }[], scope?: "global" | "local" | "others") {
  const cookie = cookies.map(({ name, value }) => `${name}=${value}`).join("; ");
  const request = new NextRequest("https://moilolon.com/logout", { headers: { cookie } });
  return createRouteClient(request, NextResponse.json(null)).auth.signOut(scope && { scope });
}

describe("a sign-out whose renewal is refused", () => {
  // [status, body, whether the session is over]
  const answers: [number, Record<string, unknown>, boolean][] = [
    [400, { code: "refresh_token_not_found", message: "Invalid Refresh Token: Refresh Token Not Found" }, true],
    [400, { code: "refresh_token_already_used", message: "Invalid Refresh Token: Already Used" }, false],
    [400, { code: "session_expired", message: "Invalid Refresh Token: Session Expired" }, true],
    [403, { code: "session_not_found", message: "Session from session_id claim in JWT does not exist" }, true],
    [403, { code: "user_not_found", message: "User from sub claim in JWT does not exist" }, true],
    [400, { code: "user_banned", message: "Invalid Refresh Token: User Banned" }, false],
    // A refresh token Supabase will never take: a visit drops it, and the session may still be there.
    [400, { code: "validation_failed", message: "Refresh token is not valid" }, false],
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

  for (const scope of ["global", "local"] as const) {
    it(`says so, asks once and removes the cookies: 400 validation_failed (${scope})`, async (t) => {
      const supabase = await sessionsAtSupabase();
      const refused = await supabase.issue("a", "expired");
      supabase.start([refused]);
      const asked: string[] = [];
      t.mock.method(globalThis, "fetch", async (...args: Parameters<typeof fetch>) => {
        const { pathname } = new URL(String(args[0]));
        if (!pathname.endsWith("/jwks.json")) asked.push(pathname.replace("/auth/v1/", ""));
        return pathname.endsWith("/token") ? json(400, { code: "validation_failed", message: "Refresh token is not valid" }) : supabase.fetch(...args);
      });
      const cookie = refused.cookies.map(({ name, value }) => `${name}=${value}`).join("; ");
      const response = NextResponse.json(null);
      const { error } = await createRouteClient(new NextRequest("https://moilolon.com/logout", { headers: { cookie } }), response).auth.signOut({ scope });
      assert.deepEqual([error?.name, error?.status, error?.code, asked], ["AuthApiError", 400, "validation_failed", ["token"]]);
      assert.ok(response.headers.getSetCookie().some((line) => line.startsWith(`${COOKIE_NAME}=;`)));
      assert.deepEqual(supabase.revoked, []);
    });
  }

  it("says so when a client signs out, gets another session of the same person and cannot end it", async () => {
    const key = await makeKey();
    const [first, second] = [await signToken(key, { session_id: "a" }), await signToken(key, { session_id: "b" })];
    let isOver = false;
    const supabase = fakeSupabase({
      token: () => json(200, decodeCookie(sessionCookie(second).value)),
      logout: (token) => {
        if (token !== first) return json(429, {});
        // Once it is over, no call with its token ends the others of that person.
        if (isOver) return json(403, { code: "session_not_found", message: "Session from session_id claim in JWT does not exist" });
        isOver = true;
        return new Response(null, { status: 204 });
      },
    });
    const { store } = memoryStore([sessionCookie(first)]);
    const { client } = createSessionClient(testConfig(), store, { fetch: supabase.fetch });
    assert.equal((await client.auth.signOut()).error, null);
    await client.auth.refreshSession({ refresh_token: "refresh-token-b" });
    assert.equal((await client.auth.signOut()).error?.status, 429);
  });

  it("revokes the session when proxy.ts was refused the renewal for a reason that is not the session", async (t) => {
    const supabase = await sessionsAtSupabase();
    const session = await supabase.issue("a", "expired");
    const url = "https://moilolon.com/logout";
    for (const status of [401, 403, 404]) {
      supabase.start([session]);
      t.mock.method(globalThis, "fetch", async () => json(status, { message: "Refused" }));
      const cookie = session.cookies.map(({ name, value }) => `${name}=${value}`).join("; ");
      const request = forwarded(url, await updateSession(new NextRequest(url, { headers: { cookie } })));
      t.mock.method(globalThis, "fetch", supabase.fetch);
      assert.equal((await createRouteClient(request, NextResponse.json(null)).auth.signOut()).error, null);
      assert.deepEqual(supabase.revoked, ["a"]);
    }
  });

});

describe("a sign-out that is itself refused, which supabase-js takes for done", () => {
  // [status, body, whether there is an error]
  const answers: [number, Record<string, unknown>, boolean][] = [
    [401, { message: "Invalid API key" }, true],
    [403, { message: "Forbidden" }, true],
    [404, { message: "no Route matched with those values" }, true],
    [403, { code: "user_banned", message: "User is banned" }, true],
    [403, { code: "session_not_found", message: "Session from session_id claim in JWT does not exist" }, false],
    [403, { code: "user_not_found", message: "User from sub claim in JWT does not exist" }, false],
  ];
  for (const [status, body, told] of answers) {
    for (const scope of ["global", "local", "others"] as const) {
      it(`${told ? "says so" : "says nothing"}: ${status} ${body.code ?? "without a code"} (${scope})`, async (t) => {
        const supabase = await sessionsAtSupabase();
        const session = await supabase.issue("a", "live");
        t.mock.method(globalThis, "fetch", async () => json(status, body));
        const { error } = await signOut(session.cookies, scope);
        assert.deepEqual(error && [error.name, error.status, error.message], told ? ["AuthApiError", status, body.message] : null);
      });
    }
  }

  // Supabase says that it is done with a 204 and nothing else: a page of a gateway may be a 200.
  for (const scope of ["global", "local", "others"] as const) {
    it(`says so: a 200 (${scope})`, async (t) => {
      const supabase = await sessionsAtSupabase();
      const session = await supabase.issue("a", "live");
      t.mock.method(globalThis, "fetch", async () => new Response("<h1>Hello</h1>"));
      assert.match((await signOut(session.cookies, scope)).error?.message ?? "", /not one of Supabase/);
    });
  }

  // A forged cookie and a mix of chunks get this, and so does a good session whose token Supabase no
  // longer takes: it ran out on the way or by another clock, or its key was revoked. Its refresh token
  // says which. [what the renewal gets, the sign-out with its token, the error, whether it is revoked]
  const renewals: [string, () => Response | undefined, number, string | undefined, boolean][] = [
    ["is renewed and revoked", () => undefined, 204, undefined, true],
    ["is renewed, and the new token is refused as well", () => undefined, 403, "invalid JWT", false],
    ["is over", () => json(400, { code: "refresh_token_not_found", message: "Not Found" }), 204, undefined, false],
    ["had its refresh token used", () => json(400, { code: "refresh_token_already_used", message: "Already Used" }), 204, "Already Used", false],
    ["may be valid, as the renewal gets a 429", () => json(429, { code: "over_request_rate_limit", message: "Too many" }), 204, "Too many", false],
    ["may be valid, as the renewal gets a 5xx", () => json(500, { message: "Down" }), 204, "Down", false],
  ];
  for (const scope of ["global", "local", "others"] as const) {
    for (const [what, renewal, again, message, isRevoked] of renewals) {
      it(`${message ? "says so" : "says nothing"}: bad_jwt, and the session ${what} (${scope})`, async (t) => {
        const supabase = await sessionsAtSupabase();
        const session = await supabase.issue("a", "live");
        supabase.start([session]);
        let signOuts = 0;
        t.mock.method(globalThis, "fetch", async (...args: Parameters<typeof fetch>) => {
          const url = String(args[0]);
          if (url.includes("/auth/v1/logout") && (signOuts++ === 0 || again === 403)) return json(403, { code: "bad_jwt", message: "invalid JWT" });
          return (url.includes("/auth/v1/token") ? renewal() : undefined) ?? supabase.fetch(...args);
        });
        const { error } = await signOut(session.cookies, scope);
        assert.equal(error?.message, message);
        assert.deepEqual(supabase.revoked, isRevoked && scope !== "others" ? ["a"] : []);
        assert.ok(signOuts <= 2);
      });
    }
  }

  it("says so for one of two sessions, and nothing the next time, when it is not", async (t) => {
    const key = await makeKey();
    const [a, b] = [await signToken(key, { session_id: "a", sub: "a" }), await signToken(key, { session_id: "b", sub: "b" })];
    let refused = true;
    const logout = (token: string) => (refused && token === a ? json(401, { message: "No" }) : new Response(null, { status: 204 }));
    t.mock.method(globalThis, "fetch", fakeSupabase({ logout }).fetch);
    const cookie = [a, b].map((token) => `${COOKIE_NAME}=${sessionCookie(token).value}`).join("; ");
    const { auth } = createRouteClient(new NextRequest("https://moilolon.com/logout", { headers: { cookie } }), NextResponse.json(null));
    assert.equal((await auth.signOut()).error?.status, 401);
    refused = false;
    assert.equal((await auth.signOut()).error, null);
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
          const exp = Math.floor(Date.now() / 1000) + 3600; // Of one session, neither is the newest.
          const good = await signToken(key, { ...ended, exp, jti: 1 });
          const bad = await signToken(key, { ...failed, exp, jti: 2 });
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
