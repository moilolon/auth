import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { NextRequest, NextResponse } from "next/server.js";
import { createSessionClient } from "../src/client.ts";
import { createRouteClient, updateSession } from "../src/next.ts";
import { COOKIE_NAME, decodeCookie, fakeSupabase, json, makeKey, memoryStore, nameOf, sessionCookie, signToken, standStill, SUPABASE_URL, testConfig } from "./helpers.ts";

// @supabase/ssr gives the cache headers with the first write of cookies of a client only, and this package may leave
// that one out: what it writes later has to carry them all the same.
standStill();

const saved = { ...process.env };
beforeEach(() => {
  process.env.SUPABASE_URL = SUPABASE_URL;
  process.env.SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
  delete process.env.AUTH_COOKIE_DOMAIN;
});
afterEach(() => {
  process.env = { ...saved };
});

const URL_OF = "https://moilolon.com/auth/route";
const CACHE = ["cache-control", "expires", "pragma"];
const cacheOf = (response: NextResponse) => CACHE.map((name) => response.headers.get(name));
const NONE = [null, null, null];
const sessionsIn = (response: NextResponse) => response.headers.getSetCookie().filter((line) => nameOf(line) === COOKIE_NAME && !/Max-Age=0/i.test(line));

function assertNotCacheable(response: NextResponse) {
  assert.equal(response.headers.get("cache-control"), "private, no-cache, no-store, must-revalidate, max-age=0");
  assert.equal(response.headers.get("expires"), "0");
  assert.equal(response.headers.get("pragma"), "no-cache");
}

for (const domain of [".moilolon.com", undefined]) {
  describe(`the cache headers of a response, ${domain ? `domain ${domain}` : "no cookie domain"}`, () => {
    // A browser with a session that has run out, whose renewal Supabase refuses, and a password that signs somebody in.
    async function refused() {
      if (domain) process.env.AUTH_COOKIE_DOMAIN = domain;
      const key = await makeKey();
      const exp = Math.floor(Date.now() / 1000) - 60;
      const cookie = sessionCookie(await signToken(key, { exp }), { expires_at: exp });
      const given = decodeCookie(sessionCookie(await signToken(key, { session_id: "new" }), { refresh_token: "refresh-token-new" }).value);
      const supabase = fakeSupabase({
        keys: [key],
        token: ({ grant }) => (grant === "password" ? json(200, given) : json(500, { code: "unexpected_failure", message: "x" })),
      });
      const request = () => new NextRequest(URL_OF, { headers: { cookie: `${cookie.name}=${cookie.value}` } });
      return { supabase, request };
    }
    const signIn = (client: ReturnType<typeof createRouteClient>) => client.auth.signInWithPassword({ email: "someone@example.com", password: "x" });

    it("is on a sign-in by the client whose write before wrote nothing", async (t) => {
      const { supabase, request } = await refused();
      t.mock.method(globalThis, "fetch", supabase.fetch);
      const response = NextResponse.json(null);
      const client = createRouteClient(request(), response);
      await client.auth.getClaims();
      assert.deepEqual(response.headers.getSetCookie(), []);
      assert.equal((await signIn(client)).error, null);
      assert.equal(sessionsIn(response).length, 1);
      assertNotCacheable(response);
    });

    it("is not on a visit that writes nothing, and no cookie either", async (t) => {
      const { supabase, request } = await refused();
      t.mock.method(globalThis, "fetch", supabase.fetch);
      const response = NextResponse.json(null);
      await createRouteClient(request(), response).auth.getClaims();
      const proxied = await updateSession(request(), { fetch: supabase.fetch });
      for (const one of [response, proxied]) {
        assert.deepEqual(one.headers.getSetCookie(), []);
        assert.deepEqual(cacheOf(one), NONE);
      }
    });

    it("of one client never reaches the response of another", async (t) => {
      const { supabase, request } = await refused();
      t.mock.method(globalThis, "fetch", supabase.fetch);
      const [first, second] = [NextResponse.json(null), NextResponse.json(null)];
      const one = createRouteClient(request(), first);
      const other = createRouteClient(request(), second);
      await one.auth.getClaims();
      await other.auth.getClaims();
      assert.equal((await signIn(one)).error, null);
      assertNotCacheable(first);
      assert.deepEqual(second.headers.getSetCookie(), []);
      assert.deepEqual(cacheOf(second), NONE);
    });

    // A sign-in answered between the answer to a renewal and its write, and written after it: what the renewal was
    // going to write is of the session before, and is not written. Real calls get there, as with a session that is
    // over, signing keys that are late and a sign-in meanwhile, but in every timing tried the sign-in had begun its own
    // write by the time the first one ended, and is then given the headers too. So the test says that somebody has
    // signed in, at that moment, and signs in after it.
    it("is on a sign-in written after a renewal that was of the session before", async () => {
      if (domain) process.env.AUTH_COOKIE_DOMAIN = domain;
      const key = await makeKey();
      const exp = Math.floor(Date.now() / 1000) - 60;
      const old = sessionCookie(await signToken(key, { exp }), { expires_at: exp });
      const body = async (refresh_token: string) => decodeCookie(sessionCookie(await signToken(key), { refresh_token }).value);
      const [renewed, given] = [await body("refresh-token-2"), await body("refresh-token-new")];
      let isRenewed = false;
      const supabase = fakeSupabase({
        keys: [key],
        token: ({ grant }) => {
          if (grant === "password") return json(200, given);
          isRenewed = true;
          return json(200, renewed);
        },
      });
      const recorded = memoryStore();
      const { client, state } = createSessionClient(testConfig(domain ? { AUTH_COOKIE_DOMAIN: domain } : {}), {
        ...recorded.store,
        getAll: () => {
          if (isRenewed) state.signedIn = { refresh_token: "refresh-token-new", access_token: String(given.access_token) };
          isRenewed = false;
          return [old];
        },
      }, { fetch: supabase.fetch });
      await client.auth.getClaims();
      assert.deepEqual(recorded.writes, []);
      assert.equal((await client.auth.signInWithPassword({ email: "someone@example.com", password: "x" })).error, null);
      assert.ok(recorded.writes.some(({ name, value }) => name === COOKIE_NAME && value !== ""));
      assert.match(recorded.headers[0]?.["Cache-Control"] ?? "", /no-store/);
    });
  });
}
