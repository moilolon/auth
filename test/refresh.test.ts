import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createSessionClient } from "../src/client.ts";
import { readSession } from "../src/session.ts";
import { COOKIE_NAME, decodeCookie, fakeSupabase, json, makeKey, memoryStore, sessionCookie, settled, signToken, standStill, testConfig, timed, type FakeSupabaseOptions } from "./helpers.ts";

standStill();

const expiredAt = () => Math.floor(Date.now() / 1000) - 60;

// A session whose access token has expired, so that reading it asks Supabase for a refresh.
async function expiredSession() {
  const key = await makeKey();
  const accessToken = await signToken(key, { user_role: "owner", exp: expiredAt() });
  return { key, cookie: sessionCookie(accessToken, { expires_at: expiredAt() }) };
}

async function run(token: NonNullable<FakeSupabaseOptions["token"]>) {
  const { key, cookie } = await expiredSession();
  const supabase = fakeSupabase({ keys: [key], token });
  const recorded = memoryStore([cookie]);
  const { client, state } = createSessionClient(testConfig(), recorded.store, { fetch: supabase.fetch });
  const { value: session, took } = await timed(() => readSession(client));
  // Let supabase-js notify its listeners, which is where @supabase/ssr writes the cookies.
  await settled();
  const refreshes = supabase.calls.filter((call) => call.url.includes("grant_type=refresh_token")).length;
  return { session, recorded, state, refreshes, took };
}

const clears = (writes: { name: string; value: string; options: Record<string, unknown> }[]) =>
  writes.filter((write) => write.name.startsWith(COOKIE_NAME) && (write.value === "" || write.options.maxAge === 0));

describe("a refresh that fails but does not say that the session is over leaves it as it was", () => {
  it("429 over_request_rate_limit: the cookie is not cleared", async () => {
    const { session, recorded, state, refreshes } = await run(() =>
      json(429, { code: "over_request_rate_limit", message: "Request rate limit reached" }),
    );
    assert.equal(refreshes, 1);
    assert.equal(state.transientFailure, true);
    assert.equal(session, null, "this request has no verified session: its token is expired");
    assert.deepEqual(recorded.writes, [], "nothing was written: no removal, no new value");
  });

  it("a network error: the cookie is not cleared, and it does not wait for retries", async () => {
    const { recorded, state, refreshes, took } = await run(() => {
      throw new TypeError("fetch failed");
    });
    assert.equal(refreshes, 1, "no retry: supabase-js would wait up to 30 s");
    assert.equal(took, 0);
    assert.equal(state.transientFailure, true);
    assert.deepEqual(recorded.writes, []);
  });

  for (const status of [500, 502, 503, 504]) {
    it(`a ${status} from Supabase: the cookie is not cleared, with no retry`, async () => {
      const { recorded, state, refreshes, took } = await run(() => json(status, { message: "unavailable" }));
      assert.equal(refreshes, 1, "no retry: supabase-js would wait up to 30 s");
      assert.equal(took, 0);
      assert.equal(state.transientFailure, true);
      assert.deepEqual(recorded.writes, []);
    });
  }

  // What `error.code` does not call the end of the session may be of a gateway or of a hook.
  const refusals: [string, number, Record<string, unknown>][] = [
    ["a 400 with no code", 400, { error: "invalid_grant", error_description: "Invalid Refresh Token" }],
    ["a 400 with a code that says nothing of the session", 400, { code: "bad_json", message: "Could not parse request body as JSON" }],
    ["a 401", 401, { message: "Invalid API key" }],
    ["the 403 of a hook", 403, { code: "unknown", message: "This account may not sign in" }],
    ["a 404", 404, { message: "no Route matched with those values" }],
    ["a 408", 408, { code: "request_timeout", message: "Timed out" }],
    ["a 422 hook_timeout", 422, { code: "hook_timeout", message: "Failed to reach hook" }],
    ["a 200 with no session", 200, {}],
  ];
  for (const [name, status, body] of refusals) {
    it(`${name}: the cookie is not cleared, with no retry`, async () => {
      const { session, recorded, state, refreshes } = await run(() => json(status, body));
      assert.equal(refreshes, 1);
      assert.equal(state.transientFailure, true);
      assert.equal(session, null);
      assert.deepEqual(recorded.writes, []);
    });
  }

  it("the next request refreshes normally", async () => {
    // The cookie is the same as before; Supabase now answers.
    const { key, cookie } = await expiredSession();
    const fresh = await signToken(key, { user_role: "owner" });
    let calls = 0;
    const supabase = fakeSupabase({
      keys: [key],
      token: () => {
        calls += 1;
        if (calls === 1) return json(429, { code: "over_request_rate_limit", message: "slow down" });
        return json(200, {
          access_token: fresh,
          refresh_token: "refresh-token-2",
          token_type: "bearer",
          expires_in: 3600,
          expires_at: Math.floor(Date.now() / 1000) + 3600,
          user: { id: "11111111-1111-4111-8111-111111111111" },
        });
      },
    });
    const first = memoryStore([cookie]);
    await readSession(createSessionClient(testConfig(), first.store, { fetch: supabase.fetch }).client);
    assert.deepEqual(first.writes, []);

    const second = memoryStore([cookie]);
    const session = await readSession(createSessionClient(testConfig(), second.store, { fetch: supabase.fetch }).client);
    await settled();
    assert.equal(session?.role, "owner");
    const written = second.writes.find((write) => write.name === COOKIE_NAME);
    assert.ok(written);
    assert.equal(decodeCookie(written.value).refresh_token, "refresh-token-2");
    assert.equal(written.options.expires, undefined); // Only a removal has one.
  });
});

describe("a token that Supabase declares invalid closes the session", () => {
  const invalid: [string, number, Record<string, unknown>][] = [
    ["refresh_token_not_found", 400, { code: "refresh_token_not_found", message: "Invalid Refresh Token: Refresh Token Not Found" }],
    ["refresh_token_already_used", 400, { code: "refresh_token_already_used", message: "Invalid Refresh Token: Already Used" }],
    ["user_not_found", 403, { code: "user_not_found", message: "User from sub claim in JWT does not exist" }],
    // A refresh token that is none of Supabase's, or from after its database was put back: it will never be taken.
    ["validation_failed", 400, { code: "validation_failed", message: "Refresh token is not valid" }],
  ];
  for (const [name, status, body] of invalid) {
    it(`${name}: the cookie is cleared`, async () => {
      const { session, recorded, state } = await run(() => json(status, body));
      assert.equal(state.transientFailure, false);
      assert.equal(session, null);
      const removals = clears(recorded.writes);
      assert.ok(removals.length > 0, "the session cookie was cleared");
      assert.ok(removals.every((write) => write.value === ""));
    });
  }

  it("a sign-out clears the cookie, even after nothing has failed", async () => {
    const key = await makeKey();
    const cookie = sessionCookie(await signToken(key, { user_role: "owner" }));
    const supabase = fakeSupabase({ keys: [key] });
    const supabaseLogout = async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.includes("/auth/v1/logout")) return new Response(null, { status: 204 });
      return supabase.fetch(input, init);
    };
    const recorded = memoryStore([cookie]);
    const { client } = createSessionClient(testConfig(), recorded.store, { fetch: supabaseLogout });
    await client.auth.signOut();
    await settled();
    assert.ok(clears(recorded.writes).length > 0);
  });

  // With an expired access token, signing out first refreshes; whatever happens to that refresh,
  // the cookies must be cleared.
  const failures: [string, () => Response][] = [
    ["a 429", () => json(429, { code: "over_request_rate_limit", message: "slow down" })],
    ["a network error", () => { throw new TypeError("fetch failed"); }],
    ["a 503", () => json(503, { message: "unavailable" })],
  ];
  for (const [name, token] of failures) {
    for (const scope of ["global", "local"] as const) {
      it(`a ${scope} sign-out with an expired token clears the cookie when the refresh gets ${name}`, async () => {
        const { key, cookie } = await expiredSession();
        const supabase = fakeSupabase({ keys: [key], token, logout: () => new Response(null, { status: 204 }) });
        const recorded = memoryStore([cookie]);
        const { client } = createSessionClient(testConfig(), recorded.store, { fetch: supabase.fetch });
        await client.auth.signOut({ scope });
        await settled();
        const removals = clears(recorded.writes);
        assert.ok(removals.length > 0, "the session cookie was cleared");
        assert.ok(removals.every((write) => write.value === "" && write.options.maxAge === 0 && write.options.httpOnly === true));
      });
    }
  }

  for (const domain of [".moilolon.com", undefined]) {
    it(`the sign-out removals carry the cookie options${domain ? ` and the domain ${domain}` : ", with no domain when AUTH_COOKIE_DOMAIN is not set"}`, async () => {
      const key = await makeKey();
      const cookie = sessionCookie(await signToken(key, { user_role: "owner" }));
      const supabase = fakeSupabase({ keys: [key], logout: () => new Response(null, { status: 204 }) });
      const recorded = memoryStore([cookie]);
      const config = testConfig(domain ? { AUTH_COOKIE_DOMAIN: domain } : {});
      const { client } = createSessionClient(config, recorded.store, { fetch: supabase.fetch });
      await client.auth.signOut();
      const removals = clears(recorded.writes);
      assert.ok(removals.length > 0);
      for (const write of removals) {
        // The one of the host alone has a space after its name.
        assert.equal(write.options.domain, write.name.endsWith(" ") ? undefined : domain);
        assert.equal(write.options.path, "/");
        assert.equal(write.options.sameSite, "lax");
        assert.equal(write.options.httpOnly, true);
        assert.equal(write.options.secure, true);
      }
      const names = [...new Set(removals.map(({ name }) => name))].sort();
      assert.deepEqual(names, domain ? [COOKIE_NAME, `${COOKIE_NAME} `] : [COOKIE_NAME]);
    });
  }

  it("a sign-out with scope others leaves this device's cookie", async () => {
    const key = await makeKey();
    const cookie = sessionCookie(await signToken(key, { user_role: "owner" }));
    const supabase = fakeSupabase({ keys: [key], logout: () => new Response(null, { status: 204 }) });
    const recorded = memoryStore([cookie]);
    const { client } = createSessionClient(testConfig(), recorded.store, { fetch: supabase.fetch });
    await client.auth.signOut({ scope: "others" });
    await settled();
    assert.deepEqual(clears(recorded.writes), []);
  });
});
