// A client told not to renew the token (`skipRenewal`, what the page gets when the renewal hung in
// `proxy.ts`): it never asks for a renewal, and verifies the token as any other.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createSessionClient } from "../src/client.ts";
import { readSession, requireRoleWith } from "../src/session.ts";
import { fakeSupabase, hang, json, makeKey, memoryStore, sessionCookie, signToken, standStill, testConfig, timed, type FakeSupabaseOptions, type TestKey } from "./helpers.ts";

standStill();

const now = () => Math.floor(Date.now() / 1000);

// `lifetime` is the seconds the token has left; `signer` signs it, by default the key Supabase
// serves.
async function page(lifetime: number, options: FakeSupabaseOptions = {}, signer?: TestKey) {
  const key = await makeKey();
  const exp = now() + lifetime;
  const token = await signToken(signer ?? key, { user_role: "owner", exp }, key.kid);
  const recorded = memoryStore([sessionCookie(token, { expires_at: exp })]);
  const supabase = fakeSupabase({ keys: [key], token: hang, ...options });
  let authorization: string | null = null;
  const fetch: typeof globalThis.fetch = async (input, init) => {
    if (!String(input).includes("/rest/v1/")) return supabase.fetch(input, init);
    authorization = new Headers(init?.headers).get("authorization");
    return json(200, []);
  };
  const { client } = createSessionClient(testConfig(), recorded.store, { fetch, skipRenewal: true });
  return {
    client,
    token,
    recorded,
    paths: () => supabase.calls.map(({ url }) => new URL(url).pathname),
    authorization: () => authorization,
  };
}

const redirect = (url: string): never => {
  throw new Error(url);
};

// By the clock of the test: a renewal it waited for would take the 5 s of the limit.
const atOnce = (name: string, run: () => Promise<void>) =>
  it(name, async () => assert.equal((await timed(run)).took, 0));

describe("a client that skips the renewal", () => {
  atOnce("verifies a token about to expire, uses it for the data and writes no cookie", async () => {
    const { client, token, recorded, paths, authorization } = await page(60);
    assert.equal((await requireRoleWith(client, "owner", { config: testConfig(), redirect })).role, "owner");
    assert.deepEqual(paths(), ["/auth/v1/.well-known/jwks.json"]);
    await client.from("messages").select();
    assert.equal(authorization(), `Bearer ${token}`);
    assert.equal(paths().length, 1);
    assert.deepEqual(recorded.writes, []);
  });

  // As a sign-out behind a proxy Supabase did not answer: a planted cookie may have anything there.
  const expiries: [string, unknown][] = [["the same", now() + 60], ["something else", { toString: 1, valueOf: 1 }]];
  for (const [what, expires_at] of expiries) {
    atOnce(`skips it by the expiry of the token when the cookie says ${what}`, async () => {
      const token = await signToken(await makeKey(), { exp: now() + 60 });
      const { store } = memoryStore([sessionCookie(token, { expires_at })]);
      const supabase = fakeSupabase({ token: hang, logout: () => new Response(null, { status: 204 }) });
      const { client } = createSessionClient(testConfig(), store, { fetch: supabase.fetch, skipRenewal: "unexpired" });
      assert.equal((await client.auth.signOut()).error, null);
      assert.ok(supabase.calls.every(({ url }) => url.includes("/auth/v1/logout")));
    });
  }

  atOnce("sends no renewal from getSession, getUser or refreshSession", async () => {
    const user = { id: "11111111-1111-4111-8111-111111111111" };
    const { client, token, recorded, paths } = await page(60, { user: () => json(200, user) });
    assert.equal((await client.auth.getSession()).data.session?.access_token, token);
    assert.equal((await client.auth.getUser()).data.user?.id, user.id);
    assert.ok((await client.auth.refreshSession()).error);
    assert.deepEqual(paths(), ["/auth/v1/user"]);
    assert.deepEqual(recorded.writes, []);
  });

  atOnce("denies an expired token at once, with no call and the cookie kept", async () => {
    const { client, recorded, paths } = await page(-1);
    await assert.rejects(requireRoleWith(client, "owner", { config: testConfig(), redirect }), /moilolon\.com\/login/);
    assert.deepEqual(paths(), []);
    assert.deepEqual(recorded.writes, []);
  });

  atOnce("denies an expired token whose cookie says it has not expired", async () => {
    const key = await makeKey();
    const token = await signToken(key, { user_role: "owner", exp: now() - 1 });
    const store = memoryStore([sessionCookie(token)]).store;
    const { client } = createSessionClient(testConfig(), store, { fetch: fakeSupabase({ keys: [key] }).fetch, skipRenewal: true });
    assert.equal(await readSession(client), null);
  });

  atOnce("denies a token about to expire that another key signed", async () => {
    const { client, paths } = await page(60, {}, await makeKey());
    assert.equal(await readSession(client), null);
    assert.deepEqual(paths(), ["/auth/v1/.well-known/jwks.json"]);
  });

  atOnce("signs out with the token it has, and clears the cookie", async () => {
    const { client, recorded, paths } = await page(60, { logout: () => new Response(null, { status: 204 }) });
    assert.equal((await client.auth.signOut()).error, null);
    assert.deepEqual(paths(), ["/auth/v1/logout"]);
    assert.ok(recorded.writes.some(({ value }) => value === ""));
  });
});
