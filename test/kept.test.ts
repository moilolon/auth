// The cookies in which a visit keeps the sessions it takes from the session cookies: what they are,
// how many, and when none is written. What a sign-out does with them is in `sign-out-visits`.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createSessionClient } from "../src/client.ts";
import { keptSessions, storedSessions } from "../src/stored-session.ts";
import {
  COOKIE_NAME,
  cookiesOf,
  decodeCookie,
  fakeSupabase,
  json,
  makeKey,
  memoryStore,
  sessionCookie,
  signToken,
  SUPABASE_URL,
  testConfig,
} from "./helpers.ts";

type Cookies = { name: string; value: string }[];
const key = await makeKey();
const past = Math.floor(Date.now() / 1000) - 60;
const token = (id: string, claims = {}) => signToken(key, { session_id: id, ...claims });
const cookie = async (id: string, claims = {}) => sessionCookie(await token(id, claims), { refresh_token: `refresh-${id}` });
const KEPT = `${COOKIE_NAME}-kept-`;

/** Reads who is visiting with a client that sees `sent`, and returns what it writes. */
async function visit(sent: Cookies, answers: Parameters<typeof fakeSupabase>[0] = {}) {
  const supabase = fakeSupabase({ keys: [key], ...answers });
  const { store, writes } = memoryStore([sent.at(-1)!]);
  const { client } = createSessionClient(testConfig({ AUTH_COOKIE_DOMAIN: ".moilolon.com" }), { ...store, seen: async () => [sent] }, { fetch: supabase.fetch });
  await client.auth.getClaims();
  const kept = writes.filter(({ name }) => name.startsWith(KEPT));
  return { client, kept, writes, paths: supabase.calls.map(({ url }) => new URL(url).pathname) };
}
const renewed = async (id: string) => {
  const access = await token(id);
  return () => json(200, { ...decodeCookie(sessionCookie(access).value), refresh_token: `renewed-${id}` });
};
const over = () => json(400, { code: "refresh_token_not_found" });

describe("a visit that takes the cookies of another session", async () => {
  for (const [what, answer] of [["renews the one it reads", await renewed("a")], ["finds it over", over]] as const) {
    it(`keeps its two tokens, as every session cookie, and asks nothing more: it ${what}`, async () => {
      const [a, b] = [await cookie("a", { exp: past }), await cookie("b")];
      const { kept, paths } = await visit([b, a], { token: answer });
      assert.equal(paths.filter((path) => !path.endsWith("jwks.json")).length, 1);
      const { access_token, refresh_token } = decodeCookie(b.value);
      assert.deepEqual(kept.map(({ value }) => value), [`${access_token}.${refresh_token}`]);
      assert.match(kept[0]?.name ?? "", /-kept-[0-9a-f]{16}$/);
      const { maxAge, ...options } = kept[0]?.options ?? {};
      assert.deepEqual(options, { domain: ".moilolon.com", path: "/", httpOnly: true, secure: true, sameSite: "lax" });
      assert.equal(maxAge, 400 * 24 * 60 * 60);
      assert.deepEqual(keptSessions([kept], SUPABASE_URL).map(({ id }) => id), ["b"]);
      assert.deepEqual(storedSessions([kept], SUPABASE_URL), []); // supabase-js does not read it.
      // The next visit finds it there.
      assert.deepEqual((await visit([b, ...kept, a], { token: answer })).kept, []);
    });
  }

  it("keeps none for the same session as it was before", async () => {
    const [older, a] = [await cookie("a", { exp: past - 60 }), await cookie("a", { exp: past })];
    assert.deepEqual((await visit([older, a], { token: await renewed("a") })).kept, []);
  });

  it("keeps none when Supabase says of a token it verifies that the session is over, but for another's", async () => {
    // With a token signed with a secret, supabase-js asks for the user.
    const secret = (await token("a")).split(".").with(0, Buffer.from('{"alg":"HS256","typ":"JWT"}').toString("base64url")).join(".");
    const [a, b] = [sessionCookie(secret), await cookie("b")];
    const user = () => json(403, { code: "session_not_found" });
    const alone = await visit([a], { user });
    assert.ok(alone.writes.some(({ value }) => value === ""));
    assert.deepEqual(alone.kept, []);
    assert.equal((await visit([b, a], { user })).kept.length, 1);
  });

  it("keeps a long one in chunks", async () => {
    const b = cookiesOf(await token("b", { long: "x".repeat(3000) }), { refresh_token: "refresh-b" });
    const { kept } = await visit([...b, await cookie("a", { exp: past })], { token: over });
    assert.deepEqual(kept.map(({ name }) => name.slice(-2)), [".0", ".1"]);
    assert.ok(kept.every(({ value }) => value.length <= 3180));
    assert.deepEqual(keptSessions([kept], SUPABASE_URL).map(({ id, refreshToken }) => [id, refreshToken]), [["b", "refresh-b"]]);
  });

  it("keeps every one that came in a cookie of its own, in no more than they took, and of many mixes says so", async () => {
    const size = (cookies: Cookies) => cookies.reduce((sum, { name, value }) => sum + `${name}=${value}; `.length, 0);
    const many = await Promise.all(Array.from({ length: 20 }, (_, i) => cookie(`${i}`)));
    const last = await cookie("a", { exp: past });
    const all = await visit([...many, last], { token: await renewed("a") });
    assert.equal(all.kept.length, 20);
    assert.ok(size(all.kept) < size(many));
    // Four of each chunk are sixteen sessions, of which twelve are mixes.
    const chunks = (await Promise.all(["b", "c", "d", "e"].map(async (id, i) => {
      const access = await token(id, { exp: past + 3600 + i, long: id.repeat(2000) });
      return cookiesOf(access, { refresh_token: `refresh-${id}` });
    }))).flat();
    const some = await visit([...chunks, last], { token: await renewed("a") });
    assert.equal(some.kept.at(-1)?.name, `${KEPT}more`);
    assert.ok(size(some.kept) + size([last]) <= Math.max(13_000, size([...chunks, last])) + 100);
    // The real ones come first: the others have the expiry of one and the token of another.
    const real = storedSessions(["b", "c", "d", "e"].map((_, i) => chunks.slice(i * 2, i * 2 + 2)), SUPABASE_URL);
    assert.deepEqual(keptSessions([some.kept], SUPABASE_URL).slice(0, 4).map(({ accessToken }) => accessToken), real.map(({ accessToken }) => accessToken));
  });
});

it("a sign-in keeps nothing of the session it replaces: it is no visit", async () => {
  const { client, writes } = await visit([await cookie("a")], { token: await renewed("b") });
  await client.auth.signInWithPassword({ email: "someone@example.com", password: "x" });
  assert.deepEqual([...new Set(writes.map(({ name }) => name))], [COOKIE_NAME]);
});
