// What a visit does where it used to give up: one case for each of the limits that `CLAUDE.md` no longer lists.
import assert from "node:assert/strict";
import { before, describe, it, mock } from "node:test";
import { signedInCookieName } from "../src/cookies.ts";
import { keptCookiesOf, storedSessions, type Cookie } from "../src/stored-session.ts";
import { COOKIE_NAME, cookiesOf, forgetKeys, giveKeys, hang, json, makeKey, signToken, SOMEONE, standStill, SUPABASE_URL, timed, waiting, type HeldSession } from "./helpers.ts";
import { clientWith, KEPT, ofDomain, supabase, visit, type Answer } from "./visit-harness.ts";

standStill();
before(() => void mock.method(console, "error", () => {})); // supabase-js prints each renewal that fails.

const now = () => Math.floor(Date.now() / 1000);
const refused = () => json(429, { code: "over_request_rate_limit", message: "Request rate limit reached" });
const never = () => json(400, { code: "validation_failed", message: "Refresh token is not valid" });
const sessionWrites = (writes: Cookie[]) => writes.filter(({ name, value }) => name === COOKIE_NAME && value);
/** What the browser has once it has taken what a client wrote. */
function after(cookies: Cookie[], writes: Cookie[]): Cookie[] {
  const jar = new Map(cookies.map(({ name, value }) => [name, value]));
  for (const { name, value } of writes) {
    if (value) jar.set(name, value);
    else jar.delete(name);
  }
  return [...jar].map(([name, value]) => ({ name, value }));
}
const keptOf = async (session: HeldSession) => keptCookiesOf(storedSessions([session.cookies], SUPABASE_URL)[0]!, SUPABASE_URL);

describe("an older copy that runs out later, in its last 90 s", () => {
  const copies = async () => [await supabase.issue("a", "live", { life: 60, iat: now() - 7200 }), await supabase.issue("a", "expired", { ago: 10, iat: now() - 70 })] as const;

  it("serves while the newest cannot be renewed, and is not written", async () => {
    const [older, newest] = await copies();
    const { who, writes, paths } = await visit([older, newest], { answer: (path) => (path === "token" ? refused() : undefined) });
    assert.equal(who, "a");
    assert.deepEqual(sessionWrites(writes), []);
    assert.deepEqual(paths, ["token"]);
  });
  it("is not what a later call of the same client renews or writes", async () => {
    const [older, newest] = await copies();
    let isRefused = true;
    supabase.start([older, newest], "families");
    const { client, writes, paths } = clientWith([...older.cookies, ...newest.cookies], { answer: (path) => (path === "token" && isRefused ? refused() : undefined) });
    assert.equal((await client.auth.getClaims()).data?.claims.session_id, "a");
    isRefused = false;
    // As after any renewal that fails, the same client knows nobody: nothing of the older copy is sent.
    assert.ok((await client.auth.refreshSession()).error);
    assert.deepEqual([paths, sessionWrites(writes)], [["token"], []]);
    assert.ok(supabase.valid.has("a"));
  });
  it("is not what a site that renews the session gets", async () => {
    const [older, newest] = await copies();
    supabase.start([older, newest], "families");
    const { client, writes } = clientWith([...older.cookies, ...newest.cookies], { answer: (path) => (path === "token" ? refused() : undefined) });
    const { data, error } = await client.auth.refreshSession();
    assert.equal(data.session, null);
    assert.ok(error);
    assert.deepEqual(sessionWrites(writes), []);
  });
});

describe("a session kept and ended elsewhere", () => {
  it("is asked about at a renewal while its token is good, and leaves its cookie", async () => {
    const [kept, read] = [await supabase.issue("b", "closed"), await supabase.issue("a", "expired")];
    const { who, writes, paths } = await visit([...await keptOf(kept), read], { known: [read] });
    assert.equal(who, "a");
    assert.deepEqual(paths, ["token", "user"]);
    assert.ok(writes.some(({ name, value }) => name.startsWith(KEPT) && !value));
  });
  it("stays when it is not over", async () => {
    const [kept, read] = [await supabase.issue("b", "live"), await supabase.issue("a", "expired")];
    const { writes } = await visit([...await keptOf(kept), read], { known: [kept, read] });
    assert.ok(!writes.some(({ name, value }) => name.startsWith(KEPT) && !value));
  });
  it("is not asked about with a token that ran out, nor without a renewal", async () => {
    const [old, read] = [await supabase.issue("b", "dead"), await supabase.issue("a", "expired")];
    assert.deepEqual((await visit([...await keptOf(old), read], { known: [read] })).paths, ["token"]);
    const [kept, good] = [await supabase.issue("c", "closed"), await supabase.issue("d", "live")];
    assert.deepEqual((await visit([...await keptOf(kept), good], { known: [good] })).paths, []);
  });
});

describe("a renewal that hangs, and what says whose the token is comes later", () => {
  it("the signing keys are asked for again, with a time of their own", async () => {
    const session = await supabase.issue("a", "live", { life: 60 });
    let asked = 0;
    await forgetKeys();
    const { who, took } = await visit([session], {
      fetch: async (input, init) => {
        const url = String(input);
        if (url.includes("grant_type=refresh_token")) return hang();
        if (url.includes("jwks") && asked++ === 0) return hang();
        return supabase.fetch(input, init);
      },
    });
    assert.equal(who, "a");
    assert.equal(took, 5_000);
  });
  it("is not given more time with a token that has run out", async () => {
    const [read, other] = [await supabase.issue("a", "expired"), await supabase.issue("a", "expired", { ago: 60 })];
    await forgetKeys();
    const { who, took } = await visit([other, read], {
      fetch: async (input, init) => (String(input).includes("grant_type=refresh_token") || String(input).includes("jwks") ? hang() : supabase.fetch(input, init)),
    });
    assert.deepEqual([who, took], [undefined, 5_000]);
  });
  it("and Supabase, about a token no key verifies", async () => {
    const other = await makeKey();
    const token = await signToken(other, { session_id: "a", exp: now() + 60, iat: now() - 3540 });
    const cookies = cookiesOf(token, { refresh_token: "refresh-unknown-key" });
    let asked = 0;
    await giveKeys();
    supabase.start([], "families");
    const { client } = clientWith(cookies, {
      fetch: async (input) => {
        const url = String(input);
        if (url.includes("grant_type=refresh_token")) return hang();
        if (url.includes("jwks")) return json(200, { keys: [] });
        return asked++ === 0 ? hang() : json(200, { id: SOMEONE });
      },
    });
    const { value: { data } } = await timed(() => client.auth.getClaims());
    assert.equal(data?.claims.session_id, "a");
  });
});

describe("a refusal Supabase takes back, of a token no key verifies", () => {
  it("is asked about again", async () => {
    const other = await makeKey();
    const token = await signToken(other, { session_id: "a", exp: now() + 60, iat: now() - 3540 });
    const cookies = cookiesOf(token, { refresh_token: "refresh-unknown-key" });
    let asked = 0;
    await forgetKeys();
    const { client } = clientWith(cookies, {
      fetch: async (input) => {
        const url = String(input);
        if (url.includes("jwks")) return json(200, { keys: [] });
        if (url.includes("grant_type=refresh_token")) {
          await waiting(3000);
          return json(500, { code: "unexpected_failure", message: "Unexpected failure" });
        }
        return asked++ === 0 ? json(403, { code: "bad_jwt", message: "invalid JWT" }) : json(200, { id: SOMEONE });
      },
    });
    const { value: { data } } = await timed(() => client.auth.getClaims());
    assert.equal(data?.claims.session_id, "a");
    assert.equal(asked, 2);
  });
});

describe("two copies with another issued between them, which the browser does not have", () => {
  it("the newest says what it follows, and the older one is not sent", async () => {
    const first = await supabase.issue("a", "expired");
    supabase.start([first], "families");
    const one = clientWith(first.cookies, { domain: "" });
    await one.client.auth.getClaims();
    const second = after(first.cookies, one.writes);
    const two = clientWith(second, { domain: "" });
    await two.client.auth.refreshSession();
    const newest = after(second, two.writes).filter(({ name }) => name === COOKIE_NAME);
    mock.timers.tick(3600_000);
    // The older one is the last cookie: by their times nothing was issued between the two.
    const three = clientWith([...newest, ...first.cookies], { domain: "" });
    const { data, error } = await three.client.auth.getClaims();
    assert.equal(error, null);
    assert.equal(data?.claims.session_id, "a");
    assert.ok(supabase.valid.has("a"));
  });
});

describe("a kept session whose refresh token Supabase will never take", () => {
  it("is not asked for again while its cookie lasts", async () => {
    const session = await supabase.issue("a", "expired");
    const marker = { name: signedInCookieName(SUPABASE_URL), value: "a" };
    const answer: Answer = (path) => (path === "token" ? never() : undefined);
    const sent = [ofDomain(session), marker];
    const first = await visit(sent, { known: [session], answer });
    assert.deepEqual(first.paths, ["token"]);
    let cookies = after(sent, first.writes);
    for (const _ of [1, 2]) {
      const next = await visit(cookies, { known: [session], answer });
      assert.equal(next.who, undefined);
      assert.deepEqual(next.paths, []);
      cookies = after(cookies, next.writes);
    }
    // A sign-out still asks, and says that it could not end it.
    const out = clientWith(cookies, { answer });
    assert.ok((await out.client.auth.signOut()).error);
    assert.ok(out.paths.includes("token"));
  });
});
