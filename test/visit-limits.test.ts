// What a visit does where it used to give up: one case for each of the limits that `CLAUDE.md` no longer lists.
import assert from "node:assert/strict";
import { before, describe, it, mock } from "node:test";
import { neverCookieName, signedInCookieName, signedOutCookieName } from "../src/cookies.ts";
import { readVisitor, UNKNOWN } from "../src/session.ts";
import { cookieValueOf, keptCookiesOf, storedSessions, tagOf, type Cookie } from "../src/stored-session.ts";
import { bodyOf, COOKIE_NAME, cookiesOf, forge, forgetKeys, giveKeys, hang, json, makeKey, signToken, SOMEONE, standStill, SUPABASE_URL, timed, waiting, type HeldSession } from "./helpers.ts";
import { clientWith, KEPT, ofDomain, SOMEONE_ELSE, supabase, visit, type Answer, type VisitOptions } from "./visit-harness.ts";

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

describe("a renewal that hangs, with a token that has run out", () => {
  it("is not given more time with a token that has run out", async () => {
    const [read, other] = [await supabase.issue("a", "expired"), await supabase.issue("a", "expired", { ago: 60 })];
    await forgetKeys();
    const { who, took } = await visit([other, read], {
      fetch: async (input, init) => (String(input).includes("grant_type=refresh_token") || String(input).includes("jwks") ? hang() : supabase.fetch(input, init)),
    });
    assert.deepEqual([who, took], [undefined, 5_000]);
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

describe("an older copy says nobody is visiting when", () => {
  const copies = async () => [await supabase.issue("a", "live", { life: 60, iat: now() - 7200 }), await supabase.issue("a", "expired", { ago: 10, iat: now() - 70 })] as const;
  const ids = async (client: ReturnType<typeof clientWith>["client"]) => (await client.auth.getClaims()).data?.claims.session_id;

  it("Supabase has said that the session read is over, and cannot say of the next one", async () => {
    const [older, newest] = await copies();
    const other = await supabase.issue("b", "expired");
    supabase.start([other], "families");
    const { client, paths } = clientWith([...older.cookies, ...newest.cookies, ...await keptOf(other)], {
      fetch: async (input, init) => (String(input).includes("refresh_token") && supabase.sessionOf(init) === "b" ? refused() : supabase.fetch(input, init)),
    });
    assert.equal(await ids(client), undefined);
    assert.deepEqual(paths, ["token", "token"]);
  });
  it("a sign-out of this browser left the id of the session", async () => {
    const [older, newest] = await copies();
    supabase.start([], "families");
    const { client } = clientWith([...older.cookies, ...newest.cookies, { name: signedOutCookieName(SUPABASE_URL), value: "a" }], { answer: (path) => (path === "token" ? refused() : undefined) });
    assert.equal(await ids(client), undefined);
  });
  it("the same client has signed out", async () => {
    for (const scope of ["local", "global"] as const) {
      const [older, newest] = await copies();
      supabase.start([older, newest], "families");
      const { client } = clientWith([...older.cookies, ...newest.cookies], { answer: (path) => (path === "token" ? refused() : undefined) });
      assert.equal(await ids(client), "a");
      await client.auth.signOut({ scope });
      assert.equal(await ids(client), undefined, scope);
    }
  });
  it("only a copy nobody signed has a good token: the visitor is unknown, and one that is signed still serves beside it", async () => {
    const [older, newest] = await copies();
    const { kid } = JSON.parse(Buffer.from(newest.token.split(".")[0]!, "base64url").toString());
    for (const alg of ["RS256", "none", "ES256"]) for (const [good, who] of [[[], UNKNOWN], [older.cookies, "a"]] as const) {
      supabase.start([older, newest], "families");
      const { client } = clientWith([...forge(newest, 1000, { header: { alg, typ: "JWT", kid } }), ...good, ...newest.cookies], { answer: (path) => (path === "token" ? refused() : undefined) });
      const visitor = await readVisitor(client);
      assert.equal(typeof visitor === "object" ? visitor?.claims.session_id : visitor, who, alg);
    }
  });
});

const NEVER = neverCookieName(SUPABASE_URL);
const lines = (writes: Cookie[], name: string) => writes.filter((one) => one.name.trim() === name);

describe("which kept sessions are asked about", () => {
  it("is not asked about when Supabase did not sign its token", async () => { // without `isSignedNow`
    const [kept, read] = [await supabase.issue("b", "closed"), await supabase.issue("a", "expired")];
    const forged = { ...kept, cookies: forge(kept, 1000) } as HeldSession;
    const { paths } = await visit([...await keptOf(forged), read], { known: [read] });
    assert.deepEqual(paths, ["token"]);
  });
  it("eight at most are", async () => { // without `slice`
    const read = await supabase.issue("a", "expired");
    const kept: Cookie[] = [];
    for (let n = 0; n < 11; n++) kept.push(...await keptOf(await supabase.issue(`k${n}`, "closed")));
    const { paths, who } = await visit([...kept, read], { known: [read] });
    assert.equal(who, "a");
    assert.equal(paths.filter((path) => path === "user").length, 8);
  });
  it("is asked about too when the one read is over", async () => { // without `isReadOver`
    const [kept, read] = [await supabase.issue("b", "closed", { user: SOMEONE_ELSE }), await supabase.issue("a", "dead")];
    const { who, writes, paths } = await visit([...await keptOf(kept), read], { known: [] });
    assert.equal(who, undefined);
    assert.deepEqual(paths, ["token", "user"]);
    assert.ok(writes.some(({ name, value }) => name.startsWith(KEPT) && !value));
  });
});

describe("a refusal handed on of a token no key verifies", () => {
  it("is not asked about again when it says that the session is over", async () => { // without `GONE`
    const other = await makeKey();
    const token = await signToken(other, { session_id: "a", exp: now() + 60, iat: now() - 3540 });
    let asked = 0;
    await forgetKeys();
    const { client } = clientWith(cookiesOf(token, { refresh_token: "refresh-unknown-key" }), {
      fetch: async (input) => {
        const url = String(input);
        if (url.includes("jwks")) return json(200, { keys: [] });
        if (url.includes("grant_type=refresh_token")) { await waiting(3000); return json(500, { code: "unexpected_failure", message: "" }); }
        asked++;
        return json(403, { code: "session_not_found", message: "Session from session_id claim in JWT does not exist" });
      },
    });
    const { value: { data } } = await timed(() => client.auth.getClaims());
    assert.deepEqual([data, asked], [null, 1]);
  });
});

describe("the mark of a refresh token Supabase will never take", () => {
  const answer: Answer = (path) => (path === "token" ? never() : undefined);
  const refreshOf = (session: HeldSession) => JSON.parse(cookieValueOf(storedSessions([session.cookies], SUPABASE_URL)[0]!)).refresh_token as string;

  it("goes before the earlier ones, eight at most, for as long as the kept cookies", async () => { // `slice`, `...marked`, `lifeOf`
    const session = await supabase.issue("a", "expired");
    const old = Array.from({ length: 8 }, (_, n) => `old${n}`);
    const { writes } = await visit([session, { name: NEVER, value: old.join(".") }], { answer });
    const [line] = lines(writes, NEVER);
    assert.deepEqual(line?.value.split("."), [tagOf(refreshOf(session)), ...old.slice(0, 7)]);
    assert.equal((line as unknown as { options: { maxAge: number } }).options?.maxAge, 3600);
  });
  it("does not keep a sign-out from asking, which removes it", async () => { // `goesByTold`; `neverCookieName` in the sign-out
    const session = await supabase.issue("a", "expired");
    supabase.start([session], "families");
    const { client, writes, paths } = clientWith([...session.cookies, { name: NEVER, value: tagOf(refreshOf(session)) }]);
    assert.equal((await client.auth.signOut({ scope: "local" })).error, null);
    assert.deepEqual(paths.slice(0, 2), ["token", "logout"]);
    assert.ok(!supabase.valid.has("a"));
    assert.ok(lines(writes, NEVER).length > 0 && lines(writes, NEVER).every(({ value }) => !value));
    assert.ok(writes.some(({ name, value }) => name === COOKIE_NAME && !value));
  });
});

describe("an older copy says who is visiting only when", () => {
  it("it is of the session read, and not of somebody else in the browser", async () => { // without `copy.id === read.id`
    const other = await supabase.issue("b", "live", { user: SOMEONE_ELSE });
    const newest = await supabase.issue("a", "expired", { ago: 10 });
    const refused: Answer = (path) => (path === "token" ? json(429, { code: "over_request_rate_limit", message: "" }) : undefined);
    const { who } = await visit([...await keptOf(other), newest], { known: [other, newest], answer: refused });
    assert.equal(who, undefined);
  });
});

describe("the sessions a visit asks about, and the marks it leaves", () => {
  const answer: Answer = (path) => (path === "token" ? never() : undefined);

  it("asks about no kept one when it writes the session without renewing it nor finding it over", async () => {
    const [kept, read] = [await supabase.issue("b", "closed"), await supabase.issue("a", "live")];
    supabase.start([read], "families");
    const { client, paths } = clientWith([...await keptOf(kept), ...read.cookies]);
    await client.auth.updateUser({ data: {} });
    assert.equal(paths.filter((path) => path === "user").length, 1);
  });
  it("asks about no kept one when somebody signs in", async () => {
    const [kept, read] = [await supabase.issue("b", "closed", { user: SOMEONE_ELSE }), await supabase.issue("a", "dead")];
    const signedIn = await supabase.issue("new", "live", { user: SOMEONE_ELSE });
    supabase.start([], "families");
    supabase.add(signedIn);
    const { client, paths } = clientWith([...await keptOf(kept), ...read.cookies], {
      fetch: async (input, init) => (String(input).includes("grant_type=password") ? json(200, bodyOf(signedIn)) : supabase.fetch(input, init)),
    });
    await client.auth.signInWithPassword({ email: "someone@example.com", password: "x" });
    assert.ok(!paths.includes("user"), paths.join(" "));
  });
  const goingOn = async () => {
    const [read, next] = [await supabase.issue("a", "dead"), await supabase.issue("b", "expired")];
    const refresh = JSON.parse(cookieValueOf(storedSessions([next.cookies], SUPABASE_URL)[0]!)).refresh_token as string;
    return { read, next, refresh, sent: [...await keptOf(next), ...read.cookies] };
  };
  const ofNext: VisitOptions["fetch"] = async (input, init) => (String(input).includes("refresh_token") && supabase.sessionOf(init) === "b" ? never() : supabase.fetch(input, init));

  it("marks the refresh token of the next session of the person too, when the one read is over", async () => {
    const { next, refresh, sent } = await goingOn();
    const { writes } = await visit(sent, { known: [next], fetch: ofNext });
    assert.deepEqual(lines(writes, NEVER).map(({ value }) => value), [tagOf(refresh)]);
  });
  it("does not ask for the next session with a refresh token that is marked", async () => {
    const { next, refresh, sent } = await goingOn();
    const { paths } = await visit([{ name: NEVER, value: tagOf(refresh) }, ...sent], { known: [next], fetch: ofNext });
    assert.deepEqual(paths, ["token"]);
  });
  it("keeps the marks an earlier visit left", async () => {
    const session = await supabase.issue("a", "expired");
    const { writes } = await visit([session, { name: NEVER, value: "earlier" }], { answer });
    assert.ok(lines(writes, NEVER)[0]!.value.endsWith(".earlier"));
  });
});

describe("an older copy of the session read says nobody when", () => {
  const refusedRenewal: Answer = (path) => (path === "token" ? refused() : undefined);
  const copies = async () => [await supabase.issue("a", "live", { life: 60, iat: now() - 7200 }), await supabase.issue("a", "expired", { ago: 10, iat: now() - 70 })] as const;
  /** The cookie of `session`, saying that it runs out in `seconds`, whatever its token says. */
  const saying = (session: HeldSession, seconds: number): Cookie => {
    const stored = storedSessions([session.cookies], SUPABASE_URL)[0]!;
    return { name: COOKIE_NAME, value: JSON.stringify({ ...JSON.parse(cookieValueOf(stored)), expires_at: now() + seconds }) };
  };

  it("no renewal of the one read failed: its token has run out and its cookie says it has not", async () => {
    const [older, newest] = await copies();
    const { who, paths } = await visit([...await keptOf(older), saying(newest, 3600)], { known: [older, newest], answer: refusedRenewal });
    assert.deepEqual([who, paths], [undefined, []]);
  });
  it("the one read has a token still good, which does not verify", async () => {
    const older = await supabase.issue("a", "live", { life: 60, iat: now() - 7200 });
    const other = await makeKey();
    const token = await signToken(other, { session_id: "a", exp: now() + 70, iat: now() - 10 });
    await giveKeys();
    supabase.start([older], "families");
    const { client } = clientWith([...await keptOf(older), ...cookiesOf(token, { refresh_token: "refresh-unknown-key", expires_at: now() + 70 })], {
      answer: (path) => (path === "token" ? refused() : path === "user" ? json(500, { code: "unexpected_failure", message: "" }) : undefined),
    });
    assert.equal((await client.auth.getClaims()).data?.claims.session_id, undefined);
  });
});

describe("of several older copies with a good token", () => {
  it("the one that runs out last says who is visiting", async () => {
    const [short, long, newest] = [
      await supabase.issue("a", "live", { life: 40, iat: now() - 7200 }), await supabase.issue("a", "live", { life: 80, iat: now() - 7100 }),
      await supabase.issue("a", "expired", { ago: 10, iat: now() - 70 })];
    supabase.start([short, long, newest], "families");
    const { client } = clientWith([...await keptOf(long), ...short.cookies, ...newest.cookies], { answer: (path) => (path === "token" ? refused() : undefined) });
    assert.equal((await client.auth.getClaims()).data?.claims.exp, now() + 80);
  });
});

describe("two copies that Supabase gave the same refresh token, as when it is asked with the one before", () => {
  it("the older one, the last cookie, is still the one read", async () => {
    const first = await supabase.issue("a", "expired");
    supabase.start([first], "families");
    const renewed = async () => {
      const its = clientWith(first.cookies, { domain: "" });
      await its.client.auth.getClaims();
      return { cookies: after(first.cookies, its.writes).filter(({ name }) => name === COOKIE_NAME), exp: (await its.client.auth.getClaims()).data!.claims.exp };
    };
    const older = await renewed();
    mock.timers.tick(10_000);
    const newer = await renewed();
    mock.timers.tick(3530_000);
    const { client } = clientWith([...newer.cookies, ...older.cookies], { domain: "", answer: (path) => (path === "token" ? refused() : undefined) });
    assert.equal((await client.auth.getClaims()).data?.claims.exp, older.exp);
  });
});
