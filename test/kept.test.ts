// What a visit does with the sessions it takes from the session cookies: which ones it ends, which it
// keeps and in what, how many calls that is, and that nothing of it reaches the visitor. From every
// state of two sessions it is in `sign-out-visits`, and over many renewals in `sign-out-renewals`.
import assert from "node:assert/strict";
import { after, before, describe, it, mock } from "node:test";
import { createSessionClient, lengthOf, MAX_KEPT_LENGTH, MAX_OTHER_SESSIONS, type CookieStore } from "../src/client.ts";
import { keptSessions, storedSessions, type Cookie } from "../src/stored-session.ts";
import { COOKIE_NAME, forge, hang, json, memoryStore, sessionsAtSupabase, SUPABASE_URL, testConfig, type HeldSession } from "./helpers.ts";

const supabase = await sessionsAtSupabase();
const KEPT = `${COOKIE_NAME}-kept-`;
const LIMIT = 600; // The time limit, in the tests that reach it.
type Answer = (path: string) => Response | undefined | Promise<Response | undefined>;
before(() => void mock.method(console, "error", () => {})); // supabase-js prints each renewal that fails.
after(() => mock.restoreAll());

interface VisitOptions {
  /** What Supabase answers instead, to the calls it is given for. */
  answer?: Answer;
  store?: Partial<CookieStore>;
  domain?: string;
  /** The sessions Supabase knows, when they are not the ones sent. */
  known?: HeldSession[];
  timeoutMs?: number;
}

/** Reads who is visiting with a client that sees `sent`, whose last cookie is the one it works with. */
async function visit(sent: HeldSession[] | Cookie[], { answer, store: more, domain = ".moilolon.com", known, timeoutMs }: VisitOptions = {}) {
  const sessions = known ?? (sent as HeldSession[]);
  supabase.start(sessions, "families");
  const cookies = (sent as (HeldSession | Cookie)[]).flatMap((one) => ("cookies" in one ? one.cookies : [one]));
  const last = new Map(cookies.map(({ name, value }) => [name, value]));
  const { store, writes } = memoryStore([...last].map(([name, value]) => ({ name, value })));
  const paths: string[] = [];
  const { client } = createSessionClient(
    testConfig(domain ? { AUTH_COOKIE_DOMAIN: domain } : {}),
    { ...store, seen: async () => [cookies], ...more },
    {
      timeoutMs,
      fetch: async (input, init) => {
        const path = new URL(String(input)).pathname.replace("/auth/v1/", "");
        if (!path.includes("jwks")) paths.push(path);
        return (await answer?.(path)) ?? supabase.fetch(input, init);
      },
    },
  );
  const start = performance.now();
  const { data } = await client.auth.getClaims();
  const took = performance.now() - start;
  const kept = writes.filter(({ name, value }) => name.startsWith(KEPT) && value);
  return { client, kept, writes, paths, took, who: data?.claims.session_id as string | undefined };
}
const idsOf = (kept: Cookie[]) => keptSessions([kept], SUPABASE_URL).map(({ id }) => id);

const [a, b, dead, over] = [
  await supabase.issue("a", "expired"),
  await supabase.issue("b", "live"),
  await supabase.issue("b", "dead"),
  await supabase.issue("a", "dead"),
];
const [expiredB, theirs] = [await supabase.issue("b", "expired", { ago: 90 }), await supabase.issue("b", "live", { user: "someone-else" })];

describe("a visit that takes the cookies of another session", () => {
  it("ends it, with one call or, when its token has expired, two", async () => {
    for (const [other, calls] of [[b, ["logout"]], [expiredB, ["token", "logout"]]] as const) {
      const { kept, paths, who } = await visit([other, a]);
      assert.deepEqual([who, kept, paths, supabase.revoked], ["a", [], ["token", ...calls], ["b"]]);
    }
  });

  it("keeps none that Supabase says is over", async () => {
    for (const sent of [[dead, a], [dead, over], [await supabase.issue("a", "dead", { ago: 4000 }), over]]) {
      const { kept, paths } = await visit(sent);
      assert.deepEqual([kept, paths, supabase.revoked], [[], ["token", "token"], []]);
    }
  });

  // Whoever can plant a cookie may plant a session of their own, or one that is refused.
  it("only asks about the one of somebody else, or beside one that is over, and keeps it", async () => {
    for (const sent of [[theirs, a], [b, over], [b, ...forge(b, -30)]]) {
      const known = sent.filter((one) => "id" in one);
      const { kept, paths } = await visit(sent.flatMap((one) => ("cookies" in one ? one.cookies : [one])), { known });
      assert.deepEqual([idsOf(kept), paths, supabase.revoked], [["b"], ["token", "user"], []]);
    }
    // With its new tokens, when it had to renew it to know.
    const { kept } = await visit([expiredB, over]);
    const [one] = keptSessions([kept], SUPABASE_URL);
    assert.notEqual(one?.accessToken, expiredB.token);
    assert.deepEqual([one?.id, supabase.idOf(one?.accessToken)], ["b", "b"]);
  });

  it("asks only about the newest version of one, as an old refresh token would end it", async () => {
    const older = await supabase.issue("b", "expired", { ago: 4000 });
    const { kept, paths } = await visit([...older.cookies, ...expiredB.cookies, ...forge(b, -30)], { known: [expiredB] });
    assert.deepEqual([paths, supabase.valid.has("b"), idsOf(kept)], [["token", "token", "user"], true, ["b", "b"]]);
    // When it ends that one, the older ones are over with it.
    const renewed = await visit([...older.cookies, ...expiredB.cookies, ...a.cookies], { known: [a, expiredB] });
    assert.deepEqual([renewed.paths, renewed.kept, supabase.revoked], [["token", "token", "logout"], [], ["b"]]);
  });

  it("asks nothing, and keeps it, when it may not lose it or cannot tell", async () => {
    // Through `cookies()`, when the one read is over, the other may still be there.
    const store = { keepsHostOnly: true };
    const exception = await visit([b, over], { store });
    assert.deepEqual([idsOf(exception.kept), exception.paths], [["b"], ["token"]]);
    assert.ok(exception.writes.every(({ name }) => !name.endsWith(" ")));
    // When it is renewed the browser goes on with it, and only with it.
    const renewed = await visit([b, a], { store });
    assert.deepEqual([renewed.kept, renewed.paths], [[], ["token", "logout"]]);
    assert.ok(renewed.writes.some(({ name, value }) => name === `${COOKIE_NAME} ` && value === ""));
    // Without a domain, the other one is of a domain this site does not write.
    const noDomain = await visit([b, a], { domain: "" });
    assert.deepEqual([idsOf(noDomain.kept), noDomain.paths], [["b"], ["token"]]);
  });

  it("asks nothing and keeps nothing where nothing can be written, as in a server component", async () => {
    const { kept, paths, who } = await visit([b, a], { store: { setAll: () => false } });
    assert.deepEqual([kept, paths, who, supabase.revoked], [[], ["token"], "a", []]);
  });

  it("a visit that drops none makes no more calls and writes no more", async () => {
    const older = await supabase.issue("a", "expired", { ago: 4000 });
    for (const sent of [[a], [older, a]]) {
      const { paths, writes } = await visit(sent);
      assert.deepEqual([paths, writes.map(({ name }) => name)], [["token"], [COOKIE_NAME]]);
    }
  });
});

describe("when what a visit asks fails", () => {
  const failures: Record<string, () => Response | Promise<Response>> = {
    "a 429": () => json(429, { code: "over_request_rate_limit" }),
    "a 500": () => json(500, {}),
    "a 403 of a hook": () => json(403, { code: "unknown" }),
    "a bad_jwt": () => json(403, { code: "bad_jwt" }),
    "no JSON": () => new Response("<h1>Hello</h1>", { status: 404 }),
    "the network": () => { throw new TypeError("fetch failed"); },
    "something else that is thrown": () => { throw { toString: null }; },
    "no answer": hang,
  };
  for (const [what, fails] of Object.entries(failures)) {
    it(`${what}: the visitor is the same, waits for one time limit at most, and the session is kept`, async () => {
      for (const sent of [[b, a], [expiredB, a], [theirs, a], [b, over]]) {
        let renewals = 0;
        // Every call after the renewal of the one read.
        const { kept, took, who } = await visit(sent, { timeoutMs: LIMIT, answer: (path) => (path === "token" && renewals++ === 0 || path.includes("jwks") ? undefined : fails()) });
        assert.equal(who, sent[1] === a ? "a" : undefined);
        assert.deepEqual([idsOf(kept), supabase.revoked], [["b"], []]);
        assert.ok(took < LIMIT * 2, `${took} ms`);
      }
    });
  }

  it("a renewal that takes most of the limit leaves only the rest of it", async () => {
    let renewals = 0;
    const answer: Answer = async (path) => {
      if (path === "logout") return hang();
      if (path === "token" && renewals++ === 0) await new Promise((resolve) => setTimeout(resolve, LIMIT * 0.7));
      return undefined;
    };
    const { kept, took, who } = await visit([b, a], { answer, timeoutMs: LIMIT });
    assert.deepEqual([who, idsOf(kept)], ["a", ["b"]]);
    assert.ok(took < LIMIT * 1.6, `${took} ms`);
  });

  it("two calls for one session share the limit", async () => {
    let renewals = 0;
    const answer: Answer = async (path) => {
      if (path === "logout") return hang();
      if (path === "token" && renewals++ === 1) await new Promise((resolve) => setTimeout(resolve, LIMIT * 0.8));
      return undefined;
    };
    const { kept, took, who } = await visit([expiredB, a], { answer, timeoutMs: LIMIT });
    assert.deepEqual([who, idsOf(kept)], ["a", ["b"]]);
    assert.ok(took < LIMIT * 1.5, `${took} ms`);
  });
});

describe("the cookie that keeps a session", () => {
  const failing: Answer = (path) => (path === "logout" || path === "user" ? json(500, {}) : undefined);

  it("has its two tokens and the attributes and the lifetime of a session cookie, and is not read", async () => {
    const { kept, writes } = await visit([b, a], { answer: failing });
    const [session] = storedSessions([b.cookies], SUPABASE_URL);
    assert.deepEqual(kept.map(({ value }) => value), [`${session?.accessToken}.${session?.refreshToken}`]);
    assert.match(kept[0]?.name ?? "", /-kept-[0-9a-f]{16}$/);
    assert.deepEqual(kept[0]?.options, writes.find(({ name, value }) => name === COOKIE_NAME && value)?.options);
    assert.equal(kept[0]?.options.maxAge, 400 * 24 * 60 * 60);
    assert.deepEqual(storedSessions([kept], SUPABASE_URL), []);
    // Alone, it is nobody and asks for nothing.
    const alone = await visit(kept, { known: [b] });
    assert.deepEqual([alone.who, alone.paths, alone.writes], [undefined, [], []]);
    // The next visit finds it there, and does not write it again.
    const next = await visit([...b.cookies, ...kept, ...a.cookies], { known: [a, b], answer: failing });
    assert.deepEqual(next.kept, []);
    // When that session is the one renewed, or is ended, it is removed.
    for (const [known, sent] of [[expiredB, [...kept, ...expiredB.cookies]], [b, [...b.cookies, ...kept, ...a.cookies]]] as const) {
      const { writes } = await visit([...sent], { known: [a, known] });
      assert.ok(writes.some(({ name, value }) => name === kept[0]?.name && value === ""));
    }
  });

  it("is in chunks when it is long", async () => {
    const long = await supabase.issue("b", "live", { pad: 2100 });
    const { kept } = await visit([long, over]);
    assert.deepEqual(kept.map(({ name }) => name.slice(-2)), [".0", ".1"]);
    assert.ok(kept.every(({ value }) => value.length <= 3180));
    assert.deepEqual(idsOf(kept), ["b"]);
  });

  it("with any number of sessions, they fit in the limit with the ones kept before, and it says that some do not", async () => {
    const many = await Promise.all(Array.from({ length: 12 }, (_, i) => supabase.issue(`${i}`, "expired", { ago: 100 + i })));
    // As many calls as it can make: two for each of the first ones.
    const { kept, paths } = await visit([...many, a], { answer: failing });
    assert.equal(paths.length, 1 + 2 * MAX_OTHER_SESSIONS);
    assert.equal(kept.at(-1)?.name, `${KEPT}more`);
    assert.ok(kept.length > 3 && lengthOf(kept) <= MAX_KEPT_LENGTH, `${lengthOf(kept)}`);
    const again = await visit([...many.flatMap(({ cookies }) => cookies), ...kept, ...a.cookies], { known: [a, ...many], answer: failing });
    assert.ok(lengthOf(again.kept) + lengthOf(kept.slice(0, -1)) <= MAX_KEPT_LENGTH);
    // Those it ends take no place.
    const ended = await visit([...many.slice(0, MAX_OTHER_SESSIONS), a]);
    assert.deepEqual([ended.kept, supabase.revoked.length], [[], MAX_OTHER_SESSIONS]);
  });
});

it("a sign-in ends and keeps nothing of the session it replaces: it is no visit", async () => {
  const [session] = storedSessions([(await supabase.issue("c", "live")).cookies], SUPABASE_URL);
  const answer = { access_token: session?.accessToken, refresh_token: session?.refreshToken, token_type: "bearer", expires_in: 3600, user: { id: "x" } };
  const { client, writes, paths } = await visit([b], { answer: (path) => (path === "token" ? json(200, answer) : undefined) });
  await client.auth.signInWithPassword({ email: "someone@example.com", password: "x" });
  assert.deepEqual([paths, writes.map(({ name }) => name)], [["token"], [COOKIE_NAME]]);
});
