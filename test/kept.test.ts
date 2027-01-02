// What a visit does with the sessions it takes from the session cookies: which one the visitor goes on
// with, which it ends, which it keeps and in what, and how many calls that is. From every state of two
// sessions it is in `sign-out-visits`, over many renewals in `sign-out-renewals` and with two hosts in
// `sign-out-hosts`.
import assert from "node:assert/strict";
import { after, before, describe, it, mock } from "node:test";
import { AUTH_TIMEOUT_MS, MAX_OTHER_SESSIONS, MAX_SESSIONS } from "../src/client.ts";
import { readVisitor, UNKNOWN } from "../src/session.ts";
import { lengthOf, MAX_KEPT_LENGTH } from "../src/keep.ts";
import { cookieValueOf, keptCookiesOf, keptSessions, storedSessions, type Cookie } from "../src/stored-session.ts";
import { COOKIE_NAME, cookiesOf, forge, forgetKeys, giveKeys, hang, json, standStill, SUPABASE_URL, timed, waiting, type HeldSession, type TestKey } from "./helpers.ts";
import { clientWith, idsOf, KEPT, ofDomain, SIGNED_OUT, SOMEONE_ELSE, supabase, visit, type Answer } from "./visit-harness.ts";

standStill();

before(() => void mock.method(console, "error", () => {})); // supabase-js prints each renewal that fails.
after(() => mock.restoreAll());

const [a, b, dead, over] = [
  await supabase.issue("a", "expired"),
  await supabase.issue("b", "live"),
  await supabase.issue("b", "dead"),
  await supabase.issue("a", "dead"),
];
const [expiredB, theirs] = [await supabase.issue("b", "expired", { ago: 90 }), await supabase.issue("b", "live", { user: SOMEONE_ELSE })];
const [lower, lowerTheirs] = [await supabase.issue("a", "live"), await supabase.issue("a", "live", { user: SOMEONE_ELSE })];
const [closed, closedLower] = [await supabase.issue("b", "closed"), await supabase.issue("a", "closed")];

describe("a visit that takes the cookies of another session", () => {
  // [the one read, the other, the call about the other, what is kept besides the one read, what ends]
  const cases: [HeldSession, HeldSession, string[], string[], string[]][] = [
    [expiredB, lower, ["logout"], [], ["a"]],
    [a, b, ["user"], ["b"], []],
    [a, theirs, ["user"], ["b"], []],
    [expiredB, lowerTheirs, ["user"], ["a"], []],
    [a, expiredB, [], ["b"], []],
    [expiredB, a, [], ["a"], []],
    [a, closed, ["user"], [], []],
    [expiredB, closedLower, ["logout"], [], []],
  ];
  it("ends it if its id is the lesser one, its token is good and it is of the same person, or keeps it", async () => {
    for (const [read, other, calls, keeps, ends] of cases) {
      const what = `${read.id}, then ${other.kind} ${other.id} of ${other.user}`;
      const { kept, paths, who } = await visit([other, read]);
      assert.deepEqual([who, paths, supabase.revoked], [read.id, ["token", ...calls], ends], what);
      // The one read is kept too: another host may write over the cookie of the domain.
      assert.deepEqual(idsOf(kept).sort(), [read.id, ...keeps].sort(), what);
      const copy = keptSessions([kept], SUPABASE_URL).find(({ id }) => id === read.id);
      assert.ok(copy && !supabase.isSpent(copy.refreshToken) && supabase.isPair(copy), what);
    }
  });

  it("asks about eight at most", async () => {
    const many = await Promise.all(Array.from({ length: 12 }, (_, i) => supabase.issue(`${i}`, "live")));
    const { paths } = await visit([...many, a]);
    assert.deepEqual([paths.length, supabase.revoked.length, supabase.valid.size], [9, 8, 5]);
  });

  it("keeps it, and the visitor is the same, when what it asks fails", async () => {
    const failures: Record<string, () => Response | Promise<Response>> = {
      "a 429": () => json(429, { code: "over_request_rate_limit" }),
      "a 500": () => json(500, {}),
      "a 403 of a hook": () => json(403, { code: "unknown" }),
      "no JSON": () => new Response("<h1>Hello</h1>", { status: 404 }),
      // Of somebody in between: Supabase says that a session is over with a 204, and of a user who it is.
      "a 200 of a page": () => new Response("<h1>Hello</h1>"),
      "a 200 with no user": () => json(200, {}),
      "the network": () => { throw new TypeError("fetch failed"); },
      "no answer": hang,
    };
    for (const [what, fails] of Object.entries(failures)) {
      for (const [read, other] of [[expiredB, lower], [a, theirs]] as const) {
        const { kept, who, took } = await visit([other, read], { answer: (path) => (path === "logout" || path === "user" ? fails() : undefined) });
        assert.deepEqual([who, idsOf(kept).sort(), supabase.revoked], [read.id, ["a", "b"], []], what);
        assert.ok(took <= AUTH_TIMEOUT_MS, `${what}: ${took} ms`);
      }
    }
  });

  it("that drops none makes no more calls and writes no more", async () => {
    const older = await supabase.issue("a", "expired", { ago: 4000 });
    // But for an older copy, once a mark says which cookie is of the domain: that one goes, or it would
    // stay in the cookie of this host alone.
    const cases = [[[ofDomain(a)], [COOKIE_NAME], 0], [[older, ofDomain(a)], [COOKIE_NAME, `${COOKIE_NAME} `], 0], [[a], [COOKIE_NAME], 1], [[older, a], [COOKIE_NAME], 1]] as const;
    for (const [sent, written, copies] of cases) {
      const { paths, writes, kept } = await visit([...sent], { known: [older, a] });
      assert.deepEqual([paths, writes.filter(({ name }) => !name.startsWith(KEPT)).map(({ name }) => name)], [["token"], written]);
      // The first time it is written for the domain the other hosts may not know of it yet.
      assert.deepEqual(idsOf(kept), copies ? ["a"] : []);
    }
  });

  it("removes the copy it kept once it is not the newest, and writes another one only beside another session", async () => {
    const older = await supabase.issue("a", "expired", { ago: 4000 });
    const copy = await keptCookiesOf(storedSessions([older.cookies], SUPABASE_URL)[0]!, SUPABASE_URL);
    const { writes } = await visit([...copy, ofDomain(a)], { known: [older, a] });
    assert.deepEqual(writes.filter(({ name }) => name.startsWith(KEPT)).map(({ name, value }) => [name, value]), [[copy[0]?.name, ""]]);
  });

  it("keeps it where it may not lose it, and no copy", async () => {
    // Through `cookies()`, when the one read is over, the other may still be there.
    const store = { keepsHostOnly: true };
    const exception = await visit([theirs, over], { store });
    assert.deepEqual([idsOf(exception.kept), exception.paths], [["b"], ["token"]]);
    assert.ok(exception.writes.every(({ name }) => !name.endsWith(" ")));
    // When it is renewed the browser goes on with it, and only with it.
    const renewed = await visit([b, ofDomain(a)], { store, known: [a, b] });
    assert.ok(renewed.writes.some(({ name, value }) => name === `${COOKIE_NAME} ` && value === ""));
    // Without a domain, the other one is of a domain this site does not write.
    const noDomain = await visit([b, a], { domain: "" });
    assert.deepEqual([idsOf(noDomain.kept), noDomain.paths], [["b"], ["token"]]);
  });

  it("keeps nothing where nothing can be written, as in a server component", async () => {
    const { kept, paths, who } = await visit([b, a], { store: { setAll: () => false } });
    assert.deepEqual([kept, paths, who, supabase.revoked], [[], ["token"], "a", []]);
  });

  // Supabase ends a session when an old refresh token of it comes back.
  it("does not send an old refresh token of the visitor that is planted beside a token of somebody else", async () => {
    const [older, newer] = [await supabase.issue("a", "expired", { ago: 4000 }), a];
    const [mine, other] = [older, theirs].map(({ cookies }) => storedSessions([cookies], SUPABASE_URL)[0]!);
    const expiredTheirs = storedSessions([(await supabase.issue("b", "expired", { user: SOMEONE_ELSE })).cookies], SUPABASE_URL)[0]!;
    for (const token of [other!, expiredTheirs]) {
      const planted = { name: COOKIE_NAME, value: cookieValueOf({ ...token, refreshToken: mine!.refreshToken }) };
      const { who, paths } = await visit([planted, ...newer.cookies], { known: [await supabase.issue("a", "expired", { ago: 9000 }), older, newer, theirs] });
      assert.deepEqual([who, paths, supabase.valid.has("a")], ["a", token === other ? ["token", "user"] : ["token"], true]);
    }
  });
});

describe("the session the visitor goes on with", () => {
  it("is, of two copies of one, the newest that Supabase signed, wherever it is", async () => {
    const [oldest, older] = [await supabase.issue("a", "expired", { ago: 9000 }), await supabase.issue("a", "expired", { ago: 4000 })];
    const { kept } = await visit([b, a]);
    const copy = kept.filter((cookie) => idsOf([cookie])[0] === "a");
    // As another host left them: in the other cookie, or only kept.
    const live = await supabase.issue("a", "live");
    for (const [sent, calls] of [[[a, oldest], ["token"]], [[live, oldest], []]] as const) {
      const { who, paths } = await visit([...sent], { known: [oldest, older, sent[0]] });
      assert.deepEqual([who, paths, supabase.valid.has("a")], ["a", calls, true]);
    }
    supabase.start([a, b], "families");
    const { client, paths } = clientWith([...copy, ...oldest.cookies]);
    assert.deepEqual([(await client.auth.getClaims()).data?.claims.session_id, paths], ["a", []]);
  });

  // Supabase takes the refresh token before the last one, and another host may be sending it now.
  it("is the older of two copies when both need a renewal, unless the newer one is of the whole domain", async () => {
    const older = await supabase.issue("a", "expired", { ago: 4000 });
    const mine = storedSessions([a.cookies], SUPABASE_URL)[0]!;
    // As a kept copy is: with two hosts at once, the cookie of the domain may be of the one that ended first.
    const copy = await keptCookiesOf(mine, SUPABASE_URL);
    const between = await supabase.issue("a", "expired", { ago: 2000 });
    for (const [newer, isOlderSent, known] of [
      [a.cookies, true, [older, a]],
      [[ofDomain(a)], false, [older, a]],
      [copy, false, [older, a]],
      [[...copy, ofDomain(between)], false, [older, between, a]],
      [[...copy, ...a.cookies], false, [older, a]],
    ] as const) {
      const { who, writes, paths } = await visit([...newer, ...older.cookies], { known: [...known] });
      const renewed = storedSessions([writes.filter(({ name }) => !name.endsWith(" "))], SUPABASE_URL)[0]!;
      // To the older one Supabase gives the refresh token it gave before.
      assert.deepEqual([who, paths, renewed.refreshToken === mine.refreshToken, renewed.isOfDomain], ["a", ["token"], isOlderSent, true]);
    }
  });

  // The life the project gives its tokens may have changed between the copies. Each was renewed as soon as it could be, with
  // 90 s left, which is when three come closest together. `lives` has that of each one, in minutes.
  const copies = (lives: readonly number[], late = 0) => {
    const issuedAt = lives.map((_, i) => lives.slice(0, i).reduce((sum, life) => sum + life * 60 - 90, i && late));
    const end = issuedAt.at(-1)! + lives.at(-1)! * 60 + 60; // The newest ran out a minute ago.
    return Promise.all(lives.map((life, i) => supabase.issue("a", "expired", { life: life * 60, ago: end - issuedAt[i]! - life * 60 })));
  };
  const refreshOf = (cookies: Cookie[]) => storedSessions([cookies.filter(({ name }) => !name.endsWith(" "))], SUPABASE_URL)[0]?.refreshToken;
  const allLives = [[60, 60, 60], [10, 10, 10], [60, 10, 10], [10, 60, 60], [60, 60, 10], [10, 10, 60], [60, 30, 10], [10, 30, 60]] as const;
  for (const domain of [".moilolon.com", ""]) for (const hasMark of [false, true]) {
    const where = `${hasMark ? "with" : "without"} the mark, ${domain ? "with" : "without"} AUTH_COOKIE_DOMAIN`;
    const written = (one: HeldSession) => (hasMark ? [ofDomain(one)] : one.cookies);

    for (const lives of allLives) it(`is never the older one when another was issued between: tokens of ${lives.join(", then ")} minutes, ${where}`, async () => {
      const [first, between, last] = await copies(lives);
      const { who, paths } = await visit([...written(last!), ...first!.cookies], { domain, known: [first!, between!, last!] });
      assert.deepEqual([who, paths, supabase.valid.has("a")], ["a", ["token"], true]);
    });

    // As late as it may be: a second more, and one could have been issued between.
    for (const lives of [[60, 60], [10, 10], [60, 10], [10, 60]] as const) it(`is the ${hasMark ? "newer" : "older"} one when nothing was issued between: tokens of ${lives.join(", then ")} minutes, ${where}`, async () => {
      const most = Math.min(...lives) * 60 - 90;
      for (const [late, isNext] of [[0, true], [most - 1, true], [most, false]] as const) {
        const [older, newer] = await copies(lives, late);
        const { who, paths, writes } = await visit([...written(newer!), ...older!.cookies], { domain, known: [older!, newer!] });
        const isOlderSent = refreshOf(writes) === refreshOf(newer!.cookies);
        assert.deepEqual([who, paths, isOlderSent], ["a", ["token"], isNext && !hasMark], `${late} s late`);
      }
    });
  }

  const keep = (cookies: Cookie[]) => keptCookiesOf(storedSessions([cookies], SUPABASE_URL)[0]!, SUPABASE_URL);
  const signedIn = { name: `${COOKIE_NAME}-signed-in`, value: "a" };

  // The life of the tokens went from an hour to ten minutes, and R1 was renewed long before its time: it runs out after the
  // two that came later. By `now`, in seconds since R1 was given: at 3,700 all have run out, at 1,800 all but R1.
  describe("when an older copy runs out last", () => {
    const issue = (now: number, more: object = {}) => Promise.all(([[0, 3600], [600, 600], [1110, 600]] as const).map(([at, life]) =>
      supabase.issue("a", "expired", { life, ago: now - at - life, ...more })));
    type Ways = Record<string, (r1: HeldSession, r3: HeldSession) => Cookie[] | Promise<Cookie[]>>;
    const newestSent: Ways = {
      "both with the mark, the newest the last": (r1, r3) => [ofDomain(r1), ofDomain(r3)],
      "the older one kept, the newest with the mark": async (r1, r3) => [...(await keep(r1.cookies)), ofDomain(r3)],
      "the newest with the mark, the older one the last": (r1, r3) => [ofDomain(r3), ...r1.cookies],
      "the older one with the mark, the newest the last": (r1, r3) => [ofDomain(r1), ...r3.cookies],
      "the newest kept, the older one the last": async (r1, r3) => [...(await keep(r3.cookies)), ...r1.cookies],
      "both kept, of the last sign-in, under somebody else": async (r1, r3) => [signedIn, ...(await keep(r1.cookies)), ...(await keep(r3.cookies)), ...theirs.cookies],
    };
    for (const [what, sent] of Object.entries(newestSent)) {
      it(`is the one issued last once all need a renewal: ${what}`, async () => {
        const [r1, r2, r3] = await issue(3700);
        const { who, paths } = await visit(await sent(r1!, r3!), { known: [r1!, r2!, r3!, theirs] });
        assert.deepEqual([who, paths[0], supabase.valid.has("a")], ["a", "token", true]);
        // With less left than supabase-js renews a token with, too.
        const [s1, s2, s3] = await issue(3550);
        const soon = await visit(await sent(s1!, s3!), { known: [s1!, s2!, s3!, theirs] });
        assert.deepEqual([soon.who, soon.paths[0], supabase.valid.has("a")], ["a", "token", true]);
      });

      it(`is the one with a token still good, with no renewal, while there is one: ${what}`, async () => {
        const [r1, r2, r3] = await issue(1800);
        for (const answer of [undefined, hang]) {
          const { who, paths, writes } = await visit(await sent(r1!, r3!), { known: [r1!, r2!, r3!, theirs], answer });
          assert.deepEqual([who, paths, writes], ["a", [], []]);
        }
      });
    }

    it("is the one issued last of two with a token still good", async () => {
      const [r1, r2] = await issue(700);
      const { client, writes } = await visit([ofDomain(r2!), ...r1!.cookies], { known: [r1!, r2!] });
      assert.equal((await client.auth.getSession()).data.session?.access_token, r2!.token);
      assert.deepEqual(writes, []);
    });

    it("does not give way to the older one when its renewal is refused for no reason of the session", async () => {
      const [r1, r2] = await issue(700);
      const { client, writes } = await visit([ofDomain(r2!), ...r1!.cookies], { known: [r1!, r2!], answer: () => json(429, { code: "over_request_rate_limit" }) });
      assert.ok((await client.auth.refreshSession()).error);
      assert.deepEqual(writes, []);
    });

    it("is the one issued last also when the visitor goes on with that session, as the one read is over", async () => {
      const [r1, r2, r3] = await issue(3700);
      const ended = await supabase.issue("b", "dead");
      const { who, paths } = await visit([...(await keep(r1!.cookies)), ...(await keep(r3!.cookies)), ofDomain(ended)], { known: [r1!, r2!, r3!] });
      assert.deepEqual([who, paths, supabase.valid.has("a")], ["a", ["token", "token"], true]);
    });

    it("signs out with the one issued last first, so no error says that the session may go on", async () => {
      const [r1, r2, r3] = await issue(3700);
      for (const sent of [[ofDomain(r3!), ...r1!.cookies], [ofDomain(r1!), ofDomain(r3!)], [...r1!.cookies, ofDomain(r3!), ...theirs.cookies], [...r1!.cookies, ...(await keep(r3!.cookies)), ...theirs.cookies]]) {
        supabase.start([r1!, r2!, r3!, theirs], "families");
        const { client } = clientWith(sent);
        assert.equal((await client.auth.signOut({ scope: "local" })).error, null);
        assert.equal(supabase.valid.has("a"), false);
      }
    });

    // With more than it asks for one by one, one copy of each session is asked for before any other copy, and here there is no
    // room for another: the older one, two behind, would end the session with an error.
    it("signs out with the one issued last of each session when there are more than it asks for one by one", async () => {
      const [r1, r2, r3] = await issue(3700);
      const others = await Promise.all(Array.from({ length: MAX_SESSIONS }, (_, i) => supabase.issue(`other ${i}`, "live")));
      supabase.start([r1!, r2!, r3!, ...others], "families");
      const { client } = clientWith([r1!, r3!, ...others].flatMap(({ cookies }) => cookies));
      const { value: { error } } = await timed(() => client.auth.signOut({ scope: "local" }));
      assert.deepEqual([error, supabase.valid.size], [null, 0]);
    });

    // Copies of a session given at those seconds, with those lives, as they are at `now`.
    const copiesAt = (now: number, given: [number, number][]) => Promise.all(given.map(([at, life]) => supabase.issue("a", "expired", { life, ago: now - at - life })));

    it("is the one issued last of those newer than the one read, and not the one of them that runs out last", async () => {
      const [r0, r1, r2, r3] = await copiesAt(4200, [[0, 600], [510, 3600], [1100, 600], [1610, 600]]);
      const { who, paths } = await visit([...(await keep(r1!.cookies)), ofDomain(r3!), ...r0!.cookies], { known: [r0!, r1!, r2!, r3!] });
      assert.deepEqual([who, paths[0], supabase.valid.has("a")], ["a", "token", true]);
    });

    // By their times the first and the last may be next to each other, and then the older is sent. Here the browser has the
    // one in between.
    for (const [what, now, given] of [
      ["runs out last", 4200, [[0, 600], [510, 3600], [1000, 600]]],
      ["lasts the same", 5000, [[0, 3600], [200, 3600], [400, 3600]]],
    ] as [string, number, [number, number][]][]) {
      it(`is the one issued last when the browser has the one in between, which ${what}`, async () => {
        const [r1, r2, r3] = await copiesAt(now, given);
        const sent = [...(await keep(r2!.cookies)), ...r3!.cookies, ...r1!.cookies];
        for (const domain of [undefined, ""]) {
          const { who, paths } = await visit(sent, { known: [r1!, r2!, r3!], domain });
          assert.deepEqual([who, paths[0], supabase.valid.has("a")], ["a", "token", true]);
        }
      });
    }

    it("is not the newer one for a forged copy that says to be in between", async () => {
      const [r1, r2] = await copiesAt(4200, [[0, 600], [510, 600]]);
      const forged = forge(r1!, -60, { iat: Math.floor(Date.now() / 1000) - 4000 });
      const { client } = await visit([...forged, ...r2!.cookies, ...r1!.cookies], { known: [r1!, r2!] });
      // The older one was sent, so Supabase gives the refresh token of the newer: the other hosts may send theirs too.
      assert.equal((await client.auth.getSession()).data.session?.refresh_token, refreshOf(r2!.cookies));
    });

    // As when a host sent the older one, and Supabase gave the last refresh token again.
    for (const which of ["newer", "older"] as const) {
      it(`is not the newer one for another copy with the refresh token of the ${which} one, which is not in between`, async () => {
        const [older, newer] = [await supabase.issue("a", "expired", { ago: 4000 }), await supabase.issue("a", "expired", { ago: 450 })];
        const again = await supabase.issue("a", "expired", { ago: which === "newer" ? 460 : 3990 });
        const twin = cookiesOf(again.token, { refresh_token: refreshOf((which === "newer" ? newer : older).cookies), user: { id: again.user } });
        const { client } = await visit([...(await keep(twin)), ...newer.cookies, ...older.cookies], { known: [again, older, newer], domain: "" });
        assert.equal((await client.auth.getSession()).data.session?.refresh_token, refreshOf(newer.cookies));
      });
    }

    it("is the one issued last when they run out at once", async () => {
      const [r1, r2, r3] = await copiesAt(4300, [[0, 3600], [1000, 600], [3000, 600]]);
      const { who } = await visit([...(await keep(r3!.cookies)), ...r1!.cookies], { known: [r1!, r2!, r3!] });
      assert.deepEqual([who, supabase.valid.has("a")], ["a", true]);
    });

    // The older one was sent, as every host may have it, and the newer has less than 90 s left: it needs a renewal too.
    // It is not written, and its token still serves.
    it("serves, when the renewal of an older one that ran out is refused, though it is about to need another", async () => {
      const [older, newer] = await copiesAt(7000, [[0, 3600], [3460, 3600]]);
      const answer: Answer = (path) => (path === "token" ? json(429, { code: "over_request_rate_limit" }) : undefined);
      const { who, paths, writes } = await visit([...newer!.cookies, ...older!.cookies], { known: [older!, newer!], answer });
      assert.deepEqual([who, paths, writes], ["a", ["token"], []]);
    });

    // That takes time, and a sign-out that came meanwhile would get the refusal, with the session still valid.
    it("looks at no signature when a renewal is refused and there is no other copy", async (t) => {
      const only = await supabase.issue("a", "expired");
      const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
      // Where `timed` looks too: one of its own on `crypto.subtle` would stay, and hide the ones of the tests after it.
      const verify = t.mock.method(Object.getPrototypeOf(crypto.subtle) as SubtleCrypto, "verify");
      const { value } = await timed(async () => {
        await giveKeys(...keys.map((jwk: TestKey["jwk"]) => ({ jwk })));
        supabase.start([only]);
        const { client, paths } = clientWith(only.cookies, { answer: (path) => (path === "token" ? json(429, { code: "over_request_rate_limit" }) : undefined) });
        return { who: (await client.auth.getClaims()).data?.claims.session_id, paths };
      });
      assert.deepEqual([value, verify.mock.callCount()], [{ who: undefined, paths: ["token"] }, 0]);
    });

    // With no keys in the process when the visit begins, and coming when said.
    async function visitWithLateKeys(sent: Cookie[], known: HeldSession[], ms: number, answer: Answer = () => undefined) {
      const { value } = await timed(async () => {
        await forgetKeys();
        supabase.start(known, "families");
        const { client } = clientWith(sent, { answer: async (path, ...rest) => (path.includes("jwks") ? void (await waiting(ms)) : answer(path, ...rest)) });
        const who = (await client.auth.getClaims()).data?.claims.session_id;
        return { who, refreshToken: (await client.auth.getSession()).data.session?.refresh_token };
      });
      return value;
    }

    it("is the one issued last of those with a good token, when the renewal of the older is refused and the keys came late", async () => {
      const [r1, r2, r3] = await copiesAt(1300, [[0, 600], [510, 3600], [1100, 600]]);
      const answer: Answer = async (path) => (path === "token" ? waiting(1000).then(() => json(429, { code: "over_request_rate_limit" })) : undefined);
      const sent = [...(await keep(r2!.cookies)), ...(await keep(r3!.cookies)), ...r1!.cookies];
      assert.deepEqual(await visitWithLateKeys(sent, [r1!, r2!, r3!], 3000, answer), { who: "a", refreshToken: refreshOf(r3!.cookies) });
    });

    // As the project has just changed its key: the process has the one before, and the newer copy names the one there is now.
    it("is the newer one, once the keys say who signed it, when the renewal of the older is refused before they come", async () => {
      const [older, newer] = [await supabase.issue("a", "expired", { ago: 4000 }), await supabase.issue("a", "live", { gitHub: true })];
      const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
      const { value } = await timed(async () => {
        await giveKeys({ jwk: keys[0] } as TestKey);
        supabase.start([older, newer], "families");
        // The older one is sent after half the limit, 2.5 s, and refused at 3 s.
        const answer: Answer = async (path) => {
          await waiting(path.includes("jwks") ? 4000 : 500);
          return path === "token" ? json(429, { code: "over_request_rate_limit" }) : undefined;
        };
        const { client, paths } = clientWith([...(await keep(newer.cookies)), ...older.cookies], { answer });
        return { who: (await client.auth.getClaims()).data?.claims.session_id, paths };
      });
      assert.deepEqual(value, { who: "a", paths: ["token"] });
    });

    // With tokens of equal life, as Supabase gives them. The time that takes is for a sign-out to come meanwhile too.
    it("looks at no signature of the one read when its renewal is refused and the newer one was issued after it", async (t) => {
      const [older, newer] = await copiesAt(4200, [[0, 3600], [3500, 3600]]);
      const verify = t.mock.method(Object.getPrototypeOf(crypto.subtle) as SubtleCrypto, "verify");
      const answer: Answer = async (path) => (path === "token" ? waiting(1000).then(() => json(429, { code: "over_request_rate_limit" })) : undefined);
      const visited = await visitWithLateKeys([...(await keep(newer!.cookies)), ...older!.cookies], [older!, newer!], 3000, answer);
      assert.deepEqual(visited, { who: "a", refreshToken: refreshOf(newer!.cookies) });
      const checked = verify.mock.calls.map(({ arguments: [, , , signed] }) => Buffer.from(signed as Uint8Array).toString());
      const isChecked = ({ token }: HeldSession) => checked.includes(token.slice(0, token.lastIndexOf(".")));
      assert.deepEqual([isChecked(newer!), isChecked(older!)], [true, false]);
    });

    it("is the one issued last when the process has no keys yet, also when the one read is over", async () => {
      const [r1, r2, r3] = await copiesAt(3700, [[0, 3600], [600, 600], [1110, 600]]);
      const ended = await supabase.issue("b", "dead");
      for (const last of [r1!.cookies, [ofDomain(ended)]]) {
        const sent = [...(await keep(r1!.cookies)), ...(await keep(r3!.cookies)), ...last];
        const { who } = await visitWithLateKeys(sent, [r1!, r2!, r3!], 1000);
        assert.deepEqual([who, supabase.valid.has("a")], ["a", true]);
      }
    });

    it("is not waited for when the one read is sent whichever of them Supabase signed", async () => {
      const [r1, r2, r3] = await copiesAt(3700, [[0, 3600], [600, 600], [1110, 600]]);
      const answer: Answer = async (path) => (path === "token" ? void (await waiting(3000)) : undefined);
      // It runs out before the last one and says to be issued after it, and it names no key.
      const forged = forge(r3!, -2100, { iat: Math.floor(Date.now() / 1000) - 2200, header: { alg: "HS256", typ: "JWT" } });
      for (const other of [r1!.cookies, await keep(forged)]) {
        // The keys and the renewal take 3 s each, and there are 5 for both.
        assert.equal((await visitWithLateKeys([...other, ofDomain(r3!)], [r1!, r2!, r3!], 3000, answer)).who, "a");
      }
    });

    // As when the project has just gone from a secret to signing keys: the one read names no key, and the ones after it do.
    const withNoKey = { alg: "HS256", typ: "JWT" };

    it("is the one read, whose token names no key, when the newer may be next to it and only a forged one is in between", async () => {
      const [r1, r2] = await copiesAt(4200, [[0, 600], [510, 600]]);
      const { accessToken, exp } = storedSessions([forge(r1!, -3600, { header: withNoKey })], SUPABASE_URL)[0]!;
      const read = cookiesOf(accessToken, { refresh_token: refreshOf(r1!.cookies), expires_at: exp, user: { id: r1!.user } });
      const forged = forge(r1!, -60, { iat: Math.floor(Date.now() / 1000) - 4000 });
      const { client } = await visit([...forged, ...r2!.cookies, ...read], { known: [r1!, r2!] });
      // The one read was sent, as the other hosts may do, so Supabase gives the refresh token of the newer.
      assert.equal((await client.auth.getSession()).data.session?.refresh_token, refreshOf(r2!.cookies));
    });

    it("is the one Supabase signed when nothing says so of the one read, and a forged one is for the whole domain", async () => {
      const [r1, r2] = await copiesAt(4200, [[0, 600], [510, 600]]);
      const forged = forge(r1!, -60, { iat: Math.floor(Date.now() / 1000) - 4000, n: 1 });
      const { who, paths } = await visit([...(await keep(forged)), ...r2!.cookies, ...forge(r1!, -3600, { header: withNoKey })], { known: [r1!, r2!] });
      assert.deepEqual([who, paths], ["a", ["token"]]);
    });

    it("signs out with the newest first while the keys do not come, as then nobody can tell", async () => {
      const [older, between, newest] = await Promise.all([4000, 2000, 60].map((ago) => supabase.issue("a", "expired", { ago })));
      const sent: unknown[] = [];
      const { value: { error } } = await timed(async () => {
        await forgetKeys();
        supabase.start([older!, between!, newest!], "families");
        const { client } = clientWith([ofDomain(newest!), ...older!.cookies], {
          fetch: (input, init) => {
            if (String(input).includes("jwks")) return hang();
            if (String(input).includes("/token")) sent.push(JSON.parse(String(init?.body)).refresh_token);
            return supabase.fetch(input, init);
          },
        });
        return client.auth.signOut({ scope: "local" });
      });
      assert.deepEqual([error, supabase.valid.has("a"), sent[0]], [null, false, refreshOf(newest!.cookies)]);
    });

    it("signs out with the one read before an older copy, however long its renewal takes", async () => {
      const [older, between, newest] = await Promise.all([4000, 2000, 60].map((ago) => supabase.issue("a", "expired", { ago })));
      const { value: { error } } = await timed(async () => {
        supabase.start([older!, between!, newest!], "families");
        const { client } = clientWith([...(await keep(older!.cookies)), ...newest!.cookies], {
          fetch: async (input, init) => {
            if (String(init?.body).includes(refreshOf(newest!.cookies)!)) await waiting(1000);
            return supabase.fetch(input, init);
          },
        });
        return client.auth.signOut({ scope: "local" });
      });
      assert.deepEqual([error, supabase.valid.has("a")], [null, false]);
    });

    // The one of the first person was given before and runs out after, so which one has a good token, and which one was
    // issued last, say another person as time goes by.
    for (const [what, ids] of Object.entries({
      "the last sign-in": ["a", "b"].map((value) => ({ name: `${COOKIE_NAME}-signed-in`, value })),
      "the host": ["a.", "b."].map((value) => ({ name: `${COOKIE_NAME}-person`, value })),
    })) {
      it(`is of one person, whenever the visit is, with two ids of ${what} and tokens of other lives`, async () => {
        const seen: unknown[] = [];
        for (let now = 700; now <= 4900; now += 466) {
          const first = await supabase.issue("a", "expired", { life: 3600, ago: now - 3600 });
          const second = await supabase.issue("b", "expired", { life: 600, ago: now - 1200, user: SOMEONE_ELSE });
          seen.push((await visit([...ids, ...(await keep(first.cookies)), ...(await keep(second.cookies))], { known: [first, second] })).who);
        }
        assert.deepEqual(seen, Array(10).fill("a"));
      });
    }

    it("asks a sign-out for the newest first also when its access token is cut in two chunks", async () => {
      const [older, between, newest] = await Promise.all([4000, 2000, 60].map((ago) => supabase.issue("a", "expired", { pad: 1500, ago })));
      supabase.start([older!, between!, newest!, theirs], "families");
      const { client } = clientWith([...newest!.cookies, ...(await keep(older!.cookies)), ofDomain(theirs)]);
      assert.equal((await client.auth.signOut({ scope: "local" })).error, null);
      assert.equal(supabase.valid.has("a"), false);
    });

    // Supabase always says when it issued a token. Where one of them does not, or says what cannot be, nothing else is
    // known than when each runs out.
    for (const [what, iat] of Object.entries({ "no": undefined, "a text for": "0", "a zero for": 0, "a negative": -5, "a later than its end": 9e9 })) {
      it(`is the one that runs out last when a token has ${what} time of issue`, async () => {
        const between = await supabase.issue("a", "expired", { ago: 1000 });
        for (const [one, other] of [[{ iat }, {}], [{}, { iat }], [{ iat }, { iat }]]) {
          const [first, last] = [await supabase.issue("a", "expired", { ago: 2000, ...one }), await supabase.issue("a", "expired", other)];
          for (const sent of [[ofDomain(last), ...first.cookies], [ofDomain(first), ofDomain(last)]]) {
            const { who, paths } = await visit(sent, { known: [first, between, last] });
            assert.deepEqual([who, paths, supabase.valid.has("a")], ["a", ["token"], true]);
          }
        }
      });
    }

    it("is not a forged one that says to be issued later", async () => {
      const [r1, r2, r3] = await issue(3700);
      const seconds = Math.floor(Date.now() / 1000);
      for (const [life, iat] of [[7200, seconds], [-30, seconds - 60]] as const) {
        const { who, paths } = await visit([...forge(r3!, life, { iat }), ofDomain(r3!), ...r1!.cookies], { known: [r1!, r2!, r3!] });
        assert.deepEqual([who, paths, supabase.valid.has("a")], ["a", ["token"], true]);
      }
    });

    // `refreshSession()` sends the refresh token of the session read, and `updateUser()` writes that session again,
    // whatever its token. So the one with a token still good is not the one read then, as it is in a visit.
    const given = {
      "refreshSession()": (client: ReturnType<typeof clientWith>["client"]) => client.auth.refreshSession(),
      "updateUser()": (client: ReturnType<typeof clientWith>["client"]) => client.auth.updateUser({ data: { theme: "dark" } }),
    };
    type Given = keyof typeof given;
    // The site calls one of them in a process that has the signing keys, or none. Returns the refresh tokens that went to
    // Supabase, in order, and the one the session cookie of the browser has then.
    async function give(call: Given, sent: Cookie[], known: HeldSession[], hasKeys = true) {
      const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
      const { value } = await timed(async () => {
        await (hasKeys ? giveKeys(...keys.map((jwk: TestKey["jwk"]) => ({ jwk }) as TestKey)) : forgetKeys());
        supabase.start(known, "families");
        const { client, writes, paths } = clientWith(sent);
        const { error } = await given[call](client);
        return { error, writes, paths };
      });
      const asked = supabase.calls.filter(({ url }) => url.includes("grant_type=refresh_token")).map(({ body }) => (body as { refresh_token: string }).refresh_token);
      const last = new Map(value.writes.filter(({ name }) => !name.endsWith(" ")).map(({ name, value }) => [name, value]));
      const written = [...last].filter(([name, value]) => value && !name.startsWith(KEPT)).map(([name, value]) => ({ name, value }));
      return { ...value, asked, left: refreshOf(written) };
    }
    // Whether Supabase takes the next renewal of the session the browser is left with, and the session goes on.
    async function isTaken(refreshToken?: string) {
      const answer = await supabase.fetch(`${SUPABASE_URL}/auth/v1/token?grant_type=refresh_token`, { method: "POST", body: JSON.stringify({ refresh_token: refreshToken }) });
      return answer.ok && supabase.valid.has("a");
    }
    // R1 is the one read, with a token still good, and the newest has run out: two renewals after it, or one.
    const behind = {
      "two renewals": async () => {
        const [r1, r2, r3] = await issue(1800);
        return { r1: r1!, newest: r3!, known: [r1!, r2!, r3!] };
      },
      "one renewal": async () => {
        const [r1, r2] = await copiesAt(1300, [[0, 3600], [600, 600]]);
        return { r1: r1!, newest: r2!, known: [r1!, r2!] };
      },
    };

    for (const call of Object.keys(given) as Given[]) for (const [far, copies] of Object.entries(behind)) for (const hasKeys of [true, false]) {
      const where = `${far} behind, ${hasKeys ? "with" : "without"} the keys in the process`;
      for (const [what, sent] of Object.entries(newestSent)) {
        it(`${call} sends the refresh token of the one issued last, and not the one of the copy read, ${where}: ${what}`, async () => {
          const { r1, newest, known } = await copies();
          const { error, asked, left } = await give(call, await sent(r1, newest), known, hasKeys);
          // `refreshSession()` then renews what that gave, as it does from any token that has run out.
          const then = call === "refreshSession()" ? [left] : [];
          assert.deepEqual([error, asked.length, asked[0], supabase.valid.has("a")], [null, 1 + then.length, refreshOf(newest.cookies), true]);
          assert.ok(!asked.includes(refreshOf(r1.cookies)!) && left !== refreshOf(r1.cookies));
          assert.equal(await isTaken(left), true);
        });
      }
    }

    // The one read has run out, and of the two issued after it the older has a token still good and the newest has not.
    for (const call of Object.keys(given) as Given[]) it(`${call} sends the refresh token of the one issued last, and not the one of a copy before it with a token still good, when the copy read has run out`, async () => {
      const [r0, r1, r2, r3] = await copiesAt(2300, [[0, 600], [510, 3600], [1100, 600], [1610, 600]]);
      const { error, asked, left } = await give(call, [...(await keep(r1!.cookies)), ofDomain(r3!), ...r0!.cookies], [r0!, r1!, r2!, r3!]);
      assert.deepEqual([error, asked[0], asked.includes(refreshOf(r1!.cookies)!), supabase.valid.has("a")], [null, refreshOf(r3!.cookies), false, true]);
      assert.equal(await isTaken(left), true);
    });

    // The older copy over the newest: the next visit would send its refresh token, two behind, and Supabase end the session.
    for (const hasKeys of [true, false]) it(`updateUser() does not write the copy read over the one issued last, two renewals behind, ${hasKeys ? "with" : "without"} the keys in the process`, async () => {
      const { r1, newest, known } = await behind["two renewals"]();
      const { error, paths, left } = await give("updateUser()", [ofDomain(newest), ...r1.cookies], known, hasKeys);
      // The newest is renewed first, and the user changed with the token that gives.
      assert.deepEqual([error, paths, left === refreshOf(r1.cookies)], [null, ["token", "user"], false]);
      assert.equal(await isTaken(left), true);
    });

    // A copy Supabase did not sign is never the one sent, whatever it says: that it was issued last, that it lasts longest
    // or that it has run out, with the key of the project in its header or with one nobody publishes.
    const forgeries = (real: HeldSession): Record<string, Cookie[]> => {
      const seconds = Math.floor(Date.now() / 1000);
      return {
        "lasts longest": forge(real, 7200, { iat: seconds }),
        "has run out": forge(real, -30, { iat: seconds - 60 }),
        "names a key nobody publishes": forge(real, 7200, { iat: seconds, header: { alg: "ES256", kid: "nobody", typ: "JWT" } }),
      };
    };
    // Where the forged one is: under one forged of another session, the one the browser would show without it is no
    // session either.
    const places: Record<string, (real: Cookie[], forged: Cookie[]) => Cookie[]> = {
      "before the others": (real, forged) => [...forged, ...real],
      "in the last cookie": (real, forged) => [...real, ...forged],
      "in the last cookie, over one forged of another session": (real, forged) => [...real, ...forge(theirs, 9000, { n: 1 }), ...forged],
    };
    for (const call of Object.keys(given) as Given[]) for (const hasKeys of [true, false]) for (const [place, sent] of Object.entries(places)) {
      const where = `${place}, ${hasKeys ? "with" : "without"} the keys in the process`;
      it(`${call} sends the one issued last that Supabase signed, and not a forged copy that says to be newer, ${where}`, async () => {
        const { r1, newest, known } = await behind["two renewals"]();
        for (const [what, forged] of Object.entries(forgeries(newest))) {
          const { error, asked, left } = await give(call, sent([ofDomain(newest), ...r1.cookies], forged), known, hasKeys);
          assert.deepEqual([error, asked[0], asked.includes("forged0"), left === "forged0", supabase.valid.has("a")], [null, refreshOf(newest.cookies), false, false, true], what);
          assert.equal(await isTaken(left), true, what);
        }
      });
    }

    // Only while the call is on its way. Here it finds no session, so supabase-js keeps none, and the cookies come after.
    for (const call of Object.keys(given) as Given[]) it(`a visit after ${call} reads the copy with a token still good again, with no renewal`, async () => {
      const { r1, newest, known } = await behind["two renewals"]();
      supabase.start(known, "families");
      let sent: Cookie[] = [];
      const { client, paths } = clientWith([], { store: { getAll: () => sent, seen: async () => [sent] } });
      assert.ok((await given[call](client)).error);
      sent = [ofDomain(newest), ...r1.cookies];
      assert.deepEqual([(await client.auth.getSession()).data.session?.access_token, paths], [r1.token, []]);
    });

    // Not in a sign-out called while one is on its way: it goes with the token still good, and waits for no renewal. The copy
    // that has it is a kept one: of the last cookie a sign-out goes with its token in any case.
    for (const call of Object.keys(given) as Given[]) for (const scope of ["local", "global"] as const) it(`a sign-out (${scope}) beside ${call} goes at once with the copy whose token is still good`, async () => {
      const { r1, newest, known } = await behind["two renewals"]();
      const older = await keep(r1.cookies);
      const { value } = await timed(async () => {
        supabase.start(known, "families");
        const began = Date.now();
        const sentAt: number[] = [];
        const answer: Answer = async (path) => {
          if (path === "logout") sentAt.push(Date.now() - began);
          return path === "token" ? waiting(3000).then(() => json(429, { code: "over_request_rate_limit" })) : undefined;
        };
        const { client } = clientWith([...older, ofDomain(newest)], { answer });
        const beside = given[call](client);
        await waiting(100);
        const { error } = await client.auth.signOut({ scope });
        await beside;
        return [error, sentAt[0]];
      });
      assert.deepEqual([...value, supabase.valid.has("a")], [null, 100, false]);
    });

    // With the refresh token of the copy read, as the site has it from `getSession()`: the one before the last, which
    // Supabase gives the last one for. Renewing the newest first would leave it two behind.
    it("refreshSession with a refresh token the site gives sends that one, whatever is read", async () => {
      const { r1, newest, known } = await behind["one renewal"]();
      supabase.start(known, "families");
      const { client } = clientWith([ofDomain(newest), ...r1.cookies]);
      const { error } = await client.auth.refreshSession({ refresh_token: refreshOf(r1.cookies)! });
      const asked = supabase.calls.filter(({ url }) => url.includes("grant_type=refresh_token")).map(({ body }) => (body as { refresh_token: string }).refresh_token);
      assert.deepEqual([error, asked, supabase.valid.has("a")], [null, [refreshOf(r1.cookies)], true]);
    });
  });

  // What a token says of when it was issued may be a lie. The real one was given 10 minutes ago and has 40 left.
  describe("when a copy that Supabase did not sign says to be issued last, and runs out first", () => {
    const issue = () => supabase.issue("a", "live", { life: 3000, iat: Math.floor(Date.now() / 1000) - 600 });
    const headers = {
      "a wrong signature": undefined,
      "a key that is not published": { alg: "ES256", typ: "JWT", kid: "gone" },
      "a secret": { alg: "HS256", typ: "JWT" },
    };

    it("is not waited for when the process has the keys, and the other names one that is not published", async () => {
      const real = await supabase.issue("a", "expired", { ago: 60 });
      const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
      const forged = forge(real, -120, { iat: Math.floor(Date.now() / 1000) - 180, header: headers["a key that is not published"] });
      const { value } = await timed(async () => {
        await giveKeys(...keys.map((jwk: TestKey["jwk"]) => ({ jwk })));
        supabase.start([real], "families");
        // The keys and the renewal take 3 s each, and there are 5 for both.
        const { client, paths } = clientWith([...(await keep(forged)), ...real.cookies], { answer: async () => void (await waiting(3000)) });
        return { who: (await client.auth.getClaims()).data?.claims.session_id, paths };
      });
      assert.deepEqual(value, { who: "a", paths: ["token"] });
    });

    // Of an equal life, as Supabase gives them. The one read may be next to the newer one, so it is sent at once.
    for (const [what, at, domain] of [["in between", 300, undefined], ["in between, with no domain", 300, ""], ["after both, with no domain", 700, ""]] as const) {
      it(`is not waited for when the process has the keys, and one that names another says to be issued ${what}`, async () => {
        const [r1, r2] = await Promise.all([0, 510].map((given) => supabase.issue("a", "expired", { life: 600, ago: 4200 - given - 600 })));
        const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
        const forged = forge(r1!, at + 600 - 4200, { iat: Math.floor(Date.now() / 1000) - 4200 + at, header: headers["a key that is not published"] });
        const { value } = await timed(async () => {
          await giveKeys(...keys.map((jwk: TestKey["jwk"]) => ({ jwk })));
          supabase.start([r1!, r2!], "families");
          // The keys and the renewal take 3 s each, and there are 5 for both.
          const { client, paths } = clientWith([...(await keep(forged)), ...r2!.cookies, ...r1!.cookies], { domain, answer: async () => void (await waiting(3000)) });
          return { who: (await client.auth.getClaims()).data?.claims.session_id, paths };
        });
        assert.deepEqual(value, { who: "a", paths: ["token"] });
      });
    }

    // Nor where it did not before 0.2.3: the ones that name another key are `forged`, and the one read is the last cookie.
    // Each [when it was given, how long it lasts, whether it is only kept, whether it is forged].
    const unknownKey = headers["a key that is not published"];
    for (const [what, copies] of Object.entries({
      // The first one runs out before the one read and says to be the newer, and the other may be next to that one.
      "the older one is sent anyway": [[300, 200, true, true], [510, 600, false, true], [0, 600, false, false]],
      // The first one was given before the one read and runs out last: 0.2.2 sent it.
      "one that it verifies runs out later": [[0, 3600, true, false], [900, 1800, true, true], [510, 600, false, false]],
      // The one read is the one that names another key. The one that runs out last was given before it, and the other after.
      "it is the one read, and the one that runs out last is not next to it": [[0, 3600, true, false], [1020, 600, false, false], [510, 600, false, true]],
    } as Record<string, [number, number, boolean, boolean][]>)) {
      it(`is not waited for when the process has the keys, and names another: ${what}`, async () => {
        const given = await Promise.all(copies.map(([at, life]) => supabase.issue("a", "expired", { life, ago: 4200 - at - life })));
        const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
        const sent = await Promise.all(copies.map(async ([at, life, isKept, isForged], n) => {
          const cookies = isForged ? forge(given[n]!, at + life - 4200, { header: unknownKey }) : given[n]!.cookies;
          return isKept ? keep(cookies) : cookies;
        }));
        const { value } = await timed(async () => {
          await giveKeys(...keys.map((jwk: TestKey["jwk"]) => ({ jwk })));
          supabase.start(given.filter((_, n) => !copies[n]![3]), "families");
          const { client, paths } = clientWith(sent.flat(), { answer: async () => void (await waiting(3000)) });
          return { who: (await client.auth.getClaims()).data?.claims.session_id, paths: paths.filter((path) => path === "token") };
        });
        assert.deepEqual(value, { who: "a", paths: ["token"] });
      });
    }

    // One that names another key and is not next to the one read is not waited for, but it counts: the one read is not
    // sent then before anybody looks at its signature.
    it("is not sent when it is two behind, though the keys do not say who signed the one in between", async () => {
      // Each [when it was given, how long it lasts, whether the key that is published signed it].
      const copies = [[0, 3600, false], [100, 3600, false], [200, 3600, true], [300, 600, true]] as const;
      const [r1, r2, r3, r4] = await Promise.all(copies.map(([at, life, gitHub]) => supabase.issue("a", "expired", { life, ago: 4200 - at - life, gitHub })));
      const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
      const { value } = await timed(async () => {
        await giveKeys({ jwk: keys[1] } as TestKey);
        supabase.start([r1!, r2!, r3!, r4!], "families");
        const sent: string[] = [];
        const { client } = clientWith([...(await keep(r2!.cookies)), ...(await keep(r4!.cookies)), ...r3!.cookies, ...r1!.cookies], {
          fetch: async (input, init) => {
            if (String(input).includes("jwks")) return json(200, { keys: [keys[1]] });
            if (String(input).includes("/token")) sent.push(JSON.parse(String(init?.body)).refresh_token);
            return supabase.fetch(input, init);
          },
        });
        return { who: (await client.auth.getClaims()).data?.claims.session_id, sent, isValid: supabase.valid.has("a") };
      });
      assert.deepEqual(value, { who: "a", sent: [refreshOf(r3!.cookies)], isValid: true });
    });

    // It is waited for as long as with 0.2.2, and no longer: until the keys come, or half the time limit.
    it("is not sent when it is two behind, and the visit waits no longer than 0.2.2 to know who signed it", async () => {
      const copies = [[0, 3600, false], [100, 3600, false], [200, 3600, true], [300, 600, true]] as const;
      const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
      for (const [keysTake, takes] of [[1000, 1000], [AUTH_TIMEOUT_MS * 2, AUTH_TIMEOUT_MS / 2]] as const) {
        const [r1, r2, r3, r4] = await Promise.all(copies.map(([at, life, gitHub]) => supabase.issue("a", "expired", { life, ago: 4200 - at - life, gitHub })));
        const { value, took } = await timed(async () => {
          await giveKeys({ jwk: keys[1] } as TestKey);
          supabase.start([r1!, r2!, r3!, r4!], "families");
          const sent: string[] = [];
          const { client } = clientWith([...(await keep(r2!.cookies)), ...(await keep(r4!.cookies)), ...r3!.cookies, ...r1!.cookies], {
            fetch: async (input, init) => {
              if (String(input).includes("jwks")) return waiting(keysTake).then(() => json(200, { keys: [keys[1]] }));
              if (String(input).includes("/token")) sent.push(JSON.parse(String(init?.body)).refresh_token);
              return supabase.fetch(input, init);
            },
          });
          return { who: (await client.auth.getClaims()).data?.claims.session_id, sent, isValid: supabase.valid.has("a") };
        });
        assert.deepEqual({ ...value, took }, { who: "a", sent: [refreshOf(r3!.cookies)], isValid: true, took: takes });
      }
    });

    it("does not have a forged one sent, when it names another key and is not next to that one", async () => {
      const real = await supabase.issue("a", "expired", { life: 600, ago: 4200 - 1110 });
      const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
      const seconds = Math.floor(Date.now() / 1000);
      const read = forge(real, 600 - 4200, { iat: seconds - 4200 });
      const other = forge(real, 1000 - 4200, { iat: seconds - 4200 + 900, n: 1, header: headers["a key that is not published"] });
      const { value } = await timed(async () => {
        await giveKeys(...keys.map((jwk: TestKey["jwk"]) => ({ jwk })));
        supabase.start([real], "families");
        const { client, paths } = clientWith([...(await keep(real.cookies)), ...(await keep(other)), ...read], { domain: "" });
        return { who: (await client.auth.getClaims()).data?.claims.session_id, paths };
      });
      assert.deepEqual(value, { who: "a", paths: ["token"] });
    });

    it("is waited for, though the process has keys, when it names another that is published and runs out after all those they verify", async () => {
      // Each [when it was given, how long it lasts]. The process has the key of the first three, and the one read is the first.
      const copies = [[0, 3600], [100, 3600], [200, 600], [300, 3600], [400, 3600]] as const;
      const given = await Promise.all(copies.map(([at, life], n) => supabase.issue("a", "expired", { life, ago: 4200 - at - life, gitHub: n < 3 })));
      const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
      const { value } = await timed(async () => {
        await giveKeys({ jwk: keys[1] } as TestKey);
        supabase.start(given, "families");
        const sent: string[] = [];
        const { client } = clientWith([...(await Promise.all(given.slice(1).map(({ cookies }) => keep(cookies)))).flat(), ...given[0]!.cookies], {
          fetch: async (input, init) => {
            if (String(input).includes("/token")) sent.push(JSON.parse(String(init?.body)).refresh_token);
            if (String(input).includes("jwks")) await waiting(1000);
            return supabase.fetch(input, init);
          },
        });
        return { who: (await client.auth.getClaims()).data?.claims.session_id, sent };
      });
      assert.deepEqual(value, { who: "a", sent: [refreshOf(given[4]!.cookies)] });
    });

    it("is not sent when it is two behind, with no domain, and the process gets the keys in time", async () => {
      const [r1, r2, r3] = await Promise.all([0, 300, 510].map((at) => supabase.issue("a", "expired", { life: 600, ago: 3600 - at })));
      const { value } = await timed(async () => {
        await forgetKeys();
        supabase.start([r1!, r2!, r3!], "families");
        const sent: string[] = [];
        const { client } = clientWith([...(await keep(r2!.cookies)), ...r3!.cookies, ...r1!.cookies], {
          domain: "",
          fetch: async (input, init) => {
            if (String(input).includes("/token")) sent.push(JSON.parse(String(init?.body)).refresh_token);
            // Longer than a visit waits to know whether the one read is forged.
            if (String(input).includes("jwks")) await waiting(1000);
            return supabase.fetch(input, init);
          },
        });
        return { who: (await client.auth.getClaims()).data?.claims.session_id, sent };
      });
      assert.deepEqual(value, { who: "a", sent: [refreshOf(r3!.cookies)] });
    });

    // The process has only the key of before, so nobody can say in time that Supabase signed the newest copy. The one its keys
    // verify is two behind: sent first, it would end the session, and no token would be left to sign out the other devices with.
    it("does not have a sign-out of everywhere send first an older one, which the process can verify, when the newest names another key", async () => {
      // The third one is not in the browser.
      const [r1, r2, r3, r4] = await Promise.all([0, 510, 750, 1000].map((at, n) => supabase.issue("a", "expired", { life: 600, ago: 3600 - at, gitHub: n === 3 })));
      const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
      const { value: { error, first } } = await timed(async () => {
        await giveKeys({ jwk: keys[0] } as TestKey);
        supabase.start([r1!, r2!, r3!, r4!, b], "families"); // The last one is of another device.
        const sent: string[] = [];
        // The one read is forged, and so is one for the whole domain that says to be issued after the second and runs out before.
        const issuedAt = Math.floor(Date.now() / 1000) - 4200;
        const read = forge(r1!, -3599, { iat: issuedAt });
        const planted = forge(r1!, 900 - 4200, { iat: issuedAt + 700, n: 1, header: { alg: "ES256", typ: "JWT", kid: "gone" } });
        const { client } = clientWith([...(await keep(planted)), ...r4!.cookies, ...r2!.cookies, ...read], {
          fetch: async (input, init) => {
            if (String(input).includes("/token")) sent.push(JSON.parse(String(init?.body)).refresh_token);
            if (String(input).includes("jwks")) await waiting(1000);
            return supabase.fetch(input, init);
          },
        });
        return { error: (await client.auth.signOut()).error, first: sent[0] };
      });
      assert.deepEqual([error, first, [...supabase.valid.keys()]], [null, refreshOf(r4!.cookies), []]);
    });

    // The life of the tokens went from an hour to ten minutes and back, and the project changed its key at the end. The third and
    // the fourth were renewed before their time, so by their times each of the last three may be next to the one read. The first
    // runs out after the three that follow and is kept: with it the last one, which names the new key, is not left out. Nobody
    // can say in time that Supabase signed that one, and it is not taken for the newest for that: the one read would look next to
    // it, and be sent first, three behind.
    it("does not have a sign-out of everywhere send first the one read, three behind, when the newest names another key and may be next to it", async () => {
      const copies = [[0, 3600], [600, 600], [1110, 600], [1400, 600], [1500, 3600]] as const;
      const [first, read, third, fourth, last] = await Promise.all(copies.map(([at, life], n) => supabase.issue("a", "expired", { life, ago: 5200 - at - life, gitHub: n === 4 })));
      const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
      const { value: { error, sent } } = await timed(async () => {
        await giveKeys({ jwk: keys[0] } as TestKey);
        supabase.start([first!, read!, third!, fourth!, last!, b], "families"); // The last one is of another device.
        const sent: string[] = [];
        const { client } = clientWith([...(await keep(first!.cookies)), ...last!.cookies, ...third!.cookies, ...fourth!.cookies, ...read!.cookies], {
          fetch: async (input, init) => {
            if (String(input).includes("/token")) sent.push(JSON.parse(String(init?.body)).refresh_token);
            if (String(input).includes("jwks")) await waiting(1000);
            return supabase.fetch(input, init);
          },
        });
        return { error: (await client.auth.signOut()).error, sent };
      });
      assert.deepEqual([error, sent[0], [...supabase.valid.keys()]], [null, refreshOf(fourth!.cookies), []]);
    });

    // The one read is no copy left out: it is sent at once, as with 0.2.2, when all the newer ones may be next to it.
    it("is not waited for when it is the one read, and is sent anyway, as its key is not published any more", async () => {
      const [r1, r2] = await Promise.all([0, 510].map((at, n) => supabase.issue("a", "expired", { life: 600, ago: 3600 - at, gitHub: n === 1 })));
      const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
      const { value } = await timed(async () => {
        await giveKeys({ jwk: keys[1] } as TestKey);
        supabase.start([r1!, r2!], "families");
        const sent: string[] = [];
        // One it did not sign says to be issued after both: with it the one read is not sent before anybody looks for one in between.
        const forged = forge(r2!, 1400 - 4200, { iat: Math.floor(Date.now() / 1000) - 4200 + 800 });
        const { client } = clientWith([...(await keep(forged)), ...r2!.cookies, ofDomain(r1!)], {
          domain: "",
          fetch: async (input, init) => {
            if (String(input).includes("/token")) sent.push(JSON.parse(String(init?.body)).refresh_token);
            // The keys and the renewal take 3 s each, and there are 5 for both.
            await waiting(3000);
            return String(input).includes("jwks") ? json(200, { keys: [keys[1]] }) : supabase.fetch(input, init);
          },
        });
        return { who: (await client.auth.getClaims()).data?.claims.session_id, sent };
      });
      assert.deepEqual(value, { who: "a", sent: [refreshOf(r1!.cookies)] });
    });

    // As the project may have changed its key: the process has only the one of the sessions of GitHub.
    for (const [what, sends] of [["runs out last", 2], ["is the one read, and the other may be next to it", 0]] as const) {
      it(`is waited for, though the process has keys, when it names another that is published and ${what}`, async () => {
        const isRead = sends === 0;
        const [r1, r2, r3] = await Promise.all([0, 510, 1020].map((at, n) => supabase.issue("a", "expired", { life: 600, ago: 3600 - at, gitHub: isRead && n === 1 })));
        const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
        const { value } = await timed(async () => {
          await giveKeys({ jwk: keys[1] } as TestKey);
          // In the second case the last one is forged: with it the one read is not sent before anybody looks at its signature.
          supabase.start(isRead ? [r1!, r2!] : [r1!, r2!, r3!], "families");
          const sent: string[] = [];
          const { client } = clientWith([...(await keep(isRead ? forge(r2!, 3600) : r3!.cookies)), ...(isRead ? r2!.cookies : []), ...r1!.cookies], {
            fetch: async (input, init) => {
              if (String(input).includes("/token")) sent.push(JSON.parse(String(init?.body)).refresh_token);
              // Longer than a visit waits to know whether the one read is forged.
              if (String(input).includes("jwks")) await waiting(1000);
              return supabase.fetch(input, init);
            },
          });
          return { who: (await client.auth.getClaims()).data?.claims.session_id, sent };
        });
        assert.deepEqual(value, { who: "a", sent: [refreshOf([r1!, r2!, r3!][sends]!.cookies)] });
      });
    }

    for (const [what, header] of Object.entries(headers)) {
      const forged = (real: HeldSession, life: number) => forge(real, life, { iat: Math.floor(Date.now() / 1000) - 5, header });

      it(`is the one it signed, under the other: ${what}`, async () => {
        const real = await issue();
        for (const life of [40, 1800]) {
          for (const sent of [[...(await keep(real.cookies)), ...forged(real, life)], [ofDomain(real), ...forged(real, life)]]) {
            const { who, writes } = await visit(sent, { known: [real] });
            assert.deepEqual([who, writes], ["a", []], `${life} s left`);
          }
        }
      });

      it(`is the one it signed of the last sign-in, and not somebody else: ${what}`, async () => {
        const real = await issue();
        const sent = [...(await keep(real.cookies)), ...(await keep(forged(real, 1800))), signedIn, ofDomain(theirs)];
        assert.equal((await visit(sent, { known: [real, theirs] })).who, "a");
      });

      it(`is the one it signed when the one read is over: ${what}`, async () => {
        const real = await issue();
        const ended = await supabase.issue("b", "dead");
        const sent = [...(await keep(real.cookies)), ...(await keep(forged(real, 1800))), ofDomain(ended)];
        assert.equal((await visit(sent, { known: [real, ended] })).who, "a");
      });

      it(`is the one it signed when the renewal of the other is refused, and the keys came late: ${what}`, async () => {
        const real = await issue();
        const { value: who } = await timed(async () => {
          await forgetKeys();
          supabase.start([real], "families");
          const answer: Answer = async (path) => {
            if (path.includes("jwks")) await waiting(3000);
            else if (path === "token") return waiting(1000).then(() => json(429, { code: "over_request_rate_limit" }));
          };
          const { client } = clientWith([...(await keep(real.cookies)), ...forged(real, 40)], { answer });
          return (await client.auth.getClaims()).data?.claims.session_id;
        });
        assert.equal(who, "a");
      });
    }
  });

  it("is not a forged one that says to be newer, nor one that supabase-js cannot read", async () => {
    const session = storedSessions([a.cookies], SUPABASE_URL)[0]!;
    const broken = { name: COOKIE_NAME, value: JSON.stringify({ ...JSON.parse(cookieValueOf(session)), user: true }) };
    for (const planted of [forge(a, 7200), [broken]]) {
      const { who, paths } = await visit([...planted, ...a.cookies], { known: [a] });
      assert.deepEqual([who, paths], ["a", ["token"]]);
    }
  });

  it("is not a forged one with a good token when the renewal of the one read is refused", async () => {
    const only = await supabase.issue("a", "expired");
    const answer: Answer = (path) => (path === "token" ? json(429, { code: "over_request_rate_limit" }) : undefined);
    const { who, writes } = await visit([...(await keep(forge(only, 1800))), ...only.cookies], { known: [only], answer });
    assert.deepEqual([who, writes], [undefined, []]);
  });

  it("is the good one behind a forged one that runs out later, when the renewal of the one read is refused", async () => {
    const [older, newer] = [await supabase.issue("a", "expired", { ago: 4000 }), await supabase.issue("a", "live")];
    const { value } = await timed(async () => {
      await forgetKeys();
      supabase.start([older, newer], "families");
      // The keys come too late to choose the newer one, and before the renewal of the older is refused.
      const answer: Answer = async (path) => {
        await waiting(path.includes("jwks") ? 3000 : 1000);
        return path === "token" ? json(429, { code: "over_request_rate_limit" }) : undefined;
      };
      const { client } = clientWith([...(await keep(forge(newer, 90_000))), ...(await keep(newer.cookies)), ...older.cookies], { answer });
      return (await client.auth.getClaims()).data?.claims.session_id;
    });
    assert.equal(value, "a");
  });

  // The first copy was given before the one read, so the visit does not go on with it, and the keys never come for the next.
  it("is known with no wait for the keys the process has, when a renewal is refused and an older copy runs out last", async () => {
    const read = await supabase.issue("a", "expired", { life: 600, ago: 60, pad: 1500 });
    const older = await supabase.issue("a", "live", { life: 7200, iat: Math.floor(Date.now() / 1000) - 3600 });
    const unknown = forge(older, 1800, { header: { alg: "ES256", typ: "JWT", kid: "gone" } });
    const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
    const { value, took } = await timed(async () => {
      await giveKeys(...keys.map((jwk: TestKey["jwk"]) => ({ jwk })));
      supabase.start([older, read], "families");
      const answer: Answer = (path) => (path.includes("jwks") ? hang() : path === "token" ? json(429, { code: "over_request_rate_limit" }) : undefined);
      // The one read is under a forged one, in chunks that another one is mixed with, so nobody has looked at its copies.
      const sent = [...(await keep(older.cookies)), ...(await keep(unknown)), ...read.cookies, { name: `${COOKIE_NAME}.0`, value: "~" }, ...forge(lower, 90_000)];
      const { client, paths } = clientWith(sent, { answer });
      await client.auth.getClaims();
      return paths;
    });
    assert.deepEqual([value, took], [["token"], 0]);
  });

  it("is the newer one with no renewal while its token is good, though it may be next to the one read and has no mark", async () => {
    const older = await supabase.issue("a", "expired", { ago: 60 });
    const newer = await supabase.issue("a", "live");
    const { who, paths } = await visit([...newer.cookies, ...older.cookies], { known: [older, newer] });
    assert.deepEqual([who, paths], ["a", []]);
  });

  // Such a token names no key of the project's, so only Supabase can say that it is none of its own.
  for (const [what, header] of Object.entries({ "no key": { alg: "RS256" }, "a secret": { alg: "HS256", kid: "k1" }, "no algorithm": { alg: "none" } })) {
    it(`is the good one under a forged one that names ${what}, whether or not the process has the keys`, async () => {
      for (const hasTheKeys of [true, false]) {
        const { value: { who, writes } } = await timed(async () => {
          await forgetKeys();
          const good = await supabase.issue("b", "live");
          supabase.start([good], "families");
          // As another visit of the same process: two copies of one session make it ask for the keys.
          if (hasTheKeys) await clientWith([...good.cookies, ...(await supabase.issue("b", "expired", { ago: 4000 })).cookies]).client.auth.getClaims();
          const { client, writes } = clientWith([...good.cookies, ...forge(lower, 7200, { header })]);
          return { value: undefined, who: (await client.auth.getClaims()).data?.claims.session_id, writes };
        });
        assert.deepEqual([who, writes], ["b", []], hasTheKeys ? "with the keys" : "without them");
      }
    });
  }

  it("is another one of the same person when the one read is over", async () => {
    // One with a good token is asked about, as it may have been signed out from another device.
    for (const [other, calls] of [[b, ["token", "user"]], [expiredB, ["token", "token"]]] as const) {
      const { who, paths, writes } = await visit([other, over]);
      assert.deepEqual([who, paths, supabase.revoked], ["b", calls, []]);
      const cookie = writes.findLast(({ name }) => name === COOKIE_NAME);
      assert.equal(storedSessions([[cookie!]], SUPABASE_URL)[0]?.id, "b");
    }
    // Kept by an earlier visit, too.
    const kept = await keptCookiesOf(storedSessions([b.cookies], SUPABASE_URL)[0]!, SUPABASE_URL);
    assert.equal((await visit([...kept, over], { known: [b, over] })).who, "b");
  });

  // Of a session that is over the older copies are too: asking for them would use up the calls there are for the others.
  it("is the one after a session that is over too, however many copies the browser has of that one", async () => {
    const copies = await Promise.all(Array.from({ length: MAX_OTHER_SESSIONS }, (_, i) => supabase.issue("b", "dead", { ago: 100 + i })));
    const { who, paths } = await visit([...copies, await supabase.issue("c", "expired", { ago: 5000 }), over]);
    assert.deepEqual([who, paths], ["c", ["token", "token", "token"]]);
  });

  // Eight others at most, as each one is a call: the ninth, the only one here that is good, is not got to.
  it("asks about eight other sessions at most when the one read is over, and then is nobody", async () => {
    const others = await Promise.all(Array.from({ length: MAX_OTHER_SESSIONS }, (_, i) => supabase.issue(`d${i}`, "dead", { ago: 100 + i })));
    const { who, paths } = await visit([await supabase.issue("c", "expired", { ago: 5000 }), ...others, over]);
    assert.deepEqual([who, paths], [undefined, Array.from({ length: 1 + MAX_OTHER_SESSIONS }, () => "token")]);
  });

  it("is none, and never one of somebody else or a forged one, when there is no other", async () => {
    for (const [sent, ids] of [[[theirs, over], ["b"]], [[dead, over], []]] as const) {
      const { who, kept, writes } = await visit([...sent]);
      assert.deepEqual([who, idsOf(kept)], [undefined, ids]);
      assert.equal(writes.findLast(({ name }) => name === COOKIE_NAME)?.value, "");
    }
    assert.equal((await visit([...forge(b, 7200), ...over.cookies], { known: [over] })).who, undefined);
  });

  // `validation_failed`: a refresh token that is none of Supabase's, or from after its database was put back.
  it("is another one of the same person, and never one of somebody else, when Supabase will never take the refresh token of the one read", async () => {
    const never = (): Answer => {
      let renewals = 0;
      return (path) => (path === "token" && renewals++ === 0 ? json(400, { code: "validation_failed", message: "Refresh token is not valid" }) : undefined);
    };
    for (const [other, calls] of [[b, ["token", "user"]], [expiredB, ["token", "token"]]] as const) {
      const { who, paths, writes } = await visit([other, a], { answer: never() });
      assert.deepEqual([who, paths, supabase.revoked], ["b", calls, []]);
      assert.equal(storedSessions([[writes.findLast(({ name }) => name === COOKIE_NAME)!]], SUPABASE_URL)[0]?.id, "b");
    }
    const { who, kept, writes, paths } = await visit([theirs, a], { answer: never() });
    assert.deepEqual([who, paths, idsOf(kept).sort(), supabase.revoked], [undefined, ["token", "user"], ["a", "b"], []]);
    assert.equal(writes.findLast(({ name }) => name === COOKIE_NAME)?.value, "");
  });

  it("is unknown, and the cookies stay, when the other one cannot be renewed now", async () => {
    let renewals = 0;
    const answer: Answer = (path) => (path === "token" && renewals++ > 0 ? json(429, { code: "over_request_rate_limit" }) : undefined);
    const { who, writes } = await visit([expiredB, over], { answer });
    assert.deepEqual([who, writes], [undefined, []]);
  });
});

describe("a session that was signed out", () => {
  const mark = (ids: string) => ({ name: SIGNED_OUT, value: ids });

  it("is left by its id, for as long as an access token lasts, and by nothing else", async () => {
    supabase.start([a, b], "families");
    const { client, writes } = clientWith([...b.cookies, ...a.cookies]);
    assert.equal((await client.auth.signOut()).error, null);
    const left = [...new Map(writes.map((cookie) => [cookie.name, cookie])).values()].filter(({ value }) => value);
    assert.deepEqual(left.map(({ name, value }) => [name, value.split(".").sort().join(".")]), [[SIGNED_OUT, "a.b"]]);
    assert.deepEqual([left[0]?.options.maxAge, left[0]?.options.httpOnly, left[0]?.options.domain], [3600, true, ".moilolon.com"]);
  });

  // A visit that was still running wrote it after the sign-out, and its token would be good for an hour.
  it("is nobody when a visit writes it back, and its cookies are removed once Supabase says it is over", async () => {
    const { who, paths, writes, kept } = await visit([mark("x.b"), ...b.cookies], { known: [] });
    assert.deepEqual([who, paths, kept], [undefined, ["user"], []]);
    assert.equal(writes.findLast(({ name }) => name === COOKIE_NAME)?.value, "");
  });

  it("is nobody, and its cookies stay, while Supabase does not say", async () => {
    for (const fails of [() => json(500, {}), hang]) {
      const { who, writes } = await visit([mark("b"), ...b.cookies], { answer: (path) => (path === "user" ? fails() : undefined) });
      assert.deepEqual([who, writes], [undefined, []]);
    }
  });

  it("goes on when it is still valid, as anybody may plant that cookie, and nothing is written", async () => {
    const { who, writes, paths } = await visit([mark("b"), ...b.cookies], { known: [b] });
    assert.deepEqual([who, writes, paths], ["b", [], ["user"]]);
    // With an expired token its renewal says it.
    const renewed = await visit([mark("b"), ...expiredB.cookies], { known: [expiredB] });
    assert.deepEqual([renewed.who, renewed.paths], ["b", ["token"]]);
  });

  it("is one of 32 at most, whatever the cookies say", async () => {
    supabase.start([a], "families");
    const ids = Array.from({ length: 200 }, (_, i) => `${i}`.padStart(64, "0")).join(".");
    const { client, writes } = clientWith([mark(ids), ...a.cookies]);
    await client.auth.signOut();
    const value = writes.find(({ name, value }) => name === SIGNED_OUT && value)?.value ?? "";
    assert.ok(value.split(".")[0] === "a" && value.length <= 32 * 37, `${value.length}`);
  });

  // The copy read has run out, so nothing is asked about it, and another has a token still good: a kept one, or
  // an older session cookie of the same name. Under a cookie Supabase did not sign, too.
  const others = async () => {
    const [ran, copy] = [await supabase.issue("b", "expired", { ago: 10, life: 600 }), await supabase.issue("b", "live", { life: 400 })];
    const forged = forge(await supabase.issue("f", "live"), 1000);
    const beside = await supabase.issue("t", "live", { user: SOMEONE_ELSE });
    return {
      "a kept copy": [...(await keptCookiesOf(storedSessions([copy.cookies], SUPABASE_URL)[0]!, SUPABASE_URL)), ...ran.cookies],
      "an older session cookie": [...copy.cookies, ...ran.cookies],
      // With another person's session beside them, or a forged cookie alone is read as it is.
      "a copy under a forged cookie": [...beside.cookies, ...copy.cookies, ...forged],
    };
  };
  const sessionWritten = (writes: Cookie[]) => writes.findLast(({ name }) => name === COOKIE_NAME)?.value;

  it("is nobody by another copy with a good token, and its cookies are removed once Supabase says it is over", async () => {
    for (const [what, sent] of Object.entries(await others())) {
      const { who, paths, writes } = await visit([mark("b"), ...sent], { known: [] });
      // The removal takes the other cookies too, which are asked about: two more beside a forged one.
      const calls = what === "a copy under a forged cookie" ? ["user", "user", "user"] : ["user"];
      assert.deepEqual([who, paths, sessionWritten(writes)], [undefined, calls, ""], what);
    }
  });

  it("is nobody by another copy with a good token, and its cookies stay, while Supabase does not say", async () => {
    for (const [what, sent] of Object.entries(await others())) for (const fails of [() => json(500, {}), hang]) {
      const { who, writes } = await visit([mark("b"), ...sent], { known: [], answer: (path) => (path === "user" ? fails() : undefined) });
      assert.deepEqual([who, writes], [undefined, []], what);
    }
  });

  it("is read by another copy with a good token when Supabase says it is still valid, with that one call", async () => {
    const [ran, copy] = [await supabase.issue("b", "expired", { ago: 10, life: 600 }), await supabase.issue("b", "live", { life: 400 })];
    const sent = [...(await keptCookiesOf(storedSessions([copy.cookies], SUPABASE_URL)[0]!, SUPABASE_URL)), ...ran.cookies];
    const { who, paths, writes } = await visit([mark("b"), ...sent], { known: [copy] });
    assert.deepEqual([who, paths, writes], ["b", ["user"], []]);
    // With no such id, or the id of another session, nothing is asked.
    for (const cookies of [sent, [mark("x"), ...sent]]) {
      const other = await visit(cookies, { known: [copy] });
      assert.deepEqual([other.who, other.paths], ["b", []]);
    }
  });

  // The older copy is sent, as the keys come too late to choose, and its renewal is refused once they are here.
  it("is nobody by the newer copy that answers for a renewal that failed, when Supabase says it is over", async () => {
    const [older, newer] = [await supabase.issue("b", "expired", { ago: 4000 }), await supabase.issue("b", "live", { life: 600 })];
    const sent = [...(await keptCookiesOf(storedSessions([newer.cookies], SUPABASE_URL)[0]!, SUPABASE_URL)), ...older.cookies];
    for (const [known, who] of [[[], undefined], [[older, newer], "b"]] as const) {
      const { value } = await timed(async () => {
        await forgetKeys();
        supabase.start([...known], "families");
        const { client } = clientWith([mark("b"), ...sent], { answer: async (path) => (path.includes("jwks") ? void (await waiting(3000)) : path === "token" ? waiting(1000).then(() => json(429, { code: "over_request_rate_limit" })) : undefined) });
        return (await client.auth.getClaims()).data?.claims.session_id;
      });
      assert.equal(value, who);
    }
  });

  // A copy kept with no access token is renewed to be read, and `refreshSession()` then renews it again: the one just
  // written answers when that fails. No sign-out left its id, so nothing is asked about it.
  it("is not one that no sign-out left the id of: its newer copy answers for a renewal that failed with no call", async () => {
    const [ran, other] = [await supabase.issue("b", "expired"), await supabase.issue("c", "live")];
    const short = await keptCookiesOf({ ...storedSessions([ran.cookies], SUPABASE_URL)[0]!, accessToken: "" }, SUPABASE_URL);
    for (const marks of [[], [mark("x")]]) for (const fails of [() => json(429, { code: "over_request_rate_limit" }), hang]) {
      supabase.start([ran, other], "families");
      const jar = new Map([...marks, { name: `${COOKIE_NAME}-signed-in`, value: "b" }, ...short, ...other.cookies].map(({ name, value }) => [name, value]));
      const sent = [...jar].map(([name, value]) => ({ name, value }));
      let renewals = 0;
      const { client, paths } = clientWith(sent, {
        store: {
          getAll: () => [...jar].map(([name, value]) => ({ name, value })),
          setAll: (list) => list.forEach(({ name, value }) => void (value ? jar.set(name, value) : jar.delete(name))),
        },
        answer: (path) => (path === "token" && renewals++ > 0 ? fails() : undefined),
      });
      const { value: { data, error } } = await timed(() => client.auth.refreshSession());
      // The one call is about the session the renewal takes the cookie of.
      assert.deepEqual([supabase.idOf(data.session?.access_token), error, paths], ["b", null, ["token", "user", "token"]]);
    }
  });

  it("is nobody by the newer copy that answers for a renewal that failed, while Supabase does not say", async () => {
    const [older, newer] = [await supabase.issue("b", "expired", { ago: 4000 }), await supabase.issue("b", "live", { life: 600 })];
    const sent = [...(await keptCookiesOf(storedSessions([newer.cookies], SUPABASE_URL)[0]!, SUPABASE_URL)), ...older.cookies];
    for (const fails of [() => json(500, {}), hang]) {
      const { value, took } = await timed(async () => {
        await forgetKeys();
        supabase.start([older, newer], "families");
        const { client, writes } = clientWith([mark("b"), ...sent], { answer: async (path) => (path.includes("jwks") ? void (await waiting(3000)) : path === "token" ? waiting(4000).then(() => json(429, { code: "over_request_rate_limit" })) : fails()) });
        return [await readVisitor(client), writes];
      });
      assert.deepEqual(value, [UNKNOWN, []]);
      assert.ok(took <= AUTH_TIMEOUT_MS, `${took} ms`);
    }
  });

  // Of the next session of the same person. Its token is good: nobody, as nothing of supabase-js says that a call
  // failed. Its token has run out: it is renewed as the one read, and a renewal that fails is unknown.
  it("is over, and Supabase does not say of the next one: nobody, or unknown when a renewal of the next one failed", async () => {
    const cases = [
      [await supabase.issue("n", "live", { life: 2000 }), (path: string) => (path === "user" ? "n" : undefined), null],
      [await supabase.issue("n", "expired"), (path: string) => (path === "token" ? "n" : undefined), UNKNOWN],
    ] as const;
    for (const [next, isOfNext, expected] of cases) {
      supabase.start([next], "families");
      const kept = await keptCookiesOf(storedSessions([next.cookies], SUPABASE_URL)[0]!, SUPABASE_URL);
      const { client } = clientWith([mark("b"), ...kept, ...(await supabase.issue("b", "live")).cookies], {
        fetch: async (input, init) =>
          (isOfNext(String(input).includes("/token") ? "token" : String(input).split("/").at(-1)!) && supabase.sessionOf(init) === "n"
            ? json(500, {})
            : supabase.fetch(input, init)),
      });
      assert.equal(await readVisitor(client), expected);
    }
  });

  it("gives way to one somebody signed in with later", async () => {
    const { who, paths } = await visit([mark("b"), ...(await supabase.issue("c", "live")).cookies, ...b.cookies], { known: [await supabase.issue("c", "live")] });
    assert.deepEqual([who, paths], ["c", ["user", "user"]]);
  });
});

describe("the time limit", () => {
  it("holds for a sign-out from more sessions than it asks for without looking", async () => {
    const many = await Promise.all(Array.from({ length: 12 }, (_, i) => supabase.issue(`${i}`, "live")));
    supabase.start(many, "families");
    const { client, writes } = clientWith(many.flatMap(({ cookies }) => cookies), { answer: hang });
    const { value: { error }, took } = await timed(() => client.auth.signOut());
    assert.ok(error && took <= AUTH_TIMEOUT_MS, `${error}, ${took} ms`);
    assert.equal(writes.findLast(({ name }) => name === COOKIE_NAME)?.value, "");
  });
});

describe("the cookie that keeps a session", () => {
  it("has its two tokens and the attributes and the lifetime of a session cookie, and is not read", async () => {
    const { kept: both, writes } = await visit([b, a]);
    const kept = both.filter((cookie) => idsOf([cookie])[0] === "b");
    const [session] = storedSessions([b.cookies], SUPABASE_URL);
    assert.deepEqual(kept.map(({ value }) => value), [`${session?.accessToken}.${session?.refreshToken}`]);
    assert.match(kept[0]?.name ?? "", /-kept-[0-9a-f]{16}$/);
    assert.deepEqual(kept[0]?.options, writes.find(({ name, value }) => name === COOKIE_NAME && value)?.options);
    assert.equal(kept[0]?.options.maxAge, 400 * 24 * 60 * 60);
    assert.deepEqual(storedSessions([kept], SUPABASE_URL), []);
    // Alone, it is nobody and asks for nothing.
    const alone = await visit(kept, { known: [b] });
    assert.deepEqual([alone.who, alone.paths, alone.writes], [undefined, [], []]);
    // Written again when its session cookie is lost, as another host may be removing it, and not when it is not.
    const next = await visit([...b.cookies, ...kept, ...a.cookies], { known: [a, b] });
    assert.deepEqual(idsOf(next.kept).toSorted(), ["a", "b"]);
    const later = await visit([...kept, ofDomain(a)], { known: [a, b] });
    assert.deepEqual(idsOf(later.kept), []);
  });

  it("lasts as long as an access token when Supabase says that its refresh token had been used", async () => {
    const answer: Answer = (path) => (path === "token" ? json(400, { code: "refresh_token_already_used", message: "Used" }) : undefined);
    const { kept, who } = await visit([a], { answer });
    assert.deepEqual([who, idsOf(kept), kept[0]?.options.maxAge], [undefined, ["a"], 3600]);
  });

  // It may still be a session at Supabase, which a sign-out has to ask for; a visit asks for it no more when no cookie names it.
  it("lasts as long as an access token when Supabase will never take its refresh token, and the next visit asks nothing when no cookie names it", async () => {
    const answer: Answer = (path) => (path === "token" ? json(400, { code: "validation_failed", message: "Refresh token is not valid" }) : undefined);
    const { kept, who, writes, paths } = await visit([a], { answer });
    assert.deepEqual([who, paths, idsOf(kept), kept[0]?.options.maxAge], [undefined, ["token"], ["a"], 3600]);
    assert.deepEqual([...new Set(writes.filter(({ name }) => name.trim() === COOKIE_NAME).map(({ value }) => value))], [""]);
    const next = await visit(kept, { known: [a], answer });
    assert.deepEqual([next.who, next.paths, next.writes], [undefined, [], []]);
  });

  // The session of the last sign-in is read wherever it is, a kept cookie too: each client asks for it once more, for the
  // hour that cookie lasts, and does not write it again.
  it("is asked for again by the next visit while the last sign-in is the one Supabase will never take the refresh token of", async () => {
    const answer: Answer = (path) => (path === "token" ? json(400, { code: "validation_failed", message: "Refresh token is not valid" }) : undefined);
    const signedIn = { name: `${COOKIE_NAME}-signed-in`, value: "a" };
    const { kept } = await visit([a, signedIn], { answer });
    assert.deepEqual([idsOf(kept), kept[0]?.options.maxAge], [["a"], 3600]);
    const next = await visit([signedIn, ...kept], { known: [a], answer });
    assert.deepEqual([next.who, next.paths, next.kept], [undefined, ["token"], []]);
    // Once that cookie has run out the browser does not have the session, and nothing is asked.
    const later = await visit([signedIn], { known: [a], answer });
    assert.deepEqual([later.who, later.paths, later.writes], [undefined, [], []]);
  });

  it("is in chunks when it is long", async () => {
    const long = await supabase.issue("b", "live", { pad: 2100, user: SOMEONE_ELSE });
    const { kept } = await visit([long, over]);
    assert.deepEqual(kept.map(({ name }) => name.slice(-2)), [".0", ".1"]);
    assert.ok(kept.every(({ value }) => value.length <= 3180));
    assert.deepEqual(idsOf(kept), ["b"]);
  });

  it("has only the refresh token when there is no room for more, and a sign-out ends that session", async () => {
    const many = await Promise.all(Array.from({ length: 12 }, (_, i) => supabase.issue(`${i}`, "live", { user: `person ${i}` })));
    const { kept } = await visit([...many, ofDomain(a)], { known: [a, ...many] });
    assert.ok(lengthOf(kept) <= MAX_KEPT_LENGTH, `${lengthOf(kept)}`);
    const sessions = keptSessions([kept], SUPABASE_URL);
    assert.ok(sessions.some(({ accessToken }) => accessToken === "") && sessions.some(({ accessToken }) => accessToken !== ""));
    assert.deepEqual(sessions.map(({ id }) => id).filter((id) => id !== "a").sort(), many.map(({ id }) => id).sort());
    supabase.start(many, "families");
    const { client } = clientWith(kept);
    assert.equal((await client.auth.signOut()).error, null);
    assert.equal(supabase.valid.size, 0);
  });

  // The header has to have room for both until the next renewal.
  // This host may have two session cookies, when nothing says which is of the domain, or another one, unseen here.
  it("has only the refresh token when two session cookies as long would leave no room in the header", async () => {
    for (const [size, isShort] of [[1500, false], [4000, true]] as const) {
      const [one, other] = [await supabase.issue("a", "expired", { size }), await supabase.issue("b", "live", { size, user: SOMEONE_ELSE })];
      for (const [sent, isKnown] of [[one.cookies, false], [[ofDomain(one)], true]] as const) {
        const { kept, writes } = await visit([...other.cookies, ...sent], { known: [one, other] });
        assert.deepEqual(keptSessions([kept], SUPABASE_URL).map(({ accessToken }) => accessToken === ""), [isShort, isShort]);
        assert.equal(writes.some(({ name }) => name.endsWith(" ")), isKnown);
      }
    }
  });

  it("stays in the limit with the ones kept before, and when some do not fit the next sign-out says so", async () => {
    const many = await Promise.all(Array.from({ length: 40 }, (_, i) => supabase.issue(`${i}`.padStart(36, "0"), "live", { user: `${i}`.padStart(36, "1") })));
    const { kept } = await visit([...many, a]);
    assert.ok(kept.some(({ name }) => name === `${KEPT}more`) && lengthOf(kept) <= MAX_KEPT_LENGTH, `${lengthOf(kept)}`);
    const again = await visit([...many.flatMap(({ cookies }) => cookies), ...kept, ...a.cookies], { known: [a, ...many] });
    const now = new Map([...kept, ...again.writes].filter(({ name }) => name.startsWith(KEPT)).map(({ name, value }) => [name, value]));
    assert.ok(lengthOf([...now].map(([name, value]) => ({ name, value })).filter(({ value }) => value)) <= MAX_KEPT_LENGTH);
    supabase.start(many, "families");
    assert.match((await clientWith(kept).client.auth.signOut()).error?.message ?? "", /more sessions/);
  });
});

it("a sign-out ends a session of which only the refresh token is left, as when its first chunk was written over", async () => {
  const { refresh_token, expires_at } = JSON.parse(cookieValueOf(storedSessions([b.cookies], SUPABASE_URL)[0]!));
  for (const [refreshToken, left] of [[refresh_token, 0], ["of-nobody", 1]] as const) {
    supabase.start([b]);
    const value = JSON.stringify({ access_token: "no token {", refresh_token: refreshToken, expires_at });
    const { error } = await clientWith([{ name: COOKIE_NAME, value }]).client.auth.signOut();
    assert.deepEqual([error, supabase.valid.size], [null, left]);
  }
});

it("a sign-in keeps the session it replaces, for the next sign-out", async () => {
  const [session] = storedSessions([(await supabase.issue("c", "live")).cookies], SUPABASE_URL);
  const answer = { access_token: session?.accessToken, refresh_token: session?.refreshToken, token_type: "bearer", expires_in: 3600, user: { id: "x" } };
  const { client, writes, paths } = await visit([b], { answer: (path) => (path === "token" ? json(200, answer) : undefined) });
  await client.auth.signInWithPassword({ email: "someone@example.com", password: "x" });
  assert.deepEqual([paths, supabase.revoked], [["token"], []]);
  assert.ok(idsOf(writes.filter(({ name }) => name.startsWith(KEPT))).includes("b"));
});
