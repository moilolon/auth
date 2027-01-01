// A sign-out of this browser alone (`local`) with more sessions than it ends one by one: the one it reads
// and 32 more. The ones beyond them, when Supabase signed their tokens, end with a sign-out of everywhere
// (`global`) of the person they are of, one call for each person. With 33 or fewer there is none, or with 32
// or fewer when the cookie it reads is one Supabase did not sign. What else somebody planted changes nothing.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AUTH_TIMEOUT_MS } from "../src/client.ts";
import { check, planted, routes, signOut, supabase } from "./sign-out-harness.ts";
import { COOKIE_NAME, cookiesOf, forge, json, type HeldSession, type Kind } from "./helpers.ts";

type Cookies = { name: string; value: string }[];
const headerOf = (cookies: Cookies) => cookies.map(({ name, value }) => `${name}=${value}`).join("; ");
const header = (sessions: HeldSession[]) => headerOf(sessions.flatMap(({ cookies }) => cookies));
const TOO_MANY = "The browser holds more sessions than one sign-out revokes: some may still be valid";
// The visitor is the person of the harness, who also has a session in another browser.
const issue = (count: number, user?: string, kind: (i: number) => Kind = (i) => (i % 2 ? "expired" : "live"), name = user ?? "own") =>
  Promise.all(Array.from({ length: count }, (_, i) => supabase.issue(`${name} ${i}`, kind(i), { user, life: 3600 - i })));

const asked = () => supabase.calls.filter(({ url }) => url.endsWith("logout?scope=global")).length;
const signOuts = () => supabase.calls.filter(({ url }) => url.includes("/logout")).length;
const plain = routes[0]!;
const signOutsIn = routes.filter(({ first, last }) => !first && last === "route"); // With and without `proxy.ts`.

const [own, one, two, dead] = [await issue(45), await issue(45, "one"), await issue(45, "two"), await issue(45, undefined, () => "closed", "dead")];

describe("a sign-out from more sessions than it ends one by one", () => {
  // [what, the sessions with the one it reads the last, who is signed out of everywhere]
  const [me, ONE, TWO] = [own[0]!.user, "one", "two"];
  const cases: [string, HeldSession[], string[]][] = [
    ["34 of one person", own.slice(0, 34), [me]],
    ["45 of one person", own, [me]],
    ["45 of one person, an expired one read", own.toReversed().slice(1), [me]],
    ["17 and 17 of two people", [...one.slice(0, 17), ...own.slice(0, 17)], [ONE]],
    ["40 and 40 of two people", [...one.slice(0, 40), ...own.slice(0, 40)], [me, ONE]],
    ["34 of somebody else and one of the visitor", [...one.slice(0, 34), own[0]!], [ONE]],
    ["15 of two people and 20 of the visitor", [...one.slice(0, 15), ...two.slice(0, 15), ...own.slice(0, 20)], [me]],
  ];
  for (const route of routes) {
    it(route.name, (t) => check(t, "states", async (add) => {
      for (const [what, sessions, people] of cases) {
        const { wrong, valid, everywhere } = await signOut(sessions, [], route, { header: header(sessions) });
        // A visit before it in the same request ends some first, and then there may be fewer to end.
        const isRight = route.first || route.proxy
          ? everywhere.every((user) => people.includes(user)) && asked() <= 8
          : `${everywhere.toSorted()}` === `${people.toSorted()}` && asked() === people.length;
        add(what, { wrong: [wrong, valid.length === 0 && isRight ? "" : `${valid.length} valid, everywhere: ${everywhere}, ${asked()} calls`].filter(Boolean).join("; ") });
      }
    }));
  }

  it("ends one by one the sessions of the people who have fewer, the visitor among them", async () => {
    const sessions = [...one.slice(0, 40), ...own.slice(0, 3)];
    const { wrong, valid, everywhere } = await signOut(sessions, [], plain, { header: header(sessions) });
    assert.deepEqual([wrong, valid, everywhere, asked()], ["", [], [ONE], 1]);
    assert.ok(signOuts() <= 34, `${signOuts()}`);
  });

  it("keeps the visitor out of it when everybody has as many", async () => {
    const many = (await Promise.all(Array.from({ length: 36 }, (_, i) => issue(1, `person ${i}`)))).flat();
    // The one it reads is not among the 32 others: here the visitor has it and another one.
    for (const sessions of [[...many, own[0]!], [...many, own[1]!, own[0]!]]) {
      const { wrong, valid, everywhere } = await signOut(sessions, [], plain, { header: header(sessions) });
      assert.deepEqual([wrong, valid, everywhere.length, everywhere.includes(me)], ["", [], sessions.length - 33, false]);
    }
  });

  it("ends everywhere every person with sessions beyond, however many they are", async () => {
    const many = (await Promise.all(Array.from({ length: 45 }, (_, i) => issue(1, `person ${i}`, () => "live")))).flat();
    const { wrong, valid, everywhere } = await signOut(many, [], plain, { header: header(many) });
    assert.deepEqual([valid.length, everywhere.length, signOuts(), wrong.endsWith(`error ${TOO_MANY}`)], [0, 12, 45, false]);
  });

  it("asks with another session of the person when the first one was over", async () => {
    const sessions = [...dead.slice(0, 37), ...own.slice(0, 5)];
    for (const list of [sessions, sessions.toReversed()]) {
      const { wrong, valid } = await signOut(list, [], plain, { header: header(list) });
      assert.deepEqual([wrong, valid], ["", []]);
      assert.ok(asked() <= 8, `${asked()}`);
    }
  });
});

describe("a sign-out from as many sessions as it ends one by one, or fewer", async () => {
  const cases: [string, HeldSession[]][] = [
    ["33 of one person", own.slice(0, 33)],
    ["16 and 17 of two people", [...one.slice(0, 16), ...own.slice(0, 17)]],
    ["33 people", (await Promise.all(Array.from({ length: 33 }, (_, i) => issue(1, `person ${i}`)))).flat()],
    ["32, of which many are over", [...dead.slice(0, 20), ...own.slice(0, 12)]],
  ];
  for (const route of routes) {
    it(`never signs anybody out of everywhere: ${route.name}`, (t) => check(t, "states", async (add) => {
      for (const [what, sessions] of cases) {
        const { wrong, valid } = await signOut(sessions, [], route, { header: header(sessions) });
        add(what, { wrong: wrong || (valid.length || asked() ? `${valid.length} valid, ${asked()} calls for everywhere` : "") });
      }
    }));
  }

  // [what somebody planted beside the sessions, before or after them]
  const forged = own.slice(0, 40).map((session, n) => forge(session, 7200, { n })).flat();
  const [live, second] = [own[0]!, own[2]!];
  // The same good token beside another refresh token each time: one session, however many cookies.
  const copies = Array.from({ length: 40 }, (_, i) => cookiesOf(live.token, { refresh_token: `planted${i}` })).flat();
  // As a visit keeps the ones it has no room for: with no token that anybody could check.
  const short = Array.from({ length: 40 }, (_, i) => ({ name: `${COOKIE_NAME}-kept-${i}`, value: `..${own[i]!.id.replace(" ", "-")}.${live.user}.planted${i}` }));
  const junk = Object.values(planted).map((value) => ({ name: COOKIE_NAME, value }));
  const plants: Record<string, Cookies> = { "forged tokens": forged, "copies of a good token": copies, "short kept cookies": short, "cookies that are no session": junk };
  for (const [what, cookies] of Object.entries(plants)) {
    for (const route of signOutsIn) {
      it(`nor beside 40 ${what}: ${route.name}`, async () => {
        // The ones that are no session have one more token Supabase signed.
        for (const sessions of [[live], [live, second], own.slice(0, 31)]) {
          for (const list of [[...cookies, ...sessions.flatMap((session) => session.cookies)], [...sessions.flatMap((session) => session.cookies), ...cookies]]) {
            const { valid } = await signOut(sessions, [], route, { header: headerOf(list) });
            assert.deepEqual([valid, asked()], [[], 0], `${sessions.length}`);
          }
        }
      });
    }
  }

  // The one it reads is asked for apart from the 32, and here that is none of the signed ones.
  it("takes one session less when the cookie it reads is one Supabase did not sign", async () => {
    const secret = { header: { alg: "HS256", typ: "JWT" } };
    const last: Record<string, Cookies> = { forged: forge(live, 7200), "signed with a secret": forge(live, 7200, secret), "no session": [{ name: COOKIE_NAME, value: "junk" }] };
    for (const [what, cookies] of Object.entries(last)) {
      for (const [count, everywhere] of [[32, 0], [33, 1]] as const) {
        const { valid } = await signOut(own.slice(0, count), [], plain, { header: headerOf([...own.slice(0, count).flatMap((session) => session.cookies), ...cookies]) });
        assert.deepEqual([valid, asked()], [[], everywhere], `${count}, ${what}`);
      }
    }
  });

  it("ends every session beside chunks planted to make copies of a good token", async () => {
    // The first chunk of the visitor's session goes with each second one, and each of those with each third.
    const long = await supabase.issue("long", "live", { size: 6000 });
    const [first, middle, last] = long.cookies;
    const changed = (cookie: { name: string; value: string }, n: number) => ({ ...cookie, value: `${cookie.value.slice(0, 40)}${String(n).padStart(4, "A")}${cookie.value.slice(44)}` });
    const chunks = [first!, ...[0, 1, 2, 3, 4, 5, 6].map((n) => changed(middle!, n)), middle!, ...[0, 1, 2, 3, 4, 5, 6].map((n) => changed(last!, n)), last!];
    for (const route of routes) {
      const { valid } = await signOut([long, second], [], route, { header: headerOf([...second.cookies, ...chunks]) });
      assert.deepEqual([valid, asked()], [[], 0], route.name);
    }
  });
});

describe("a sign-out of everywhere of the ones beyond", () => {
  // The calls to sign out of everywhere, as Supabase answers them.
  async function failing(answer: (token: string) => Response | Promise<Response> | undefined, sessions: HeldSession[]) {
    const { fetch } = supabase;
    let failed = 0;
    supabase.fetch = async (input, init) => {
      const token = (new Headers(init?.headers).get("authorization") ?? "").replace("Bearer ", "");
      const given = String(input).endsWith("logout?scope=global") ? answer(token) : undefined;
      if (given) failed++;
      return given ?? fetch(input, init);
    };
    try {
      return { ...(await signOut(sessions, [], plain, { header: header(sessions) })), failed };
    } finally {
      supabase.fetch = fetch;
    }
  }

  const answers: Record<string, () => Response | Promise<Response>> = {
    "a 429": () => json(429, { code: "over_request_rate_limit", message: "Too many" }),
    "a 500": () => json(500, { message: "Down" }),
    "a 401 of a gateway": () => json(401, { message: "No" }),
    "a 403 of a hook": () => json(403, { code: "unknown", message: "No" }),
    "a 404 of a gateway": () => json(404, { message: "No" }),
    "a 200, which is not of Supabase": () => json(200, {}),
    "a network error": () => Promise.reject(new TypeError("fetch failed")),
    "a time limit": () => Promise.reject(new DOMException(`Supabase did not answer in ${AUTH_TIMEOUT_MS} ms`, "TimeoutError")),
  };
  for (const [what, answer] of Object.entries(answers)) {
    it(`returns the error when it gets ${what}, having ended the others one by one`, async () => {
      const { wrong, valid, failed } = await failing(answer, own.slice(0, 40));
      assert.match(wrong, /error (?!null)/);
      // The one that fails is asked for once more.
      assert.deepEqual([valid.length, failed], [7, 2]);
    });
  }

  it("returns the error when it fails for one of two people, and ends the other", async () => {
    const mine = new Set(one.map(({ token }) => token));
    const sessions = [...one.slice(0, 40), ...own.slice(0, 40)];
    const { wrong, valid } = await failing((token) => (mine.has(token) ? json(500, {}) : undefined), sessions);
    assert.match(wrong, /error (?!null)/);
    assert.ok(valid.length > 0 && valid.every((id) => id.startsWith("one ")), `${valid}`);
  });

  it("is never of somebody else when the refresh token beside the good one was", async () => {
    // As a mix of chunks may have it: a token of somebody that has run out beside the refresh token of another.
    const other = await supabase.issue("other", "live", { user: "third" });
    const elsewhere = await supabase.issue("other elsewhere", "live", { user: "third" });
    const { refresh_token } = JSON.parse(Buffer.from(other.cookies[0]!.value.slice(7), "base64url").toString());
    const expired = await issue(40, "one", () => "expired", "expired");
    const mixed = expired.flatMap(({ token }) => cookiesOf(token, { refresh_token }));
    const { valid } = await signOut([elsewhere, other, own[0]!], [], plain, { header: headerOf([...mixed, ...own[0]!.cookies]), again: true });
    assert.deepEqual([valid, asked()], [["other elsewhere"], 0]);
  });
});
