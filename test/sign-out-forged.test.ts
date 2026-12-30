// A sign-out when the browser also holds sessions nobody issued: any host under the domain can set
// a cookie. Each one says it is the real session, and most that it expires later, as if the real
// one were what it was before a renewal. The real one has to be revoked all the same.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { check, DOMAIN, linesOf, routes, signOut, supabase } from "./sign-out-harness.ts";
import { keptCookiesOf, storedSessions, type Cookie } from "../src/stored-session.ts"; // After the harness, which loads what Next.js needs first.
import { cookiesOf, forge, forgetKeys, giveKeys, SUPABASE_URL, timed, waiting, type HeldSession, type TestKey } from "./helpers.ts";
import { clientWith } from "./visit-harness.ts";

const LONG = 3500; // More than one cookie holds.
const shapes = [["whole", 0], ["chunks", LONG]] as const;
const reals = await Promise.all(
  (["live", "expired"] as const).flatMap((kind) =>
    shapes.map(async ([shape, size]) => ({ what: `${kind} ${shape}`, session: await supabase.issue("real", kind, { size }) })),
  ),
);

describe("a sign-out from a session and a forged one with its session_id", () => {
  for (const route of routes) {
    it(route.name, (t) => check(t, "states", async (add) => {
      for (const { what, session } of reals) {
        for (const [shape, size] of shapes) {
          for (const life of [7200, -30]) {
            const forged = forge(session, life, { size });
            for (const [place, other] of [["", DOMAIN], [DOMAIN, ""]] as const) {
              const both = [linesOf(session.cookies, place), linesOf(forged, other)];
              for (const [order, lines] of [["before", both], ["after", both.toReversed()]] as const) {
                add(`${what} of the ${place ? "domain" : "host"} ${order} a forged ${shape}, life ${life}`, await signOut([session], lines.flat(), route));
              }
            }
          }
        }
      }
    }));
  }
});

describe("a sign-out from a session among many forged ones", () => {
  const header = (cookies: { name: string; value: string }[][]) =>
    cookies.flat().map(({ name, value }) => `${name}=${value}`).join("; ");
  for (const route of routes.filter(({ first }) => !first)) {
    it(route.name, async (t) => {
      await check(t, "states", async (add) => {
        for (const { what, session } of reals) {
          for (const [shape, size] of shapes) {
            const planted = Array.from({ length: 12 }, (_, n) => forge(session, 7200, { size, n }));
            for (const n of [2, 5, 8, 9, 12]) {
              for (const at of new Set([0, n >> 1, n - 1, n])) {
                const cookies = [...planted.slice(0, at), session.cookies, ...planted.slice(at, n)];
                const { wrong, valid } = await signOut([session], [], route, { header: header(cookies) });
                // Of more than eight nobody signed it asks for eight, and says that there were more.
                const isTold = n > 8 && wrong === "error The browser holds more sessions than one sign-out revokes: some may still be valid";
                add(`${what} after ${at} of ${n} forged ${shape}`, { wrong: isTold && valid.length === 0 ? "" : wrong });
              }
            }
          }
        }
      });
    });
  }
});

const keep = (cookies: Cookie[]) => keptCookiesOf(storedSessions([cookies], SUPABASE_URL)[0]!, SUPABASE_URL);

describe("a sign-out from more than eight sessions, two of them with a forged copy", () => {
  it("asks for the ones Supabase signed first, so each has all the time however slow it is", async () => {
    const held = await Promise.all([..."abcdefgh"].map((id) => supabase.issue(id, "live")));
    const [read, ...others] = held as [HeldSession, ...HeldSession[]];
    // They say to be issued after the real ones, and to run out after them.
    const iat = Math.floor(Date.now() / 1000) + 60;
    const forged = others.slice(0, 2).map((one, n) => forge(one, 7200, { n, iat }));
    const kept = (await Promise.all([...others.map(({ cookies }) => cookies), ...forged].map(keep))).flat();
    supabase.start(held, "families");
    const answer = async (path: string) => void (path.includes("jwks") || (await waiting(3000)));
    const { client } = clientWith([...kept, ...read.cookies], { answer, fetch: supabase.fetch });
    const { value: { error } } = await timed(async () => {
      await forgetKeys();
      return client.auth.signOut({ scope: "local" });
    });
    assert.deepEqual([[...supabase.valid.keys()], error], [[], null]);
  });
});

describe("a sign-out just after the project changes its signing key, in a process that has the one before", () => {
  // The first copies are signed with the key the process has, and the last one with the new one. Another was issued between.
  async function copies() {
    const made = [];
    for (const [ago, gitHub] of [[1300, false], [700, false], [60, true]] as const) made.push(await supabase.issue("a", "expired", { life: 600, ago, gitHub }));
    return made as [HeldSession, HeldSession, HeldSession];
  }
  interface Options {
    scope?: "local" | "global";
    /** Whether `signOut()` is called with nothing, which is the scope `global`. */
    isBare?: boolean;
    keysIn?: number;
    hasKeys?: boolean;
    ms?: number;
    /** How long the request takes to give its cookies, the first time the sign-out asks for them. */
    cookiesIn?: number;
  }
  async function signOutThen(known: HeldSession[], sent: Cookie[], { scope = "global", isBare = false, keysIn = 0, hasKeys = true, ms = 0, cookiesIn = 0 }: Options = {}) {
    const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
    supabase.start(known, "families");
    let asked = 0;
    let isSigningOut = false;
    const seen = async () => {
      if (isSigningOut && cookiesIn) await waiting(((isSigningOut = false), cookiesIn));
      return [sent];
    };
    const { client } = clientWith(sent, { store: { seen }, fetch: async (input, init) => {
      if (String(input).endsWith("jwks.json")) {
        asked++;
        await waiting(keysIn);
      } else if (ms) await waiting(ms);
      return supabase.fetch(input, init);
    } });
    const { value: { error }, took } = await timed(async () => {
      await (hasKeys ? giveKeys({ jwk: keys[0] } as TestKey) : forgetKeys());
      isSigningOut = true;
      return isBare ? client.auth.signOut() : client.auth.signOut({ scope });
    });
    return { error, valid: [...supabase.valid.keys()].toSorted(), asked, took };
  }

  it("asks for the newest copy first, and ends the other sessions of the person when it has to", async () => {
    const [first, between, newest] = await copies();
    const [device, theirs] = [await supabase.issue("device", "live"), await supabase.issue("b", "live", { user: "someone-else" })];
    const forged = forge(newest, 7200, { iat: Math.floor(Date.now() / 1000) + 60 });
    const lasts: [string, Cookie[]][] = [["no session cookie", []], ["one of somebody else", theirs.cookies], ["one of the session that Supabase did not sign", forged]];
    for (const [what, last] of lasts) for (const scope of ["local", "global"] as const) {
      const sent = [...(await keep(first.cookies)), ...(await keep(newest.cookies)), ...last];
      const { error, valid } = await signOutThen([first, between, newest, device, theirs], sent, { scope });
      const left = [...(last === theirs.cookies ? [] : ["b"]), ...(scope === "local" ? ["device"] : [])];
      assert.deepEqual([error, valid], [null, left], `${what}, ${scope}`);
    }
  });

  it("waits for the keys 250 ms at most, and with one call", async () => {
    const [first, , newest] = await copies();
    const sent = [...(await keep(first.cookies)), ...(await keep(newest.cookies))];
    assert.deepEqual(await signOutThen([first, newest], sent, { keysIn: 200 }), { error: null, valid: [], asked: 1, took: 200 });
    assert.deepEqual(await signOutThen([first, newest], sent, { keysIn: 9000 }), { error: null, valid: [], asked: 1, took: 250 });
    // The 250 ms count from the start of the sign-out, and not from when it looks at the order.
    assert.deepEqual(await signOutThen([first, newest], sent, { keysIn: 9000, cookiesIn: 100 }), { error: null, valid: [], asked: 1, took: 250 });
  });

  // The older copy waits for half the time, and then its refresh token ends the session before the newest one signs out.
  it("says that it did not end the other sessions of the person, when Supabase is too slow for it", async () => {
    const [first, between, newest] = await copies();
    const device = await supabase.issue("device", "live");
    const sent = [...(await keep(first.cookies)), ...(await keep(newest.cookies))];
    // The answer to the older copy comes in time, or not.
    for (const [ms, keysIn] of [[2400, 200], [2600, 0]] as const) for (const scope of ["local", "global"] as const) {
      const { error, valid } = await signOutThen([first, between, newest, device], sent, { scope, ms, keysIn });
      assert.deepEqual([Boolean(error), valid], [scope === "global", ["device"]], `${ms}, ${scope}`);
    }
    // `signOut()` with nothing is the scope `global`.
    const bare = await signOutThen([first, between, newest, device], sent, { isBare: true, ms: 2600 });
    assert.deepEqual([Boolean(bare.error), bare.valid], [true, ["device"]], "no scope");
    // Somebody else signed out of everywhere, by the session cookie, says nothing of the other sessions of this person.
    const theirs = await supabase.issue("b", "live", { user: "someone-else" });
    const both = await signOutThen([first, between, newest, device, theirs], [...sent, ...theirs.cookies], { ms: 2600 });
    assert.deepEqual([Boolean(both.error), both.valid], [true, ["device"]], "beside a session of somebody else");
  });

  it("does not ask for them when they would change nothing", async () => {
    const [first, between, newest] = await copies();
    const other = await supabase.issue("b", "live", { gitHub: true });
    const live = await supabase.issue("c", "live");
    const old = await supabase.issue("c", "expired", { ago: 4000, gitHub: true });
    const states: [string, HeldSession[], Options?][] = [
      ["one copy of each session", [newest, other]],
      ["the keys here verify all the copies", [first, between]],
      ["the copy that names another key is older", [old, live]],
      ["there are no keys", [first, newest], { hasKeys: false }],
    ];
    for (const [what, held, options] of states) {
      const sent = (await Promise.all(held.map(({ cookies }) => keep(cookies)))).flat();
      assert.equal((await signOutThen(held, sent, options)).asked, 0, what);
    }
    // A token that names no key, as of a project that signs with a secret: no key that comes would verify it.
    const unnamed = forge(newest, 7200, { iat: Math.floor(Date.now() / 1000) + 60, header: { alg: "HS256", typ: "JWT" } });
    const sent = [...(await keep(first.cookies)), ...(await keep(unnamed))];
    assert.equal((await signOutThen([first, between, newest], sent)).asked, 0, "the copy that says to be the newest names no key");
  });

  it("ends the real copy, no later than the keys take, when another names a key that is not published", async () => {
    const [first, , newest] = await copies();
    const forged = forge(newest, 7200, { iat: Math.floor(Date.now() / 1000) + 60, header: { alg: "ES256", typ: "JWT", kid: "nobody" } });
    const sent = [...(await keep(first.cookies)), ...(await keep(forged)), ...(await keep(newest.cookies))];
    const { error, valid, took } = await signOutThen([first, newest], sent, { scope: "local", keysIn: 100 });
    assert.deepEqual([error, valid, took], [null, [], 100]);
  });
});

describe("a sign-out from eight sessions or fewer, one of them with a forged copy", () => {
  // With the keys in the process, and each call as long as said.
  async function signOutSlowly(sent: Cookie[], ms: number) {
    const { keys } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
    const asked: string[] = [];
    const answer = async (path: string) => void (asked.push(path), await waiting(ms));
    const { client } = clientWith(sent, { answer, fetch: supabase.fetch });
    const { value: { error } } = await timed(async () => {
      await giveKeys(...keys.map((jwk: TestKey["jwk"]) => ({ jwk })));
      return client.auth.signOut({ scope: "local" });
    });
    return { error, valid: [...supabase.valid.keys()], others: asked.filter((path) => path !== "logout" && path !== "token") };
  }

  it("asks for the one Supabase signed first, by the keys the process has and with no call for them", async () => {
    const [read, real] = [await supabase.issue("a", "live"), await supabase.issue("b", "live", { life: 3000 })];
    const now = Math.floor(Date.now() / 1000);
    // It says to be issued last and runs out first, or last.
    for (const life of [1800, 7200]) {
      const sent = [...(await keep(real.cookies)), ...(await keep(forge(real, life, { iat: now + 60 }))), ...read.cookies];
      supabase.start([read, real], "families");
      assert.deepEqual(await signOutSlowly(sent, 3000), { error: null, valid: [], others: [] });
    }
  });

  it("asks for the one Supabase signed at once also when the forged one is the one read", async () => {
    const real = await supabase.issue("a", "live");
    for (const kept of [false, true]) {
      supabase.start([real], "families");
      const forged = forge(real, 7200, { iat: Math.floor(Date.now() / 1000) + 60 });
      const { valid } = await signOutSlowly([...(kept ? await keep(real.cookies) : real.cookies), ...forged], 3000);
      assert.deepEqual(valid, [], `kept: ${kept}`);
    }
  });

  it("does not wait for one nobody can tell that says to be the newest, when the one read may be sent", async () => {
    const [read, newer] = [await supabase.issue("a", "expired", { life: 600, ago: 600 }), await supabase.issue("a", "expired", { life: 600, ago: 90 })];
    // It says to be issued after both, and it names no key.
    const forged = forge(read, -1, { iat: Math.floor(Date.now() / 1000) - 640, header: { alg: "HS256", typ: "JWT" } });
    supabase.start([read, newer], "families");
    assert.deepEqual((await signOutSlowly([...forged, ...newer.cookies, ...read.cookies], 4000)).valid, []);
  });

  it("asks for the newest copy before a cookie with its access token and an older refresh token", async () => {
    const read = await supabase.issue("a", "live");
    const copies = [];
    for (const ago of [9000, 6000, 3000]) copies.push(await supabase.issue("b", "expired", { ago }));
    const [oldest, , newest] = copies as [HeldSession, HeldSession, HeldSession];
    const { refreshToken, exp } = storedSessions([oldest.cookies], SUPABASE_URL)[0]!;
    const mix = cookiesOf(newest.token, { refresh_token: refreshToken, expires_at: exp, user: { id: newest.user } });
    supabase.start([read, ...copies], "families");
    assert.deepEqual(await signOutSlowly([...mix, ...(await keep(newest.cookies)), ...read.cookies], 100), { error: null, valid: [], others: [] });
  });
});
