// How long a visit and a sign-out take, and who the visitor is, when the signing keys, the renewal or
// what Supabase says of a session are slow or never come. By a clock of the test (`timed`), so the
// machine may be as busy as it likes. In each case the process has no signing keys yet.
import assert from "node:assert/strict";
import { after as afterAll, before, describe, it, mock } from "node:test";
import { NextRequest, NextResponse } from "next/server.js";
import { AUTH_TIMEOUT_MS } from "../src/client.ts";
import { signedInCookieName } from "../src/cookies.ts";
import { createRouteClient, UNREACHABLE_HEADER, updateSession } from "../src/next.ts";
import { COOKIE_NAME, forge, forwarded, hang, standStill, SUPABASE_URL, timed, waiting, type HeldSession } from "./helpers.ts";
import { clientWith, ofDomain, SIGNED_OUT, supabase } from "./visit-harness.ts";

const saved = { ...process.env };
const realFetch = globalThis.fetch;
standStill(); // What is outside `timed`.
before(() => {
  Object.assign(process.env, { SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY: "sb_publishable_test", AUTH_COOKIE_DOMAIN: ".moilolon.com" });
  mock.method(console, "error", () => {}); // supabase-js prints each renewal that fails.
});
afterAll(() => {
  process.env = saved;
  globalThis.fetch = realFetch;
  mock.restoreAll();
});

const HANGS = Infinity;
const DELAYS = [0, 2400, 2600, 4700, HANGS];
type Slow = Record<"token" | "jwks" | "user", number>;
const slows: Slow[] = DELAYS.flatMap((token) => DELAYS.flatMap((jwks) => [0, 4700].map((user) => ({ token, jwks, user }))));

/** What the browser sends, the last one the cookie read, and the sessions Supabase knows. */
type Sent = { cookies: { name: string; value: string }[]; known: HeldSession[]; needsRenewal?: boolean };
const all = (...known: HeldSession[]): Sent => ({ cookies: known.flatMap(({ cookies }) => cookies), known });
const issue = supabase.issue;
const older = () => issue("a", "expired", { ago: 4000 });
const mark = { name: SIGNED_OUT, value: "a" };

// The session read is good, and the visitor known as long as what is needed to say so comes in time.
const good: Record<string, () => Promise<Sent>> = {
  "one with a good token": async () => ({ ...all(await issue("a", "live")), needsRenewal: false }),
  "an expired one": async () => all(await issue("a", "expired")),
  "an expired one and another one": async () => all(await issue("b", "live"), await issue("a", "expired")),
  "an expired one and the one of somebody else": async () => all(await issue("b", "live", { user: "someone-else" }), await issue("a", "expired")),
  "an expired one and an older copy": async () => all(await older(), await issue("a", "expired")),
  "an older copy and the newest": async () => {
    const [before, now] = [await older(), await issue("a", "expired")];
    return { cookies: [...now.cookies, ...before.cookies], known: [before, now] };
  },
  // With the newest one there, no renewal is needed.
  "an older copy, and the newest with a good token": async () => {
    const [before, now] = [await older(), await issue("a", "live")];
    return { cookies: [...now.cookies, ...before.cookies], known: [before, now], needsRenewal: false };
  },
  "an older copy, and the newest of the domain": async () => {
    const [before, now] = [await older(), await issue("a", "live")];
    return { cookies: [ofDomain(now), ...before.cookies], known: [before, now], needsRenewal: false };
  },
};
// The last cookie is of somebody else, and the id of the last sign-in says which one to read.
for (const [what, kind] of [["the last sign-in under the one of somebody else", "live"], ["the last sign-in, expired, under the one of somebody else", "expired"]] as const) {
  good[what] = async () => {
    const sent = all(await issue("a", kind), await issue("b", "live", { user: "someone-else" }));
    return { cookies: [...sent.cookies, { name: signedInCookieName(SUPABASE_URL), value: "a" }], known: sent.known, needsRenewal: kind === "expired" };
  };
}
// It is not, or it has to be asked about.
const doubtful: Record<string, () => Promise<Sent>> = {
  "one that is over and another one": async () => all(await issue("b", "live"), await issue("a", "dead")),
  "one that is over and others that expired": async () => all(await issue("c", "expired"), await issue("b", "expired"), await issue("a", "dead")),
  "one that was signed out and another one": async () => {
    const sent = all(await issue("b", "live"), await issue("a", "closed"));
    return { ...sent, cookies: [...sent.cookies, mark] };
  },
  "a forged one and an expired one": async () => {
    const [b, a] = [await issue("b", "expired"), await issue("a", "expired")];
    return { cookies: [...b.cookies, ...forge(a, -60)], known: [b] };
  },
  "a forged one and one with a good token": async () => {
    const [b, a] = [await issue("b", "live"), await issue("a", "live")];
    return { cookies: [...b.cookies, ...forge(a, 7200)], known: [b] };
  },
};

let cases = 0;
/**
 * Runs something with a browser that has `make()`, and Supabase as slow as `slow`. After each slow answer
 * the clock jumps `stall` ms at once.
 */
async function slowly<T>(make: () => Promise<Sent>, slow: Partial<Slow> & { logout?: number }, run: (cookies: Sent["cookies"]) => Promise<T>, isReversed = false, stall = 0) {
  let start = 0;
  const { value: { value, sent } } = await timed(async () => {
    const sent = await make();
    supabase.start(sent.known, "families");
    globalThis.fetch = async (input, init) => {
      const path = new URL(String(input)).pathname.split("/").at(-1)!.replace(".json", "") as keyof Slow;
      const ms = slow[path] ?? 0;
      if (ms === HANGS) return hang();
      if (ms > 0) await waiting(ms);
      // The machine was busy when the answer came: the time has gone and no timer has run yet.
      if (ms > 0 && stall > 0) mock.timers.tick(stall);
      init?.signal?.throwIfAborted();
      return supabase.fetch(input, init);
    };
    start = Date.now();
    const value = await run(sent.cookies);
    return { value: { value, took: Date.now() - start }, sent };
  }, ++cases * 11 * 60_000, isReversed);
  return { ...value, sent };
}

const visits: Record<string, (cookies: Sent["cookies"]) => Promise<string | undefined>> = {
  "a client": async (cookies) => (await clientWith(cookies, { answer: () => undefined, fetch: globalThis.fetch }).client.auth.getClaims()).data?.claims.session_id,
  "proxy.ts and its page": async (cookies) => {
    const headers = { cookie: cookies.map(({ name, value }) => `${name}=${encodeURIComponent(value)}`).join("; ") };
    const answer = await updateSession(new NextRequest("https://moilolon.com/", { headers }));
    const request = forwarded("https://moilolon.com/", answer);
    if (request.headers.has(UNREACHABLE_HEADER)) return undefined; // As `getSession` does.
    const page = createRouteClient(request, NextResponse.json(null));
    return (await page.auth.getClaims()).data?.claims.session_id;
  },
};

for (const [how, visit] of Object.entries(visits)) {
  describe(`a visit of ${how}, whatever is slow`, () => {
    for (const [what, make] of Object.entries({ ...good, ...doubtful })) {
      it(`${what}: it takes ${AUTH_TIMEOUT_MS} ms at most${what in good ? ", and the visitor is known if the renewal and the keys come in time" : ""}`, async () => {
        const wrong: string[] = [];
        // Of what runs out at the same moment either may be the first, and the visit has to be as long.
        for (const slow of slows) for (const isReversed of [false, true]) {
          const { value: who, took, sent } = await slowly(make, slow, visit, isReversed);
          const name = `${JSON.stringify(slow, (_, value) => (value === HANGS ? "hangs" : value))}${isReversed ? ", the last timer first" : ""}`;
          if (took > AUTH_TIMEOUT_MS) wrong.push(`${name}: ${took} ms`);
          const isKnown = slow.jwks < AUTH_TIMEOUT_MS && (sent.needsRenewal === false || slow.token < AUTH_TIMEOUT_MS);
          if (what in good && (who === "a") !== isKnown) wrong.push(`${name}: ${who ?? "nobody"}`);
        }
        assert.deepEqual(wrong, []);
      });
    }
  });
}

// The renewal supabase-js began waits for a sign-in on its way with the same client, or the new session could be lost.
it("a visit in a client where a sign-in hangs, or takes longer, ends within the limit with the session before", async () => {
  for (const [signIn, renewal] of [[HANGS, 0], [HANGS, 2400], [2 * AUTH_TIMEOUT_MS, 0], [2 * AUTH_TIMEOUT_MS, 4700]] as const) {
    const { value: { who, took } } = await timed(async () => {
      const a = await issue("a", "expired");
      supabase.start([a], "families");
      const fetch: typeof globalThis.fetch = async (input, init) => {
        const ms = String(input).includes("grant_type=password") ? signIn : String(input).includes("/token") ? renewal : 0;
        if (ms === HANGS) return hang();
        if (ms > 0) await waiting(ms);
        return supabase.fetch(input, init);
      };
      const { client } = clientWith(a.cookies, { fetch });
      void client.auth.signInWithPassword({ email: "someone@example.com", password: "x" }).catch(() => undefined);
      const start = Date.now();
      return { who: (await client.auth.getClaims()).data?.claims.session_id, took: Date.now() - start };
    }, ++cases * 11 * 60_000);
    assert.deepEqual([who, took], ["a", AUTH_TIMEOUT_MS], `a sign-in of ${signIn} and a renewal of ${renewal}`);
  }
});

// Without a word of `proxy.ts` that the time had run out, the page would wait for as long again.
describe("a visit of proxy.ts and its page, when the machine stalls as the answers come", () => {
  const STALL = 400;
  for (const [what, make] of Object.entries({ ...good, ...doubtful })) {
    it(`${what}: the page does not wait again`, async () => {
      const wrong: string[] = [];
      for (const slow of slows) {
        const { took } = await slowly(make, slow, visits["proxy.ts and its page"]!, false, STALL);
        // The keys, a renewal and a question about a session may come late, each once at most by then.
        if (took > AUTH_TIMEOUT_MS + 3 * STALL) wrong.push(`${JSON.stringify(slow, (_, value) => (value === HANGS ? "hangs" : value))}: ${took} ms`);
      }
      assert.deepEqual(wrong, []);
    });
  }
});

describe("a sign-out, whatever is slow", () => {
  const many = (length: number) => async () =>
    all(...(await Promise.all(Array.from({ length }, (_, i) => issue(`${i}`, i % 2 ? "live" : "expired", i % 4 === 3 ? { user: "someone-else" } : {})))));
  // Forty are more than it ends one by one: the person of the rest is signed out of everywhere too.
  const several: Record<string, () => Promise<Sent>> = { "twelve sessions": many(12), "forty sessions": many(40) };
  // A forged one that says to be the newer copy of the one read: without the keys nothing says which is.
  const beside = (kind: "live" | "expired") => async (): Promise<Sent> => {
    const a = await issue("a", kind);
    return { cookies: [...forge(a, 7200), ...a.cookies], known: [a] };
  };
  const states: Record<string, () => Promise<Sent>> = {
    ...good,
    "a forged newer copy and the good one": beside("live"),
    "a forged newer copy and the good one, expired": beside("expired"),
    ...several,
  };
  for (const [what, make] of Object.entries(states)) {
    // Two limits: the renewal it may need, and what ends the sessions.
    it(`${what}: it takes ${2 * AUTH_TIMEOUT_MS} ms at most, removes the cookies, and ends the session if each answer comes in time`, async () => {
      const wrong: string[] = [];
      let withKeys = 0;
      for (const token of DELAYS) for (const logout of DELAYS) for (const jwks of [0, 2600, HANGS]) {
        const { value: { error, left }, took } = await slowly(make, { token, logout, jwks }, async (cookies) => {
          const { client, writes } = clientWith(cookies, { fetch: globalThis.fetch });
          const { error } = await client.auth.signOut({ scope: "local" });
          return { error, left: new Map(writes.map(({ name, value }) => [name, value])).get(COOKIE_NAME) };
        });
        const name = `renewal ${token}, sign-out ${logout}, keys ${jwks}`;
        if (took > 2 * AUTH_TIMEOUT_MS) wrong.push(`${name}: ${took} ms`);
        // The keys make it wait only when there are more sessions than it asks for without looking.
        if (jwks === 0) withKeys = took;
        else if (logout === 0 && !(what in several) && took > withKeys + 250) wrong.push(`${name}: ${took} ms, and ${withKeys} with the keys`);
        if (left !== "") wrong.push(`${name}: the cookie stays`);
        if (supabase.valid.size > 0 && !error) wrong.push(`${name}: ${[...supabase.valid.keys()]} valid, and no error`);
        if (what === "an expired one" && Math.max(token, logout) < AUTH_TIMEOUT_MS && (error || supabase.valid.size > 0)) wrong.push(`${name}: ${error}`);
      }
      assert.deepEqual(wrong, []);
    });
  }
});
