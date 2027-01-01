// How long a visit and a sign-out take, and who the visitor is, when the signing keys, the renewal or
// what Supabase says of a session are slow or never come. By a clock of the test (`timed`), so the
// machine may be as busy as it likes. In each case the process has no signing keys yet; where it says that it got them
// for an expired visit, it begins without them and has those of the first one.
import assert from "node:assert/strict";
import { after as afterAll, before, describe, it, mock } from "node:test";
import { NextRequest, NextResponse } from "next/server.js";
import { AUTH_TIMEOUT_MS, createSessionClient, type CookieStore } from "../src/client.ts";
import { signedInCookieName } from "../src/cookies.ts";
import { signatureChecker } from "../src/keys.ts";
import { createRouteClient, UNREACHABLE_HEADER, updateSession } from "../src/next.ts";
import { readSession } from "../src/session.ts";
import { keptCookiesOf, storedSessions } from "../src/stored-session.ts";
import { bodyOf, COOKIE_NAME, forge, forgetKeys, forwarded, giveKeys, hang, json, makeKey, memoryStore, sessionCookie, signToken, SOMEONE, standStill, SUPABASE_URL, testConfig, timed, waiting, type HeldSession } from "./helpers.ts";
import { clientWith, idsOf, ofDomain, SIGNED_OUT, supabase } from "./visit-harness.ts";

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

/**
 * Runs something with a browser that has `make()`, and Supabase as slow as `slow`. After each slow answer
 * the clock jumps `stall` ms at once.
 */
async function slowly<T>(make: () => Promise<Sent>, slow: Partial<Slow> & { logout?: number }, run: (cookies: Sent["cookies"]) => Promise<T>, isReversed = false, stall = 0) {
  let start = 0;
  const { value: { value, sent } } = await timed(async () => {
    await forgetKeys();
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
  }, isReversed);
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
      await forgetKeys();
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
    });
    assert.deepEqual([who, took], ["a", AUTH_TIMEOUT_MS], `a sign-in of ${signIn} and a renewal of ${renewal}`);
  }
});

// It waits for what a renewal gave to be written, and one that failed gave nothing.
it("a sign-in Supabase refuses returns with its answer when the renewal beside it failed", async () => {
  for (const isNetwork of [false, true]) for (const how of ["setSession", "refreshSession", "signInWithPassword"] as const) {
    const { value: { error, took } } = await timed(async () => {
      await forgetKeys();
      const [a, b] = [await issue("a", "live"), await issue("b", "live", { user: "someone-else" })];
      supabase.start([a, b], "families");
      const fetch: typeof globalThis.fetch = async (input, init) => {
        if (String(input).includes("/jwks")) return supabase.fetch(input, init);
        await waiting(String(init?.body).includes(bodyOf(a).refresh_token) ? 100 : 300);
        if (isNetwork) throw new TypeError("fetch failed");
        return Response.json({ code: "unexpected_failure", message: "x" }, { status: 500 });
      };
      const { auth } = clientWith(a.cookies, { fetch }).client;
      const { access_token, refresh_token } = bodyOf(b);
      const start = Date.now();
      const signed: Promise<{ error: unknown }> = how === "setSession" ? auth.setSession({ access_token, refresh_token })
        : how === "refreshSession" ? auth.refreshSession({ refresh_token }) : auth.signInWithPassword({ email: "someone@example.com", password: "x" });
      const answer = signed.then(({ error }) => ({ error, took: Date.now() - start }));
      await auth.refreshSession();
      return answer;
    });
    assert.ok(error && took < 1000, `${how}, ${isNetwork ? "the network" : "a 500"}: ${error}, ${took} ms`);
  }
});

// Each question about another session is one more, and each new call of the site gives the one on its way longer.
it("a visit that looks for another session of the person takes a limit at most, however many calls of the site begin meanwhile", async () => {
  for (const kind of ["dead", "closed"] as const) for (const count of [3, 8]) for (const ms of [1000, 2000]) {
    const { value: { who, took } } = await timed(async () => {
      await forgetKeys();
      const ids = Array.from({ length: count }, (_, i) => `s${i}`);
      const [read, ...others] = [await issue("a", kind), ...(await Promise.all(ids.map((id, i) => issue(id, kind, kind === "dead" ? { ago: 100 + i } : { life: 3000 - i }))))];
      supabase.start([read, ...others], "families");
      const cookies = [...others.flatMap(({ cookies }) => cookies), ...read.cookies, ...(kind === "closed" ? [mark] : [])];
      const fetch: typeof globalThis.fetch = async (input, init) => {
        const url = String(input);
        if (url.includes("messages")) return Response.json([]);
        if (!url.includes("jwks")) await waiting(ms);
        init?.signal?.throwIfAborted();
        return supabase.fetch(input, init);
      };
      const { client } = clientWith(cookies, { fetch });
      let isDone = false;
      const start = Date.now();
      const asked = client.auth.getUser().finally(() => void (isDone = true));
      while (!isDone) {
        void client.from("messages").select().then(() => undefined, () => undefined);
        await Promise.race([asked, waiting(700)]);
      }
      return { who: (await asked).data.user?.id, took: Date.now() - start };
    });
    assert.equal(who, undefined);
    assert.ok(took <= AUTH_TIMEOUT_MS, `${kind}, ${count} of ${ms} ms: ${took} ms`);
  }
});

// Each has its own time: what another one has used, or what has no limit, is not taken from it.
describe("a call of the site while others of the same client are on their way", () => {
  type Client = ReturnType<typeof clientWith>["client"];
  const asks: Record<string, (client: Client, token?: string) => Promise<string>> = {
    getUser: async (client) => (await client.auth.getUser()).data.user?.id ? "known" : "nobody",
    "getUser with its token": async (client, token) => (await client.auth.getUser(token)).data.user?.id ? "known" : "nobody",
    getClaims: async (client) => ((await client.auth.getClaims()).data ? "known" : "nobody"),
    "getUser and signOut": async (client) => `${await asks.getUser!(client)}, ${await asks.signOut!(client)}`,
    signOut: async (client) => `${(await client.auth.signOut({ scope: "local" })).error ?? "no error"}, valid: ${[...supabase.valid.keys()]}`,
    // Of this one supabase-js tells nobody before it asks.
    "signOut everywhere": async (client) => `${(await client.auth.signOut()).error ?? "no error"}, valid: ${[...supabase.valid.keys()]}`,
  };
  const right: Record<string, string> = { getUser: "known", "getUser with its token": "known", getClaims: "known", "getUser and signOut": "known, no error, valid: ", signOut: "no error, valid: ", "signOut everywhere": "no error, valid: " };
  const query = async (client: Client, ms: number) => void (await client.from(`messages-${ms}`).select());
  const others: Record<string, (client: Client) => Promise<unknown>> = {
    "a data query of 9 s": (client) => query(client, 9000),
    "queries of 2 s, one beginning before the other ends": async (client) => {
      const inTurns = async () => {
        for (let i = 0; i < 4; i++) await query(client, 2000);
      };
      const first = inTurns();
      await waiting(1000);
      await Promise.all([first, inTurns()]);
    },
    "a sign-in that never answers": (client) => client.auth.signInWithPassword({ email: "someone@example.com", password: "x" }),
    // Of what has a limit, too: whose token it is, which only Supabase says.
    "a question to Supabase that never answers": (client) => client.auth.getUser("x.y.z"),
    "questions of 2 s, one beginning before the other ends": async (client) => {
      const inTurns = async () => {
        for (let i = 0; i < 4; i++) await client.auth.getUser("x.y.z");
      };
      const first = inTurns();
      await waiting(1000);
      await Promise.all([first, inTurns()]);
    },
  };
  // The token runs out before the route asks, or not.
  for (const [what, other] of Object.entries(others)) for (const [ask, run] of Object.entries(asks)) for (const life of [3600, 93]) {
    it(`${ask} beside ${what}, with a token of ${life} s`, async () => {
      const wrong: string[] = [];
      for (const after of [0, 2000, 4000, 4800, 6000]) {
        const { value: { answer, took } } = await timed(async () => {
          await forgetKeys();
          const a = await issue("a", "live", { life });
          supabase.start([a], "families");
          const fetch: typeof globalThis.fetch = async (input, init) => {
            const url = String(input);
            const isOther = new Headers(init?.headers).get("authorization") === "Bearer x.y.z";
            if (url.includes("grant_type=password") || (isOther && what.includes("never"))) return hang();
            await waiting(url.includes("messages-") ? Number(url.match(/messages-(\d+)/)![1]) : isOther ? 2000 : 300);
            init?.signal?.throwIfAborted();
            return url.includes("messages-") ? Response.json([]) : supabase.fetch(input, init);
          };
          const { client } = clientWith(a.cookies, { fetch });
          void other(client).catch(() => undefined);
          await waiting(after);
          const start = Date.now();
          return { answer: await run(client, a.token), took: Date.now() - start };
        });
        if (answer !== right[ask]) wrong.push(`after ${after}: ${answer}`);
        // A sign-out waits for the sign-in as long as that one has a limit's time, from when it began; and the renewal
        // of a visit, for all of its own.
        const ofSignIn = ask.includes("signOut") ? Math.max(AUTH_TIMEOUT_MS - after, 0) : 0;
        const ofRenewal = !ask.startsWith("signOut") && !ask.endsWith("token") && life < 100 && after >= 4000 ? AUTH_TIMEOUT_MS : 0;
        const wait = what.includes("sign-in") ? Math.max(ofSignIn, ofRenewal) : 0;
        if (took > wait + 1500) wrong.push(`after ${after}: ${took} ms`);
      }
      assert.deepEqual(wrong, []);
    });
  }

  it("setSession and refreshSession with the tokens of another session beside a question that hangs since 4.8 s", async () => {
    for (const how of ["setSession", "refreshSession"] as const) {
      const { value: { error, user } } = await timed(async () => {
        await forgetKeys();
        const [a, b] = [await issue("a", "live"), await issue("b", "live", { user: "someone-else" })];
        supabase.start([a, b], "families");
        const fetch: typeof globalThis.fetch = async (input, init) => {
          if (new Headers(init?.headers).get("authorization") === "Bearer x.y.z") return hang();
          await waiting(300);
          init?.signal?.throwIfAborted();
          return supabase.fetch(input, init);
        };
        const { client } = clientWith(a.cookies, { fetch });
        void client.auth.getUser("x.y.z").catch(() => undefined);
        await waiting(4800);
        const { error, data } = await client.auth[how](bodyOf(b));
        return { error, user: data.user?.id };
      });
      assert.deepEqual([error, user], [null, "someone-else"], how);
    }
  });

  it("refreshSession with the token of another session has its own time once a sign-out before it is done", async () => {
    const { value: error } = await timed(async () => {
      await forgetKeys();
      const [a, b] = [await issue("a", "live"), await issue("b", "live", { user: "someone-else" })];
      supabase.start([a, b], "families");
      const fetch: typeof globalThis.fetch = async (input, init) => {
        await waiting(String(input).includes("/logout") ? AUTH_TIMEOUT_MS - 200 : 1000);
        init?.signal?.throwIfAborted();
        return supabase.fetch(input, init);
      };
      const { client } = clientWith(a.cookies, { fetch });
      const out = client.auth.signOut({ scope: "local" });
      const { error } = await client.auth.refreshSession({ refresh_token: bodyOf(b).refresh_token });
      return error ?? (await out).error;
    });
    assert.deepEqual([error, [...supabase.valid.keys()]], [null, ["b"]]);
  });

  // On hearing of a renewal supabase-js calls `getSession`, for what a site hears from the database, and that starts
  // the time again too. It may do it another way one day.
  it("what a sign-out asks after a renewal has a time of its own, also when supabase-js calls nothing between them", async () => {
    const { value: error } = await timed(async () => {
      await forgetKeys();
      const a = await issue("a", "expired");
      supabase.start([a], "families");
      const fetch: typeof globalThis.fetch = async (input, init) => {
        await waiting(String(input).includes("jwks") ? 0 : AUTH_TIMEOUT_MS - 500);
        init?.signal?.throwIfAborted();
        return supabase.fetch(input, init);
      };
      const { client } = clientWith(a.cookies, { fetch });
      client.realtime.setAuth = async () => {};
      return (await client.auth.signOut()).error;
    });
    assert.deepEqual([error, [...supabase.valid.keys()]], [null, []]);
  });

  // supabase-js renews the token by itself for it: no call of the site asks who is visiting.
  it("a change of the user renews a token that ran out while a data query was on its way", async () => {
    const { value: error } = await timed(async () => {
      await forgetKeys();
      const a = await issue("a", "live", { life: 95 });
      supabase.start([a], "families");
      const fetch: typeof globalThis.fetch = async (input, init) => {
        if (!String(input).includes("messages-")) return supabase.fetch(input, init);
        await waiting(100_000);
        return Response.json([]);
      };
      const { client } = clientWith(a.cookies, { fetch });
      const other = query(client, 1);
      await waiting(96_000);
      const { error } = await client.auth.updateUser({ data: { name: "x" } });
      await other;
      return error;
    });
    assert.equal(error, null);
  });

  // What it writes takes the cookie of the other session, and it has no limit that says how long there is to end that one.
  it("a change of the user has time to end the other session of the person, however long ago the last question was", async () => {
    const { value } = await timed(async () => {
      await forgetKeys();
      const [other, own] = [await issue("a", "live"), await issue("b", "live")];
      supabase.start([other, own], "families");
      const cookies = [...other.cookies, ...own.cookies];
      const fetch: typeof globalThis.fetch = async (input, init) => (init?.method === "PUT" ? json(200, { id: own.user }) : supabase.fetch(input, init));
      const { client } = clientWith(cookies, { fetch });
      const who = (await client.auth.getUser()).data.user?.id;
      await waiting(2 * AUTH_TIMEOUT_MS);
      const { error } = await client.auth.updateUser({ data: { name: "x" } });
      return { who, error, valid: [...supabase.valid.keys()] };
    });
    assert.deepEqual(value, { who: bodyOf(await issue("b", "live")).user.id, error: null, valid: ["b"] });
  });

  // supabase-js asks whose it is with another of its own calls, which has no time of its own.
  it("getClaims takes a limit at most when it waits for the keys and then has to ask whose a token of a secret is", async () => {
    const { value: took } = await timed(async () => {
      await forgetKeys();
      const [other, own] = [await issue("b", "live", { user: "someone-else" }), await issue("a", "live")];
      supabase.start([other, own], "families");
      const fetch: typeof globalThis.fetch = async (input, init) => {
        await waiting(AUTH_TIMEOUT_MS - 1000);
        init?.signal?.throwIfAborted();
        return String(input).endsWith("/user") ? Response.json({ id: own.user }) : supabase.fetch(input, init);
      };
      const { client } = clientWith([...other.cookies, ...forge(own, 3600, { header: { alg: "HS256", typ: "JWT" } })], { fetch });
      const start = Date.now();
      await client.auth.getClaims();
      return Date.now() - start;
    });
    assert.equal(took, AUTH_TIMEOUT_MS);
  });

  // Supabase says it of the one read when most of the time is gone, and the others are asked about in what is left.
  // With the id a sign-out left, it is asked about before anything else.
  for (const how of ["", ", which a sign-out said"]) it(`getUser takes a limit at most when the session read is over${how} and there are others to ask about`, async () => {
    const { value: { took, calls, kept } } = await timed(async () => {
      await forgetKeys();
      const [other, own] = [await issue("b", "live", { user: "someone-else" }), await issue("a", "live")];
      supabase.start([other], "families");
      const calls: string[] = [];
      const fetch: typeof globalThis.fetch = async (input, init) => {
        calls.push(String(input).split("/").at(-1)!);
        if (calls.at(-1) === "user") await waiting(4500);
        init?.signal?.throwIfAborted();
        return supabase.fetch(input, init);
      };
      const { client, writes } = clientWith([...other.cookies, ...own.cookies, ...(how ? [mark] : [])], { fetch });
      const start = Date.now();
      await client.auth.getUser();
      return { calls, took: Date.now() - start, kept: new Set(writes.filter(({ name, value }) => value && name.includes("-kept-")).map(({ name }) => name)).size };
    });
    // The other one, which Supabase did not say it of in time, is kept.
    assert.deepEqual([calls.filter((call) => call === "user").length, kept, took], [2, 1, AUTH_TIMEOUT_MS]);
  });

  // The last sign-in is read in a kept copy, which does not say whose it is: supabase-js asks and saves the session, as
  // it does after `updateUser`, and the cookies of the other one of the same person are written over.
  for (const [what, wait, took, left] of [
    ["the start of a client that a sign-in waits for", 1900, 3800, 1],
    ["the start of a client that a sign-in waits for", 4500, AUTH_TIMEOUT_MS, 2],
    ["updateUser", 1900, 1900, 1],
    ["updateUser", 4500, AUTH_TIMEOUT_MS / 2, 2],
  ] as const) it(`${what} ends the other session of the person in what is left of the time, with ${wait} ms for each answer`, async () => {
    const { value } = await timed(async () => {
      await forgetKeys();
      const [other, own] = [await issue("b", "live"), await issue("a", "live")];
      supabase.start([other, own], "families");
      const fetch: typeof globalThis.fetch = async (input, init) => {
        const path = new URL(String(input)).pathname.split("/").at(-1)!;
        if (init?.method === "PUT") return Response.json({ id: other.user });
        if (path === "user" || path === "logout") await waiting(wait);
        init?.signal?.throwIfAborted();
        return supabase.fetch(input, init);
      };
      const copy = await keptCookiesOf(storedSessions([other.cookies], SUPABASE_URL)[0]!, SUPABASE_URL);
      const { client, writes } = clientWith([...own.cookies, ...copy, { name: signedInCookieName(SUPABASE_URL), value: "b" }], { fetch });
      // What was asked long before leaves its time to nothing.
      if (what === "updateUser") {
        await client.auth.getUser();
        await waiting(2 * AUTH_TIMEOUT_MS);
      }
      const start = Date.now();
      await (what === "updateUser" ? client.auth.updateUser({ data: { name: "x" } }) : client.auth.initialize());
      return [Date.now() - start, writes.filter(({ name, value }) => value && name.includes("-kept-")).length];
    });
    // The copy of the one that goes on is kept, and the other one when Supabase did not say in time that it is over.
    assert.deepEqual(value, [took, left]);
  });

  // Supabase says that the one read is over when most of its time is gone, and the site calls the client again just
  // before. The time of the next one of the person is still that of the renewal that said it.
  for (const [what, isRenewed] of [["the renewal of the next one", true], ["the call for the keys that say whose the next one is", false]] as const) {
    it(`a visit whose session is over takes a limit, and stays unknown, when ${what} hangs and the site calls again`, async () => {
      const { value: { took, session, removed } } = await timed(async () => {
        await forgetKeys();
        // The second time it is one that a sign-out left the id of: it is asked about, and needs no keys before.
        const [other, own] = [await issue("b", isRenewed ? "expired" : "live"), await issue("a", isRenewed ? "dead" : "closed")];
        supabase.start([other, own], "families");
        const fetch: typeof globalThis.fetch = async (input, init) => {
          if (new Headers(init?.headers).get("authorization") === "Bearer x.y.z") return hang();
          if (String(input).includes("jwks")) return isRenewed ? supabase.fetch(input, init) : hang();
          await (supabase.sessionOf(init) === "a" ? waiting(4000) : hang());
          return supabase.fetch(input, init);
        };
        const { client, writes } = clientWith([...other.cookies, ...own.cookies, ...(isRenewed ? [] : [mark])], { fetch });
        const start = Date.now();
        const visit = client.auth.getSession();
        await waiting(3500);
        void client.auth.getUser("x.y.z").catch(() => undefined);
        const { data } = await visit;
        return { took: Date.now() - start, session: data.session, removed: writes.map(({ name }) => name) };
      });
      assert.deepEqual([took, session, removed], [AUTH_TIMEOUT_MS, null, []]);
    });
  }

  it("getClaims of a token and getSession have their own time beside a question that hangs since 4.8 s", async () => {
    const { value } = await timed(async () => {
      await forgetKeys();
      const answers = [];
      for (const how of ["getClaims", "getSession"] as const) {
        // Its token is to be renewed by the time the site asks.
        const a = await issue("a", "live", { life: 95 });
        supabase.start([a], "families");
        const fetch: typeof globalThis.fetch = async (input, init) => {
          if (new Headers(init?.headers).get("authorization") === "Bearer x.y.z") return hang();
          await waiting(1000);
          init?.signal?.throwIfAborted();
          return supabase.fetch(input, init);
        };
        const { client } = clientWith(how === "getClaims" ? [] : a.cookies, { fetch });
        await waiting(1000);
        void client.auth.getUser("x.y.z").catch(() => undefined);
        await waiting(4800);
        answers.push(how === "getClaims" ? (await client.auth.getClaims(a.token)).data?.claims.session_id : (await client.auth.getSession()).data.session!.refresh_token !== bodyOf(a).refresh_token);
      }
      return answers;
    });
    assert.deepEqual(value, ["a", true]);
  });

  // Each question that says something of the session read has its time, also when the one before is long over.
  it("getUser asks about the others in the time of the question that said that its session is over, and not of one before", async () => {
    const { value: kept } = await timed(async () => {
      await forgetKeys();
      const [other, own] = [await issue("b", "live", { user: "someone-else" }), await issue("a", "live")];
      supabase.start([own], "families");
      const { client, writes } = clientWith([...other.cookies, ...own.cookies]);
      assert.equal((await client.auth.getUser()).error, null);
      await waiting(2 * AUTH_TIMEOUT_MS);
      supabase.valid.delete("a");
      await client.auth.getUser();
      return writes.filter(({ name, value }) => value && name.includes("-kept-")).length;
    });
    // Supabase says that the other one is over too.
    assert.equal(kept, 0);
  });

  // Next.js writes every line again for each one.
  it("a visit and a sign-in write their cookies twice, and once more only after a renewal that was on its way", async () => {
    for (const [what, kind, expected] of [["visit", "expired", 2], ["sign-in", undefined, 2], ["sign-in", "live", 2], ["sign-in", "expired", 3]] as const) {
      const { value: times } = await timed(async () => {
        await forgetKeys();
        const [a, b] = [await issue("a", kind ?? "live"), await issue("b", "live")];
        supabase.start([a], "families");
        let times = 0;
        const fetch: typeof globalThis.fetch = async (input, init) => {
          if (String(input).includes("grant_type=refresh")) await waiting(1000);
          if (!String(input).includes("grant_type=password")) return supabase.fetch(input, init);
          supabase.add(b);
          return Response.json(bodyOf(b));
        };
        const { client } = clientWith(kind ? a.cookies : [], { fetch, store: { setAll: () => void times++ } });
        await (what === "visit" ? client.auth.getSession() : client.auth.signInWithPassword({ email: "someone@example.com", password: "x" }));
        await waiting(2000);
        return times;
      });
      assert.equal(times, expected, `${what}, ${kind}`);
    }
  });

  it("a session Supabase did not say of whether it is over is kept, although a site asked whose it is", async () => {
    for (const [status, code] of [[500, "unexpected_failure"], [429, "over_request_rate_limit"], [403, "bad_jwt"], [403, "session_not_found"]] as const) {
      const { value: kept } = await timed(async () => {
        await forgetKeys();
        // Its token runs out after the question.
        const [other, own] = [await issue("b", "live", { user: "someone-else" }), await issue("a", "live", { life: 95 })];
        supabase.start([other, own], "families");
        const { client, writes } = clientWith([...other.cookies, ...own.cookies], { answer: (path) => (path === "user" ? Response.json({ code, message: "x" }, { status }) : undefined) });
        await client.auth.getUser(other.token);
        await waiting(10_000);
        assert.ok((await client.auth.getSession()).data.session);
        return idsOf(writes.filter(({ value }) => value)).includes("b");
      });
      assert.equal(kept, code !== "session_not_found", code);
    }
  });

  it("a renewal answered in the last millisecond asks about no other session", async () => {
    for (const [left, expected] of [[1, 0], [100, 1]] as const) {
      const { value: { asked, kept } } = await timed(async () => {
        await forgetKeys();
        const [other, own] = [await issue("b", "live", { user: "someone-else" }), await issue("a", "expired")];
        supabase.start([other, own], "families");
        let asked = 0;
        const fetch: typeof globalThis.fetch = async (input, init) => {
          if (String(input).includes("/token")) await waiting(AUTH_TIMEOUT_MS - left);
          if (String(input).endsWith("/user")) asked++;
          return supabase.fetch(input, init);
        };
        const { client, writes } = clientWith([...other.cookies, ...own.cookies], { fetch });
        await client.auth.getSession();
        return { asked, kept: idsOf(writes.filter(({ value }) => value)).includes("b") };
      });
      assert.deepEqual([asked, kept], [expected, true], `${left} ms left`);
    }
  });

  it("a renewal and what it asks about the others take a limit, whatever the site asks meanwhile", async () => {
    const { value: took } = await timed(async () => {
      await forgetKeys();
      const [other, own] = [await issue("b", "live", { user: "someone-else" }), await issue("a", "expired")];
      supabase.start([other, own], "families");
      let asked = 0;
      const fetch: typeof globalThis.fetch = async (input, init) => {
        if (String(input).includes("/token")) await waiting(3000);
        if (String(input).endsWith("/user")) {
          if (++asked > 1) return hang();
          await waiting(1500);
        }
        return supabase.fetch(input, init);
      };
      const { client } = clientWith([...other.cookies, ...own.cookies], { fetch });
      const start = Date.now();
      const visit = client.auth.getSession().then(() => Date.now() - start);
      await waiting(1000);
      await client.auth.getUser(other.token);
      return visit;
    });
    assert.equal(took, AUTH_TIMEOUT_MS);
  });

  // The clock the time goes by is behind the timers by less than two milliseconds, as it may be in Node.js.
  it("getClaims asks for the keys once when the timer ends just before its time", async () => {
    const { value: { calls, took } } = await timed(async () => {
      await forgetKeys();
      const [other, own] = [await issue("b", "live", { user: "someone-else" }), await issue("a", "live")];
      supabase.start([other, own], "families");
      const calls: string[] = [];
      const fetch: typeof globalThis.fetch = (input) => {
        calls.push(String(input).split("/").at(-1)!);
        return hang();
      };
      const start = Date.now();
      const clock = mock.method(performance, "now", () => (Date.now() > start ? Date.now() - 1.6 : start));
      try {
        await clientWith([...other.cookies, ...own.cookies], { fetch }).client.auth.getClaims();
      } finally {
        clock.mock.restore();
      }
      return { calls, took: Date.now() - start };
    });
    assert.deepEqual([calls, took], [["jwks.json"], AUTH_TIMEOUT_MS]);
  });

  // Of two called at once, each waits for the first for all that it may take, or the second would not know of it.
  it("a sign-in and a sign-out that take almost all their time still go one after the other", async () => {
    for (const isFirst of [true, false]) for (const kind of ["live", "expired"] as const) {
      const writes = new Map<string, string>();
      const { value: errors } = await timed(async () => {
        await forgetKeys();
        const [a, b] = [await issue("a", kind), await issue("b", "live")];
        supabase.start([a], "families");
        const fetch: typeof globalThis.fetch = async (input, init) => {
          const url = String(input);
          // The renewal and the sign-out have a limit each, and the sign-in as long as the first of them. One that
          // comes second is quick: begun too soon, it would be answered while the sign-out runs.
          if (!url.includes("jwks")) await waiting(!isFirst && url.includes("grant_type=password") ? 300 : AUTH_TIMEOUT_MS - 200);
          init?.signal?.throwIfAborted();
          if (!url.includes("grant_type=password")) return supabase.fetch(input, init);
          supabase.add(b);
          return Response.json(bodyOf(b));
        };
        const { client, writes: all } = clientWith(a.cookies, { fetch });
        const calls = [() => client.auth.signInWithPassword({ email: "someone@example.com", password: "x" }), () => client.auth.signOut({ scope: "local" })];
        const answers = await Promise.all((isFirst ? calls : calls.toReversed()).map((run) => run()));
        await waiting(1000);
        for (const { name, value } of all) writes.set(name, value);
        return answers.map(({ error }) => error);
      });
      assert.deepEqual([errors, [...supabase.valid.keys()], Boolean(writes.get(COOKIE_NAME))], [[null, null], isFirst ? [] : ["b"], !isFirst], `${isFirst ? "the sign-in" : "the sign-out"} first, ${kind}`);
    }
  });

  // What the first of them may take counts from when its turn comes, and not from when it is called.
  it("four at once, a sign-in, a sign-out and both again, go in that order, however slow", async () => {
    for (const ms of [0, 2000, AUTH_TIMEOUT_MS - 200]) for (const isIn of [true, false]) {
      const { value: { errors, last } } = await timed(async () => {
        await forgetKeys();
        const [a, ...others] = [await issue("a", "live"), await issue("b", "live"), await issue("c", "live")];
        const next = [...others];
        supabase.start([a], "families");
        const fetch: typeof globalThis.fetch = async (input, init) => {
          if (!String(input).includes("jwks")) await waiting(ms);
          init?.signal?.throwIfAborted();
          if (!String(input).includes("grant_type=password")) return supabase.fetch(input, init);
          const session = next.shift()!;
          supabase.add(session);
          return Response.json(bodyOf(session));
        };
        const { client, writes } = clientWith(a.cookies, { fetch });
        const enter = () => client.auth.signInWithPassword({ email: "someone@example.com", password: "x" });
        const leave = () => client.auth.signOut({ scope: "local" });
        const answers = await Promise.all((isIn ? [enter, leave, enter, leave] : [leave, enter, leave, enter]).map((run) => run()));
        await waiting(1000);
        return { errors: answers.map(({ error }) => error), last: writes.findLast(({ name }) => name === COOKIE_NAME)?.value };
      });
      assert.deepEqual([errors, [...supabase.valid.keys()], Boolean(last)], [[null, null, null, null], isIn ? [] : ["c"], !isIn], `${isIn ? "in" : "out"} first, ${ms} ms each`);
    }
  });

  it("a sign-out after two sign-ins waits for each as long as that one has, and no longer", async () => {
    // When each is answered, from when it is called: the first one at once, and the second one 3 s later.
    for (const [answered, expected] of [[[], 3000 + AUTH_TIMEOUT_MS], [[undefined, 4500], 7500], [[4500, 300], 4500]] as [(number | undefined)[], number][]) {
      const { value: { first, error } } = await timed(async () => {
        await forgetKeys();
        const a = await issue("a", "live");
        const others = await Promise.all(["b", "c"].map((id) => issue(id, "live", { user: `user-of-${id}` })));
        supabase.start([a], "families");
        let signIns = 0;
        let first = 0;
        const start = Date.now();
        const fetch: typeof globalThis.fetch = async (input, init) => {
          const url = String(input);
          if (url.includes("logout")) first ||= Date.now() - start;
          if (!url.includes("grant_type=password")) return supabase.fetch(input, init);
          const own = signIns++;
          if (answered[own] === undefined) return hang();
          await waiting(answered[own]);
          supabase.add(others[own]!);
          return Response.json(bodyOf(others[own]!));
        };
        const { client } = clientWith(a.cookies, { fetch });
        const enter = () => void client.auth.signInWithPassword({ email: "someone@example.com", password: "x" });
        enter();
        await waiting(3000);
        enter();
        const { error } = await client.auth.signOut({ scope: "local" });
        return { first, error };
      });
      assert.deepEqual([first, error, [...supabase.valid.keys()]], [expected, null, []], `${answered}`);
    }
  });

  // supabase-js tells of them before it ends them, and whoever listens may be awaited there.
  it("a sign-out where supabase-js tells of refreshSession(), or that where it tells of a sign-out, does not wait for the other", async () => {
    // The first call of a client has read no cookie yet, which says whose the token is.
    for (const kind of ["live", "expired"] as const) for (const isOutside of [true, false]) for (const withToken of [false, true]) for (const isFirst of [false, true]) {
      const { value: { error, took } } = await timed(async () => {
        await forgetKeys();
        const a = await issue("a", kind);
        supabase.start([a], "families");
        const fetch: typeof globalThis.fetch = async (input, init) => {
          await waiting(50);
          init?.signal?.throwIfAborted();
          return supabase.fetch(input, init);
        };
        // As a site has it: what was written is what is read next.
        let cookies = a.cookies;
        const store: Partial<CookieStore> = {
          getAll: () => cookies,
          setAll: (list) => void (cookies = [...cookies.filter(({ name }) => !list.some((one) => one.name === name)), ...list.filter(({ value }) => value)]),
          seen: async () => [a.cookies],
        };
        const { client } = clientWith(a.cookies, { fetch, store });
        let its = bodyOf(a).refresh_token;
        const renew = () => client.auth.refreshSession(withToken ? { refresh_token: its } : undefined);
        const leave = () => client.auth.signOut({ scope: "local" });
        let other: Promise<{ error: unknown }> | undefined;
        if (!isFirst) its = (await client.auth.getSession()).data.session!.refresh_token;
        client.auth.onAuthStateChange(async (event, session) => {
          its = session?.refresh_token ?? its;
          if (event === (isOutside ? "SIGNED_OUT" : "TOKEN_REFRESHED")) await (other ??= isOutside ? renew() : leave());
        });
        const start = Date.now();
        const answer = await (isOutside ? leave() : renew());
        const inside = await other!;
        return { error: (isOutside ? answer : inside).error, took: Date.now() - start };
      });
      const what = `${kind}, ${isOutside ? "a sign-out outside" : "the renewal outside"}${withToken ? ", with its token" : ""}${isFirst ? ", first of all" : ""}`;
      assert.deepEqual([error, [...supabase.valid.keys()]], [null, []], what);
      assert.ok(took <= 1000, `${what}: ${took} ms`);
    }
  });

  it("a sign-out awaited where supabase-js tells of a sign-in waits a limit at most, and ends every session", async () => {
    for (const kind of ["live", "expired"] as const) for (const count of [1, 2]) {
      const { value: { error, took } } = await timed(async () => {
        await forgetKeys();
        const a = await issue("a", kind);
        const others = await Promise.all(["b", "c"].slice(0, count).map((id) => issue(id, "live", { user: `user-of-${id}` })));
        const next = [...others];
        supabase.start([a], "families");
        const fetch: typeof globalThis.fetch = async (input, init) => {
          await waiting(100);
          if (!String(input).includes("grant_type=password")) return supabase.fetch(input, init);
          const session = next.shift()!;
          supabase.add(session);
          return Response.json(bodyOf(session));
        };
        const { client } = clientWith(a.cookies, { fetch });
        let out: Promise<{ error: unknown }> | undefined;
        client.auth.onAuthStateChange(async (event, session) => void (event === "SIGNED_IN" && others.some(({ user }) => user === session?.user.id) && (await (out ??= client.auth.signOut({ scope: "local" })))));
        const start = Date.now();
        await Promise.all(others.map(() => client.auth.signInWithPassword({ email: "someone@example.com", password: "x" })));
        return { error: (await out!).error, took: Date.now() - start };
      });
      assert.deepEqual([error, [...supabase.valid.keys()]], [null, []], `${kind}, ${count}`);
      assert.ok(took <= AUTH_TIMEOUT_MS + 500, `${took} ms`);
    }
  });

  it("a sign-in answered while a sign-out that no longer waits for it runs is ended, however slow both are", async () => {
    const { value: { error, took, last } } = await timed(async () => {
      await forgetKeys();
      const [a, b] = [await issue("a", "live"), await issue("b", "live")];
      supabase.start([a], "families");
      const fetch: typeof globalThis.fetch = async (input, init) => {
        const isSigningIn = String(input).includes("grant_type=password");
        await waiting(isSigningIn ? AUTH_TIMEOUT_MS + 1000 : AUTH_TIMEOUT_MS - 200);
        init?.signal?.throwIfAborted();
        if (!isSigningIn) return supabase.fetch(input, init);
        supabase.add(b);
        return Response.json(bodyOf(b));
      };
      const { client, writes } = clientWith(a.cookies, { fetch });
      void client.auth.signInWithPassword({ email: "someone@example.com", password: "x" });
      const start = Date.now();
      const { error } = await client.auth.signOut({ scope: "local" });
      const took = Date.now() - start;
      await waiting(1000);
      return { error, took, last: writes.findLast(({ name }) => name === COOKIE_NAME)?.value };
    });
    assert.deepEqual([error, [...supabase.valid.keys()], last], [null, [], ""]);
    assert.ok(took <= 3 * AUTH_TIMEOUT_MS, `${took} ms`);
  });

  it("a sign-in answered while a sign-out that no longer waits for it runs is told by the error when it is not ended, and stays with the scope others", async () => {
    for (const scope of ["local", "others"] as const) {
      const { value: { error, last } } = await timed(async () => {
        await forgetKeys();
        const [a, b] = [await issue("a", "live"), await issue("b", "live", { user: "someone-else" })];
        supabase.start([a], "families");
        const fetch: typeof globalThis.fetch = async (input, init) => {
          const isSigningIn = String(input).includes("grant_type=password");
          await waiting(isSigningIn ? AUTH_TIMEOUT_MS + 1000 : AUTH_TIMEOUT_MS - 200);
          init?.signal?.throwIfAborted();
          if (String(input).includes("/logout") && supabase.sessionOf(init) === "b") return Response.json({}, { status: 500 });
          if (!isSigningIn) return supabase.fetch(input, init);
          supabase.add(b);
          return Response.json(bodyOf(b));
        };
        const { client, writes } = clientWith(a.cookies, { fetch });
        void client.auth.signInWithPassword({ email: "someone@example.com", password: "x" });
        const { error } = await client.auth.signOut({ scope });
        await waiting(1000);
        return { error, last: writes.findLast(({ name }) => name === COOKIE_NAME)?.value };
      });
      assert.deepEqual([Boolean(error), [...supabase.valid.keys()], Boolean(last)], scope === "local" ? [true, ["b"], false] : [false, ["a", "b"], true], scope);
    }
  });

  it("a sign-in awaited where supabase-js tells of a sign-out waits two limits at most, and no session stays that no cookie has", async () => {
    for (const kind of ["live", "expired"] as const) {
      const { value: { errors, took } } = await timed(async () => {
        await forgetKeys();
        const [a, b] = [await issue("a", kind), await issue("b", "live")];
        supabase.start([a], "families");
        const fetch: typeof globalThis.fetch = async (input, init) => {
          await waiting(100);
          init?.signal?.throwIfAborted();
          if (!String(input).includes("grant_type=password")) return supabase.fetch(input, init);
          supabase.add(b);
          return Response.json(bodyOf(b));
        };
        const { client } = clientWith(a.cookies, { fetch });
        let signed: Promise<{ error: unknown }> | undefined;
        client.auth.onAuthStateChange(async (event) => void (event === "SIGNED_OUT" && (await (signed ??= client.auth.signInWithPassword({ email: "someone@example.com", password: "x" })))));
        const start = Date.now();
        const { error } = await client.auth.signOut({ scope: "local" });
        return { errors: [error, (await signed!).error], took: Date.now() - start };
      });
      assert.deepEqual([errors, [...supabase.valid.keys()]], [[null, null], []], kind);
      assert.ok(took <= 2 * AUTH_TIMEOUT_MS + 500, `${took} ms`);
    }
  });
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

// supabase-js has the keys in a cache of its own, which a visit that ends as nobody leaves empty. The renewal of the next
// one does not ask for them, as this package has them, and takes all the time there is.
describe("a visit while the renewals hang, in a process that got the keys for an expired one", () => {
  type Cookies = Sent["cookies"];
  const MINUTE = 60_000;
  /**
   * Reads who is visiting with each of some cookies, so many ms after the visit with the expired token began. To
   * read them takes `reading` ms, and the time limit of a renewal ends `late` ms after its time.
   */
  async function visitsAfter(next: [after: number, make: () => Promise<Cookies>][], jwks: () => Response | undefined | Promise<Response | undefined> = () => undefined, { reading = 0, late = 0 } = {}) {
    const { value } = await timed(async () => {
      await forgetKeys();
      const expired = await issue("b", "expired");
      supabase.start([expired], "families");
      const calls: string[] = [];
      const visit = async (cookies: Cookies, reading = 0) => {
        const start = Date.now();
        const seen = async () => {
          if (reading > 0) await waiting(reading);
          return [cookies];
        };
        const { client, writes } = clientWith(cookies, {
          store: { seen },
          fetch: async (input, init) => {
            const path = String(input).split("/").at(-1)!;
            calls.push(path);
            if (path === "jwks.json") return (await jwks()) ?? supabase.fetch(input, init);
            if (late > 0) init?.signal?.addEventListener("abort", () => mock.timers.tick(late));
            return hang();
          },
        });
        const session = await readSession(client);
        return { who: session?.claims.session_id, took: Date.now() - start, written: writes.length };
      };
      const first = visit(expired.cookies);
      const rest = await Promise.all(next.map(async ([after, make]) => {
        await waiting(after);
        return visit(await make(), reading);
      }));
      return { first: await first, rest, keys: calls.filter((path) => path === "jwks.json").length, others: calls.filter((path) => path === "user").length };
    });
    return value;
  }
  const nobody = { who: undefined, took: AUTH_TIMEOUT_MS, written: 0 };
  const visitor = { ...nobody, who: "a" };
  const expiring = async () => (await issue("a", "live", { life: 60 })).cookies;

  for (const after of [1, 100, AUTH_TIMEOUT_MS - 1, AUTH_TIMEOUT_MS, 2 * AUTH_TIMEOUT_MS, 9 * MINUTE]) {
    it(`one with a minute left, ${after} ms later, is known, and nobody asks for the keys again`, async () => {
      assert.deepEqual(await visitsAfter([[after, expiring]]), { first: nobody, rest: [visitor], keys: 1, others: 0 });
    });
  }

  // To verify the token once the renewal has failed. That is one more call, only in the last 6 s of the ten minutes.
  for (const [before, keys] of [[AUTH_TIMEOUT_MS + 1000, 1], [AUTH_TIMEOUT_MS + 999, 2], [1, 2]] as const) {
    it(`one with a minute left, ${before} ms before the keys run out, is known, and they are asked for ${keys === 1 ? "once" : "again"}`, async () => {
      assert.deepEqual(await visitsAfter([[10 * MINUTE - before, expiring]]), { first: nobody, rest: [visitor], keys, others: 0 });
    });
  }

  // supabase-js verifies the token some ms after the limit, more when the machine is busy.
  it("one with a minute left is known when the keys run out between the time limit of its renewal and when that ends", async () => {
    for (const late of [2, 10, 900]) {
      const { rest } = await visitsAfter([[10 * MINUTE - AUTH_TIMEOUT_MS - 1, expiring]], undefined, { late });
      assert.deepEqual(rest, [{ ...visitor, took: AUTH_TIMEOUT_MS + late }], `${late} ms late`);
    }
  });

  it("one signed with a key published after the ones it got is known, and they are asked for again", async () => {
    const other = await makeKey();
    const published = async () => [sessionCookie(await signToken(other, { session_id: "a", exp: Math.floor(Date.now() / 1000) + 60 }))];
    let isPublished = false;
    const visits = [[MINUTE, () => ((isPublished = true), published())]] as [number, () => Promise<Cookies>][];
    assert.deepEqual(await visitsAfter(visits, () => (isPublished ? json(200, { keys: [other.jwk] }) : undefined)), { first: nobody, rest: [visitor], keys: 2, others: 0 });
  });

  // Its renewal is sent once it has read them, so the keys may come between the two.
  it("one that began before the keys came is known too", async () => {
    const slowly = () => waiting(1).then(() => undefined);
    assert.deepEqual(await visitsAfter([[0, expiring]], slowly, { reading: 2 }), { first: nobody, rest: [{ ...visitor, took: AUTH_TIMEOUT_MS + 2 }], keys: 1, others: 0 });
  });

  // The keys are the ones Supabase gave, and nothing the browser sends adds one.
  it("a forged one is nobody", async () => {
    const other = await makeKey();
    const exp = () => Math.floor(Date.now() / 1000) + 60;
    const { kid } = JSON.parse(Buffer.from((await issue("a", "live")).token.split(".")[0]!, "base64url").toString());
    const signedByAnother = async (as: string | { header: object }) => [sessionCookie(await signToken(other, { session_id: "a", exp: exp() }, as), { expires_at: exp() })];
    const withHeader = async (header: object) => forge(await issue("a", "live"), 60, { header });
    const forged: Record<string, () => Promise<Cookies>> = {
      "with another expiry": async () => forge(await issue("a", "live"), 60),
      "signed by another key that says it is the one of Supabase": () => signedByAnother(kid),
      "signed by another key": () => signedByAnother(other.kid),
      "that brings the key it is signed with": () => signedByAnother({ header: { alg: "ES256", kid: other.kid, jwk: other.jwk } }),
      "with no key": () => withHeader({ alg: "ES256" }),
      "with no signature": () => withHeader({ alg: "none", kid }),
    };
    for (const [what, make] of Object.entries(forged)) {
      const { rest } = await visitsAfter([[100, make]]);
      assert.deepEqual(rest.map(({ who, written }) => [who, written]), [[undefined, 0]], what);
    }
  });

  // Ten minutes from when Supabase gave them, however many visits used them: by then it may have revoked one.
  for (const how of ["revoked by then", "with no answer to who asks for them again"]) it(`the keys last ten minutes, and a visit that uses them does not make them last longer: ${how}`, async () => {
    const other = await makeKey();
    let isOver = false;
    const visits: [number, () => Promise<Cookies>][] = [[9 * MINUTE, expiring], [11 * MINUTE, async () => {
      isOver = true;
      return expiring();
    }]];
    const { rest, keys } = await visitsAfter(visits, () => (isOver ? (how.startsWith("revoked") ? json(200, { keys: [other.jwk] }) : hang()) : undefined));
    assert.deepEqual(rest.map(({ who }) => who), ["a", undefined]);
    // With a renewal that hung, the keys are asked for once more, with a time of their own.
    assert.equal(keys, how.startsWith("revoked") ? 2 : 3);
  });

  // A client that lives for long gets one answer about them after another, and never gives an old one as if it were new.
  it("a revoked key serves for ten minutes, also while one client goes on being used, and Supabase is asked again", async () => {
    const [own, other] = [await makeKey(), await makeKey()];
    const { value } = await timed(async () => {
      await forgetKeys();
      const start = Date.now();
      let asked = 0;
      const fetch: typeof globalThis.fetch = async (input) => {
        if (!String(input).endsWith("jwks.json")) return json(403, { code: "bad_jwt", message: "invalid JWT" });
        asked++;
        return json(200, { keys: (Date.now() - start > MINUTE ? [other] : [own, other]).map(({ jwk }) => jwk) });
      };
      const cookies = [sessionCookie(await signToken(own, { session_id: "a", exp: Math.floor(start / 1000) + 24 * 3600 }))];
      const long = clientWith(cookies, { fetch }).client;
      const who = async (client: typeof long) => (await readSession(client))?.claims.session_id;
      const seen: [number, unknown, unknown][] = [];
      for (const minute of [0, 5, 9.9, 10.1, 15, 19, 21, 31]) {
        await waiting(Math.max(minute * MINUTE - (Date.now() - start), 0));
        seen.push([minute, await who(long), await who(clientWith(cookies, { fetch }).client)]);
      }
      return { seen, asked };
    });
    assert.deepEqual(value.seen, [0, 5, 9.9, 10.1, 15, 19, 21, 31].map((minute) => (minute < 10 ? [minute, "a", "a"] : [minute, undefined, undefined])));
    assert.ok(value.asked > 1);
  });

  // What says whether Supabase signed a token goes by the same keys, and a client keeps what it says.
  it("a revoked key says of no token that Supabase signed it after ten minutes, in one client", async () => {
    const own = await makeKey();
    const { value } = await timed(async () => {
      await forgetKeys();
      let keys = [own.jwk];
      const token = await signToken(own);
      const verify = clientWith([]).client.auth.getClaims;
      const { isSigned } = signatureChecker(SUPABASE_URL, verify, async () => json(200, { keys }));
      const seen = [await isSigned(token)];
      keys = [];
      await waiting(9 * MINUTE);
      seen.push(await isSigned(token));
      await waiting(2 * MINUTE);
      return [...seen, await isSigned(token)];
    });
    assert.deepEqual(value, [true, true, undefined]);
  });

  it("nor does a client made when the keys were about to run out say it for ten minutes more", async () => {
    const own = await makeKey();
    const { value } = await timed(async () => {
      await giveKeys(own);
      const token = await signToken(own);
      await waiting(9.5 * MINUTE);
      const { isSigned } = signatureChecker(SUPABASE_URL, clientWith([]).client.auth.getClaims, async () => json(200, { keys: [] }));
      const seen = [];
      for (const seconds of [20, 9, 2]) {
        await waiting(seconds * 1000);
        seen.push(await isSigned(token));
      }
      return seen;
    });
    assert.deepEqual(value, [true, true, undefined]);
  });

  it("the keys of one project say nothing of the tokens of another", async () => {
    const url = "https://another.supabase.co";
    const [own, its] = [await makeKey(), await makeKey()];
    const { value } = await timed(async () => {
      await giveKeys(own);
      const calls: string[] = [];
      const fetch: typeof globalThis.fetch = async (input) => {
        calls.push(String(input));
        return String(input).endsWith("jwks.json") ? json(200, { keys: [its.jwk] }) : json(403, { code: "bad_jwt", message: "invalid JWT" });
      };
      const who = async (key: typeof own) => {
        const cookie = { ...sessionCookie(await signToken(key, { session_id: "a" })), name: "sb-another-auth-token" };
        const { client } = createSessionClient(testConfig({ SUPABASE_URL: url }), memoryStore([cookie]).store, { fetch });
        return (await readSession(client))?.claims.session_id;
      };
      return { seen: [await who(own), await who(its), await who(own)], others: calls.filter((call) => !call.startsWith(`${url}/`)) };
    });
    assert.deepEqual(value, { seen: [undefined, "a", undefined], others: [] });
  });

  describe("getClaims of a token the site gives", () => {
    const refused = () => Promise.reject(new TypeError("fetch failed"));

    it("goes by the keys the site gives it", async () => {
      await giveKeys(await makeKey());
      const other = await makeKey();
      const token = await signToken(other, { session_id: "a" });
      const { data } = await clientWith([], { fetch: refused }).client.auth.getClaims(token, { jwks: { keys: [other.jwk as never] } });
      assert.equal(data?.claims.session_id, "a");
    });

    it("refuses an expired one, unless the site says otherwise", async () => {
      const own = await makeKey();
      await giveKeys(own);
      const token = await signToken(own, { session_id: "a", exp: Math.floor(Date.now() / 1000) - 60 });
      const { auth } = clientWith([], { fetch: refused }).client;
      const jwks = { keys: [own.jwk as never] };
      for (const options of [undefined, {}, { jwks }, { allowExpired: false }]) {
        const { data, error } = await auth.getClaims(token, options);
        assert.deepEqual([data, error?.name], [null, "AuthInvalidJwtError"], JSON.stringify(options));
      }
      assert.equal((await auth.getClaims(token, { allowExpired: true })).data?.claims.session_id, "a");
    });

    // As before this package gave them: the types do not allow it, and supabase-js does.
    it("takes null for no options", async () => {
      const own = await makeKey();
      await giveKeys(own);
      const { data } = await clientWith([], { fetch: refused }).client.auth.getClaims(await signToken(own, { session_id: "a" }), null as never);
      assert.equal(data?.claims.session_id, "a");
    });
  });
});

// supabase-js asks Supabase whose such a token is once the renewal has failed, and there is no time left. So it is asked
// about when half of the time has gone with no answer to the renewal: one more call, only then.
describe("a visit while the renewal is slow, with a token that no key of the project verifies", () => {
  const exp = (life: number) => Math.floor(Date.now() / 1000) + life;
  const tokens: Record<string, (life: number) => Promise<string>> = {
    "of a project that signs with a secret": async (life) => signToken(await makeKey(), { session_id: "a", exp: exp(life) }, { header: { alg: "HS256", typ: "JWT", kid: "secret" } }),
    "of a key that is no longer published": async (life) => signToken(await makeKey(), { session_id: "a", exp: exp(life) }),
  };
  /** How long each answer takes, the life of the token, whether the renewal fails, what each question gets (a status or an answer; the last one, the rest too) and whether the process has the keys. */
  type Its = { token?: number; user?: number; jwks?: number; life?: number; fails?: boolean; says?: (number | (() => Promise<Response>))[]; hasTheKeys?: boolean };
  /** Who the visitor is, how long it takes, and how many times Supabase is asked whose the token is, also once the visit has ended. `calls` gets all it is asked. */
  async function visitWith(make: (life: number) => Promise<string>, run: (cookies: Sent["cookies"], own: string) => Promise<unknown>,
    { token: renewal = HANGS, user = 0, jwks = 0, life = 60, fails = false, says = [200], hasTheKeys = false }: Its = {}, calls: string[] = []) {
    let users = 0;
    const { value: { who, took } } = await timed(async () => {
      await (hasTheKeys ? giveKeys(await makeKey()) : forgetKeys());
      const a = await issue("a", life > 0 ? "live" : "expired");
      supabase.start([a], "families");
      const own = await make(life);
      const cookies = [sessionCookie(own, { expires_at: exp(life), refresh_token: bodyOf(a).refresh_token })];
      globalThis.fetch = async (input, init) => {
        const path = new URL(String(input)).pathname.split("/").at(-1)!;
        const isOwn = new Headers(init?.headers).get("authorization") === `Bearer ${own}`;
        calls.push(path);
        const status = path === "user" && isOwn ? says[Math.min(users++, says.length - 1)]! : 200;
        const ms = { token: renewal, user, "jwks.json": jwks }[path] ?? 0;
        if (ms === HANGS) return hang();
        if (ms > 0) await waiting(ms);
        init?.signal?.throwIfAborted();
        if (path === "token" && fails) return json(500, { code: "unexpected_failure", message: "x" });
        if (typeof status !== "number") return status();
        return path === "user" && isOwn ? json(status, status === 200 ? { id: a.user } : { code: status === 403 ? "bad_jwt" : "unexpected_failure", message: "x" }) : supabase.fetch(input, init);
      };
      const start = Date.now();
      const seen = { who: await run(cookies, own), took: Date.now() - start };
      await waiting(AUTH_TIMEOUT_MS);
      return seen;
    });
    return { who, took, users };
  }
  const visit = visits["a client"]!;

  for (const [what, make] of Object.entries(tokens)) describe(what, () => {
    it("it is known when the renewal hangs and Supabase says whose it is, and asked about once", async () => {
      for (const user of [0, 2400]) assert.deepEqual(await visitWith(make, visit, { user }), { who: "a", took: AUTH_TIMEOUT_MS, users: 1 });
    });

    // The page has its own client, which asks for no renewal.
    it("it is known behind proxy.ts too", async () => {
      assert.deepEqual(await visitWith(make, visits["proxy.ts and its page"]!), { who: "a", took: AUTH_TIMEOUT_MS, users: 2 });
    });

    // Each time it is asked again: after the renewal hung, with a time of its own.
    it("it is nobody when Supabase refuses it twice or never says", async () => {
      assert.deepEqual(await visitWith(make, visit, { says: [403] }), { who: undefined, took: AUTH_TIMEOUT_MS, users: 2 });
      assert.deepEqual(await visitWith(make, visit, { user: HANGS }), { who: undefined, took: 2 * AUTH_TIMEOUT_MS, users: 2 });
    });

    it("it is known by a second question when the first one was not answered in time", async () => {
      assert.deepEqual(await visitWith(make, visit, { user: 2600 }), { who: "a", took: AUTH_TIMEOUT_MS + 2600, users: 2 });
    });

    // supabase-js asks whose it is then, and gets the answer that is here. One that is on its way may never come, so it asks
    // as well, and gets the first of the two.
    it("it is asked about once when the renewal fails after half of the time, whatever Supabase says, and twice while that is on its way", async () => {
      for (const [says, who] of [[200, "a"], [403, undefined]] as const) for (const [user, users] of [[0, 1], [2400, 2]] as const) {
        // A refusal is asked about again, once the renewal has failed, in what is left of the time. The one on its way when
        // that refusal comes is that second question, and it is waited for until the time is over.
        const again = says === 200 ? { took: Math.max(3000, 2500 + user), users } : { took: user ? AUTH_TIMEOUT_MS : 3000, users: 2 };
        assert.deepEqual(await visitWith(make, visit, { token: 3000, fails: true, user, says: [says] }), { who, ...again }, `${says}, ${user}`);
      }
    });

    it("it is known by the second answer when the first one never comes", async () => {
      for (const user of [0, 1000]) assert.deepEqual(await visitWith(make, visit, { token: 3000, fails: true, user, says: [hang, 200] }), { who: "a", took: 3000 + user, users: 2 });
    });

    it("it is asked about again when the first answer says nothing of it", async () => {
      const nothing = {
        "a 500": 500,
        "a 429": 429,
        "a 403 with no code": async () => new Response("Forbidden", { status: 403 }),
        "a 200 with no user": async () => new Response("<html>"),
        "an error of the network": async () => { throw new TypeError("fetch failed"); },
      };
      for (const [first, says] of Object.entries(nothing)) for (const user of [0, 1000]) {
        assert.deepEqual(await visitWith(make, visit, { token: 3000, fails: true, user, says: [says, 200] }), { who: "a", took: 3000 + user, users: 2 }, `${first}, ${user}`);
      }
    });

    const failures: Record<string, number | (() => Promise<Response>)> = { "a 500": 500, "an error of the network": async () => { throw new TypeError("fetch failed"); } };

    it("it is nobody when the second answer comes first and says nothing of it", async () => {
      const late = async () => { await waiting(1500); return json(200, { id: SOMEONE }); };
      for (const [what, second] of Object.entries(failures)) {
        assert.deepEqual(await visitWith(make, visit, { token: 3000, fails: true, says: [late, second] }), { who: undefined, took: 3000, users: 2 }, what);
      }
    });

    /** A visit, and what the site asks of its token with the same client: how long after it begins, and how many times at once. */
    const askingAfter = (...asked: [ms: number, times: number][]) => async (cookies: Sent["cookies"], own: string) => {
      const { client } = clientWith(cookies, { fetch: globalThis.fetch });
      const visiting = readSession(client);
      const said = await Promise.all(asked.map(async ([ms, times]) => {
        await waiting(ms);
        const answers = await Promise.all(Array.from({ length: times }, () => client.auth.getUser(own)));
        return answers.map(({ data, error }) => data.user?.id ?? String(error?.code));
      }));
      await visiting;
      return said.flat();
    };

    // The question is asked at 2,500 ms, so at 2,700 its answer is here, or on its way until 3,500.
    it("two calls at once get the refusal, each asks once more, and so does one made later", async () => {
      for (const [user, users] of [[0, 4], [1000, 4]] as const) {
        const its = { token: 2600, user, says: [403, 500, 500, 200] };
        assert.deepEqual(await visitWith(make, askingAfter([2700, 2], [3600, 1]), its), { who: ["bad_jwt", "bad_jwt", SOMEONE], took: 3600 + user, users }, `${user}`);
      }
    });

    it("a call that comes while another one waits for the answer gets it too", async () => {
      assert.deepEqual(await visitWith(make, askingAfter([2700, 1], [2900, 1]), { token: 2600, user: 1000, says: [200, hang] }), { who: [SOMEONE, SOMEONE], took: 3500, users: 3 });
    });

    // The first answer, a refusal, comes at 4,000 ms, when the call that would have got it is over.
    it("an answer that comes once a call has failed is not handed on to the next one", async () => {
      const late = async () => { await waiting(1500); return json(403, { code: "bad_jwt", message: "x" }); };
      for (const [what, second] of Object.entries(failures)) {
        assert.deepEqual(await visitWith(make, askingAfter([2700, 1], [4100, 1]), { token: 2600, says: [late, second, 200] }), { who: ["undefined", SOMEONE], took: 4100, users: 3 }, what);
      }
    });

    // The renewal has given another token, so supabase-js does not ask.
    it("the answer is handed on until the time of its question runs out, and not later", async () => {
      // Handed on, it is asked about once more, and a second answer that says nothing of the token leaves the refusal.
      for (const [ms, who] of [[AUTH_TIMEOUT_MS - 100, "bad_jwt"], [AUTH_TIMEOUT_MS + 100, "undefined"], [30 * 60_000, "undefined"]] as const) {
        assert.deepEqual(await visitWith(make, askingAfter([ms, 1]), { token: 3000, says: [403, 500, 200] }), { who: [who], took: ms, users: 2 }, `${ms}`);
      }
    });

    it("what Supabase says of it is not said of a forged one", async () => {
      const forged = await signToken(await makeKey(), { sub: "victim", session_id: "v", exp: exp(3600) }, { header: { alg: "HS256", typ: "JWT" } });
      for (const user of [0, 1000]) {
        const { who } = await visitWith(make, async (cookies) => {
          const { client } = clientWith(cookies, { fetch: globalThis.fetch });
          const visitor = readSession(client);
          await waiting(2700);
          return [(await client.auth.getClaims(forged)).data?.claims.sub, (await visitor)?.claims.session_id];
        }, { token: 3000, fails: true, user });
        assert.deepEqual(who, [undefined, "a"], `${user}`);
      }
    });

    // Nobody has to say it again of one Supabase has just said it of.
    it("it is not asked about when the client knows whose it is", async () => {
      const given = async (cookies: Sent["cookies"]) => {
        const { auth } = clientWith(cookies, { fetch: globalThis.fetch }).client;
        const { error } = await auth.setSession((await auth.getSession()).data.session!);
        assert.equal(error, null);
        await auth.refreshSession();
      };
      assert.equal((await visitWith(make, given, { life: 3600 })).users, 1);
    });

    it("it is not asked about when the renewal is answered in half of the time, nor when it has run out", async () => {
      assert.deepEqual(await visitWith(make, visit, { token: 2400 }), { who: "a", took: 2400, users: 0 });
      assert.deepEqual(await visitWith(make, visit, { token: 2600 }), { who: "a", took: 2600, users: 1 });
      assert.deepEqual(await visitWith(make, visit, { life: -60 }), { who: undefined, took: AUTH_TIMEOUT_MS, users: 0 });
    });
  });

  // The keys say nothing of one of a secret, although it may bring the name of a key.
  for (const [what, count] of [["of a project that signs with a secret", 0], ["of a key that is no longer published", 1]] as const) it(`the renewal of one ${what} asks ${count ? "once" : "nobody"} for the keys when the process has them`, async () => {
    const calls: string[] = [];
    assert.equal((await visitWith(tokens[what]!, visit, { hasTheKeys: true }, calls)).who, "a");
    assert.equal(calls.filter((path) => path === "jwks.json").length, count);
  });

  it("a sign-out does not ask about it", async () => {
    const signOut = async (cookies: Sent["cookies"]) => void (await clientWith(cookies, { fetch: globalThis.fetch }).client.auth.signOut());
    assert.equal((await visitWith(tokens["of a project that signs with a secret"]!, signOut)).users, 0);
  });

  // The keys say it, and they may come after that half. Without them supabase-js does not go by the answer.
  it("one that names a key is asked about once the keys come without it, and not before", async () => {
    const make = tokens["of a key that is no longer published"]!;
    assert.deepEqual(await visitWith(make, visit, { jwks: 3000 }), { who: "a", took: AUTH_TIMEOUT_MS, users: 1 });
    assert.deepEqual(await visitWith(make, visit, { jwks: HANGS }), { who: undefined, took: 2 * AUTH_TIMEOUT_MS, users: 0 });
  });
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
