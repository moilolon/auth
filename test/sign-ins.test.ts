// What a sign-in leaves in the browser: whatever ends after it, on any host, the visitor is who signed in
// last, and a sign-out finds every session. And that a session Supabase refuses is no sign-in.
import assert from "node:assert/strict";
import { describe, it, mock } from "node:test";
import { check, DOMAIN, inRoute, linesOf, supabase, type Jar } from "./sign-out-harness.ts"; // First: it sets Next.js up.
import { DASHBOARD, HOME, signIn, signOutOf, signOutOfBoth, visit, withPassword } from "./sign-out-hosts-harness.ts";
import { NextRequest } from "next/server.js";
import { AUTH_TIMEOUT_MS } from "../src/client.ts";
import { createClient, createRouteClient } from "../src/next.ts";
import { clientWith, ofDomain } from "./visit-harness.ts";
import { keptCookiesOf, keptSessions, storedSessions } from "../src/stored-session.ts";
import { afterSteps, afterTurns, bodyOf, browserJar, COOKIE_NAME, forge, forgetKeys, hang, HOUR, json, SOMEONE, SUPABASE_URL, timed, waiting, withClock, type HeldSession, type SessionOptions } from "./helpers.ts";

const Q = "user-of-b";
const SIGNED_IN = `${COOKIE_NAME}-signed-in`;
type Client = ReturnType<typeof createRouteClient>;
type Fetch = typeof globalThis.fetch;

// The clock stands still between the tests, and `timed` goes on from where it stands. A test that moves it on puts it back,
// so that none begins hours ahead of the others.

/** What each host shows, now and an hour later, each visit after the one before. */
async function shown(jar: Jar): Promise<(string | undefined)[]> {
  const who = [];
  const start = Date.now();
  for (let i = 0; i < 6; i++) {
    const answer = await visit(jar, i % 2 ? DASHBOARD : HOME)();
    answer.receive();
    who.push(answer.who);
    if (i % 2) mock.timers.tick(HOUR);
  }
  mock.timers.setTime(start);
  return who;
}
/** Something that others wait for. How long the fake takes to sign a token is not known, so no count of turns says that it has. */
function gate(): { passed: Promise<void>; open: () => void } {
  let open = () => {};
  return { passed: new Promise<void>((resolve) => (open = resolve)), open };
}
const six = (user?: string) => Array.from({ length: 6 }, () => user);

function browser(held: [session: HeldSession, domain: string, host?: string][]): Jar {
  supabase.start(held.map(([session]) => session), "families");
  globalThis.fetch = supabase.fetch;
  const jar = browserJar(HOME);
  for (const [session, domain, host] of held) jar.receive(linesOf(session.cookies, domain), host);
  return jar;
}

/** The answer of a sign-in, which the browser gets later. */
async function signInLater(jar: Jar, host: string, session: HeldSession): Promise<() => void> {
  const lines: string[][] = [];
  await signIn({ header: jar.header, receive: (some) => void lines.push(some) }, host, session);
  return () => lines.forEach((some) => jar.receive(some, host));
}

// supabase-js renews that one by itself as soon as there is a client, and its cookie has the token that was used. The
// browser keeps the one it gave, or a day later no sign-out could end that session, nor would know of it.
describe("a sign-in in a route without proxy.ts, over a session whose token ran out", () => {
  const never = Infinity;
  // The code of a sign-in that somebody began in this browser: supabase-js removes it before it writes the session.
  const FLOW = "flow-of-this-test";
  /** Signs somebody in with a renewal and a sign-in that take as long as said, and returns what the route has and when. */
  async function signingIn(kind: "expired" | "live" | undefined, renewal: number, signing: number, user: string, patience = never) {
    const a = await supabase.issue("a", kind ?? "expired");
    const jar = browser(kind ? [[a, DOMAIN]] : []);
    jar.receive([`${COOKIE_NAME}-flow-${FLOW}-code-verifier=${encodeURIComponent(JSON.stringify("x"))}; Path=/${DOMAIN}`]);
    const q = await supabase.issue("q", "live", { user });
    globalThis.fetch = async (input, init) => {
      const url = String(input);
      if (url.includes("grant_type=refresh_token")) await (renewal === never ? hang() : waiting(renewal));
      if (!url.includes("grant_type=pkce")) return supabase.fetch(input, init);
      await waiting(signing);
      supabase.add(q);
      return json(200, bodyOf(q));
    };
    const { value: { given, lines }, took } = await timed(async () => {
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      let given: string | undefined;
      const lines = await inRoute(request, async (response) => {
        const signed = createRouteClient(request, response).auth.exchangeCodeForSession("x", { flowId: FLOW }) as Promise<{ data?: { session?: { refresh_token: string } } }>;
        const answer = await (patience === never ? signed : Promise.race([signed, waiting(patience).then(() => undefined)]));
        given = answer?.data?.session?.refresh_token;
      });
      return { given, lines };
    });
    globalThis.fetch = supabase.fetch;
    jar.receive(lines);
    const holds = (session: HeldSession) => jar.header().includes(bodyOf(session).refresh_token);
    return { jar, took, isGiven: given === bodyOf(q).refresh_token, isUsedLeft: holds(a) };
  }

  for (const [what, renewal, signing, took] of [
    ["is answered before the sign-in", 50, 200, 200],
    ["is answered after the sign-in", 2000, 50, 2000],
    ["is not answered", never, 50, AUTH_TIMEOUT_MS],
  ] as const) it(`gives the new session, and a sign-out ends both a day later, when the renewal ${what}`, async () => {
    for (const user of [SOMEONE, Q]) {
      const start = Date.now();
      const signed = await signingIn("expired", renewal, signing, user);
      // The token that was used is in no cookie, unless nobody has another.
      assert.deepEqual([signed.isGiven, signed.took, signed.isUsedLeft], [true, took, renewal === never], user);
      const { who, receive } = await visit(signed.jar, HOME)();
      receive();
      assert.equal(who, user);
      mock.timers.tick(25 * HOUR);
      assert.equal(await signOutOfBoth(signed.jar), "", user);
      assert.deepEqual([...supabase.valid.keys()], [], user);
      mock.timers.setTime(start);
    }
  });

  // supabase-js saves the new session for the renewal too, and then the call that signs in may be the first to return.
  it("is found with the one before a day later, whichever is answered first and however somebody signs in", async (t) => check(t, "orders", async (add) => {
    const ways: Record<string, (client: Client, session: HeldSession) => Promise<{ error: unknown }>> = {
      signInWithPassword: (client, session) => withPassword(client, session),
      exchangeCodeForSession: (client) => client.auth.exchangeCodeForSession("x", { flowId: FLOW }),
      verifyOtp: (client) => client.auth.verifyOtp({ email: "someone@example.com", token: "1", type: "email" }),
      setSession: (client, session) => client.auth.setSession(bodyOf(session)),
      refreshSession: (client, session) => client.auth.refreshSession({ refresh_token: bodyOf(session).refresh_token }),
    };
    for (const hasTheKeys of [false, true]) for (const [what, way] of Object.entries(ways)) for (const user of [SOMEONE, Q]) for (const turns of [[0, 0], [1, 0], [9, 0], [0, 1], [0, 9], [9, 30], [30, 9]]) {
      if (!hasTheKeys) await forgetKeys();
      const start = Date.now();
      const jar = browser([[await supabase.issue("a", "expired"), DOMAIN]]);
      jar.receive([`${COOKIE_NAME}-flow-${FLOW}-code-verifier=${encodeURIComponent(JSON.stringify("x"))}; Path=/${DOMAIN}`]);
      const q = await supabase.issue("q", "live", { user });
      supabase.add(q);
      globalThis.fetch = async (input, init) => {
        const isGiven = /grant_type=(password|pkce)|\/verify/.test(String(input));
        await afterTurns(turns[isGiven || supabase.sessionOf(init) === "q" ? 1 : 0]!);
        return isGiven ? json(200, bodyOf(q)) : supabase.fetch(input, init);
      };
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      let error: unknown;
      jar.receive(await inRoute(request, async (response) => void ({ error } = await way(createRouteClient(request, response), q))));
      globalThis.fetch = supabase.fetch;
      const { who, receive } = await visit(jar, HOME)();
      receive();
      mock.timers.tick(25 * HOUR);
      const left = await signOutOfBoth(jar);
      add(`${what}, ${user}, after ${turns}, with${hasTheKeys ? "" : "out"} the keys`, { wrong: error ? `${error}` : who !== user ? `shows ${who}` : left });
      mock.timers.setTime(start);
    }
  }));

  /** Signs in over an expired session: its renewal is answered so many steps after the sign-in, or before it if less than 0. */
  async function signingInBeside(steps: number, renew: Fetch | undefined, refuses: boolean, run: (client: Client, session: HeldSession) => Promise<{ error: unknown }>) {
    // Made before: how many steps it takes to sign a token is not known.
    const [a, renewed, q] = [await supabase.issue("a", "expired"), await supabase.issue("a", "live"), await supabase.issue("q", "live", { user: Q })];
    const jar = browser([[a, DOMAIN]]);
    jar.receive([`${COOKIE_NAME}-flow-${FLOW}-code-verifier=${encodeURIComponent(JSON.stringify("x"))}; Path=/${DOMAIN}`]);
    if (!renew) supabase.add(renewed);
    if (!refuses) supabase.add(q);
    const asked: (() => void)[] = [];
    const both = [0, 1].map(() => new Promise<void>((resolve) => void asked.push(resolve)));
    globalThis.fetch = async (input, init) => {
      if (String(input).includes("jwks")) return supabase.fetch(input, init);
      const isRenewal = supabase.sessionOf(init) === "a";
      asked[isRenewal ? 0 : 1]!();
      await Promise.all(both);
      await afterSteps(isRenewal ? steps : -steps);
      if (isRenewal) return renew ? renew(input, init) : json(200, bodyOf(renewed));
      if (refuses) return json(500, { code: "x", message: "x" });
      return String(input).includes("grant_type") ? json(200, bodyOf(q)) : supabase.fetch(input, init);
    };
    const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
    let error: unknown;
    jar.receive(await inRoute(request, async (response) => void ({ error } = await run(createRouteClient(request, response), q))));
    globalThis.fetch = supabase.fetch;
    const [held] = storedSessions([jar.entries().map(([name, value]) => ({ name: name.split(" ")[0]!, value }))], SUPABASE_URL);
    return { jar, error, held, isUsed: held?.refreshToken === bodyOf(a).refresh_token };
  }
  const given: Record<string, (client: Client, session: HeldSession) => Promise<{ error: unknown }>> = {
    setSession: (client, session) => client.auth.setSession(bodyOf(session)),
    refreshSession: (client, session) => client.auth.refreshSession({ refresh_token: bodyOf(session).refresh_token }),
  };

  // supabase-js takes the new session while it drops the one before, or writes it: for five steps in a row the new one went
  // too, with no error.
  it("has the new session in the browser at whichever step the renewal is answered or fails", async (t) => check(t, "steps", async (add) => {
    const failing = (status: number, code: string): Fetch => async () => json(status, { code, message: "x" });
    const renewals: Record<string, Fetch | undefined> = {
      "is answered": undefined,
      "has no network": async () => { throw new TypeError("fetch failed"); },
      "gets a 500": failing(500, "unexpected_failure"),
      "gets the 403 of a hook": failing(403, "hook_timeout"),
    };
    for (const [call, run] of Object.entries(given)) for (const [what, renew] of Object.entries(renewals)) for (let steps = 0; steps < 60; steps += 2) {
      const { error, held } = await signingInBeside(steps, renew, false, run);
      add(`${call}, a renewal that ${what}, ${steps}`, { wrong: error ? `${error}` : held?.id === "q" ? "" : `has ${held?.id}` });
    }
  }));

  // The renewal waits for the sign-in, and the route may answer as soon as that one is refused.
  it("has what the renewal of the one before gave when Supabase refuses the new one", async () => {
    const ways = { ...given, signInWithPassword: withPassword, exchangeCodeForSession: (client: Client) => client.auth.exchangeCodeForSession("x", { flowId: FLOW }) };
    for (const [call, run] of Object.entries(ways)) {
      const start = Date.now();
      const { jar, error, held, isUsed } = await signingInBeside(-1000, undefined, true, run);
      assert.ok(error, call);
      assert.deepEqual([held?.id, isUsed], ["a", false], call);
      mock.timers.tick(25 * HOUR);
      assert.equal(await signOutOfBoth(jar), "", call);
      assert.deepEqual([...supabase.valid.keys()], [], call);
      mock.timers.setTime(start);
    }
  });

  it("answers with the new session when the route gives up on the sign-in while the renewal is on its way", async () => {
    const { jar, took, isGiven } = await signingIn("expired", 3000, 50, Q, 1000);
    assert.deepEqual([took, isGiven], [1000, false]);
    assert.deepEqual(await shown(jar), six(Q));
    assert.equal(await signOutOfBoth(jar), "");
  });

  /** The same with the sessions there are and those of so many sign-ins at once, each 50 ms after the one before. */
  async function signingInAtOnce(held: [HeldSession, string][], over: string[], ...signedIn: HeldSession[]) {
    return signingInAs(held, over, signedIn, (client) => Promise.all(signedIn.map((session) => withPassword(client, session))));
  }
  async function signingInAs(held: [HeldSession, string][], over: string[], signedIn: HeldSession[], run: (client: Client) => Promise<{ error: unknown }[]>) {
    const jar = browser(held);
    for (const id of over) supabase.valid.delete(id);
    let answered = 0;
    globalThis.fetch = async (input, init) => {
      if (String(input).includes("grant_type=refresh_token")) await waiting(500);
      if (!String(input).includes("grant_type=password")) return supabase.fetch(input, init);
      const session = signedIn[answered++]!;
      await waiting(50 * answered);
      supabase.add(session);
      return json(200, bodyOf(session));
    };
    const { value: lines } = await timed(async () => {
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      return inRoute(request, async (response) => {
        for (const { error } of await run(createRouteClient(request, response))) assert.equal(error, null);
      });
    });
    globalThis.fetch = supabase.fetch;
    jar.receive(lines);
    return jar;
  }
  async function aDayLater(jar: Jar, who: string) {
    const start = Date.now();
    const answer = await visit(jar, HOME)();
    answer.receive();
    assert.equal(answer.who, who);
    mock.timers.tick(25 * HOUR);
    assert.equal(await signOutOfBoth(jar), "");
    assert.deepEqual([...supabase.valid.keys()], []);
    mock.timers.setTime(start);
  }

  // The one read is over, and what the renewal gives is another one of the same person.
  it("keeps the session it goes on with when the one read is over", async () => {
    for (const isReversed of [false, true]) {
      const [a, b, q] = [await supabase.issue("a", "expired"), await supabase.issue("b", "expired"), await supabase.issue("q", "live", { user: Q })];
      const held: [HeldSession, string][] = [[b, DOMAIN], [a, ""]];
      await aDayLater(await signingInAtOnce(isReversed ? held.toReversed() : held, ["a"], q), Q);
    }
  });

  it("leaves the last one of two at once, and a sign-out ends all", async () => {
    const [a, q, r] = [await supabase.issue("a", "expired"), await supabase.issue("q", "live", { user: Q }), await supabase.issue("r", "live", { user: "r" })];
    await aDayLater(await signingInAtOnce([[a, DOMAIN]], [], q, r), "r");
  });

  for (const [where, ahead, kind] of [["", 0, "expired"], [" on a host an hour ahead", HOUR / 1000, "live"]] as const) it(`keeps what the renewal gives also when it has the same refresh token${where}`, async () => {
    const [a, q] = [await supabase.issue("a", kind), await supabase.issue("q", "live", { user: Q })];
    const jar = browser([[a, DOMAIN]]);
    const renewal = gate();
    globalThis.fetch = async (input, init) => {
      if (String(input).includes("grant_type=password")) {
        await renewal.passed;
        await afterTurns(9);
        supabase.add(q);
        return json(200, bodyOf(q));
      }
      if (!String(input).includes("grant_type=refresh_token")) return supabase.fetch(input, init);
      const { refresh_token } = JSON.parse(String(init?.body));
      const session = await (await supabase.fetch(input, init)).json();
      renewal.open();
      return json(200, { ...session, refresh_token });
    };
    const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
    await withClock(ahead, async () => jar.receive(await inRoute(request, async (response) => assert.equal((await withPassword(createRouteClient(request, response), q)).error, null))));
    globalThis.fetch = supabase.fetch;
    assert.equal(await signOutOfBoth(jar), "");
    assert.deepEqual([...supabase.valid.keys()], []);
  });

  // What the token beside a refresh token says may be of another session, as in a mix of chunks: only that Supabase gave
  // another one for that refresh token makes it an old one.
  it("does not take for renewed one that only says to be the one before", async () => {
    const [a, b, q] = [await supabase.issue("a", "expired"), await supabase.issue("b", "expired"), await supabase.issue("q", "live", { user: Q })];
    const jar = browser([[a, DOMAIN]]);
    supabase.add(b);
    const mix = { accessToken: a.token, refreshToken: bodyOf(b).refresh_token, id: "a", user: SOMEONE };
    jar.receive((await keptCookiesOf(mix, SUPABASE_URL)).map(({ name, value }) => `${name}=${value}; Path=/${DOMAIN}`));
    globalThis.fetch = async (input, init) => {
      if (String(input).includes("grant_type=refresh_token")) await afterTurns(9); // After the sign-in.
      return String(input).includes("grant_type=password") ? (supabase.add(q), json(200, bodyOf(q))) : supabase.fetch(input, init);
    };
    const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
    jar.receive(await inRoute(request, async (response) => assert.equal((await withPassword(createRouteClient(request, response), q)).error, null)));
    globalThis.fetch = supabase.fetch;
    assert.equal(await signOutOfBoth(jar), "");
    assert.deepEqual([...supabase.valid.keys()], []);
  });

  // By the clock of that host the first one has run out as soon as it is given, and asking who it is renews it.
  it("keeps what the renewal of a session just given gives, when somebody else signs in meanwhile on a host an hour ahead", async () => {
    const jar = await withClock(HOUR / 1000, async () => {
      const [q, r] = [await supabase.issue("q", "live", { user: Q }), await supabase.issue("r", "live", { user: "r" })];
      const jar = await signingInAs([], [], [q, r], async (client) => {
        const first = await withPassword(client, q);
        const [last] = await Promise.all([withPassword(client, r), client.auth.getSession()]);
        return [first, last];
      });
      assert.ok(!jar.header().includes(bodyOf(q).refresh_token), "the token that was used");
      return jar;
    });
    await aDayLater(jar, "r");
  });

  it("does not keep one that the same client has signed out", async () => {
    const [a, q] = [await supabase.issue("a", "expired"), await supabase.issue("q", "live", { user: Q })];
    const jar = browser([[a, DOMAIN]]);
    globalThis.fetch = async (input, init) => (String(input).includes("grant_type=password") ? (supabase.add(q), json(200, bodyOf(q))) : supabase.fetch(input, init));
    const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
    jar.receive(await inRoute(request, async (response) => {
      const client = createRouteClient(request, response);
      assert.equal((await client.auth.signOut({ scope: "local" })).error, null);
      assert.equal((await withPassword(client, q)).error, null);
    }));
    globalThis.fetch = supabase.fetch;
    const kept = jar.entries().filter(([name]) => name.includes("-kept-")).map(([, value]) => value);
    assert.equal(kept.length, 1);
    assert.ok(kept[0]!.includes(bodyOf(q).refresh_token), kept[0]);
  });

  it("waits for nothing when there is no session, or its token is good", async () => {
    for (const kind of [undefined, "live"] as const) {
      const { jar, took, isGiven } = await signingIn(kind, 2000, 50, Q);
      assert.deepEqual([took, isGiven], [50, true], kind);
      assert.equal(await signOutOfBoth(jar), "", kind);
    }
    // By the clock of that host both have run out: it waits for the renewal of the one before, not for that of the new one.
    for (const [kind, took] of [[undefined, 50], ["live", 2000]] as const) {
      const signed = await withClock(HOUR / 1000, () => signingIn(kind, 2000, 50, Q));
      assert.equal(signed.took, took, kind);
      await aDayLater(signed.jar, Q); // The new one was renewed too, and is not in the place of the one before.
    }
  });
});

describe("a session the site gives, which Supabase refuses", () => {
  type Refusal = (session: HeldSession) => { tokens: { access_token: string; refresh_token: string }; fails?: string; status?: number };
  const tokensOf = (session: HeldSession) => bodyOf(session) as { access_token: string; refresh_token: string };
  const refusals: Record<string, Refusal> = {
    "a forged token": (session) => ({ tokens: { ...tokensOf(session), ...JSON.parse(Buffer.from(forge(session, 7200)[0]!.value.slice(7), "base64url").toString()) } }),
    "one that is over": (session) => (supabase.valid.delete(session.id), { tokens: tokensOf(session) }),
    "a 500 to whose it is": (session) => ({ tokens: tokensOf(session), fails: "/user", status: 500 }),
    "a 429 to whose it is": (session) => ({ tokens: tokensOf(session), fails: "/user", status: 429 }),
    "a 500 to its renewal": (session) => ({ tokens: tokensOf(session), fails: "/token", status: 500 }),
    "an expired one that is over": (session) => (supabase.valid.delete(session.id), { tokens: tokensOf(session) }),
  };
  const ways: Record<string, (client: Client, tokens: ReturnType<Refusal>["tokens"]) => Promise<{ error: unknown }>> = {
    setSession: (client, tokens) => client.auth.setSession(tokens),
    refreshSession: (client, tokens) => client.auth.refreshSession(tokens),
  };
  const clients = { createRouteClient, createClient: () => createClient() } as Record<string, (...args: Parameters<typeof createRouteClient>) => Client | Promise<Client>>;

  // supabase-js begins to renew an expired session as soon as there is a client: that answer may come before the
  // refusal or after it.
  for (const [call, way] of Object.entries(ways)) {
    it(`leaves the visitor who it was, by ${call}`, async (t) => check(t, "refusals", async (add) => {
      for (const [what, refuse] of Object.entries(refusals)) for (const kind of ["expired", "live"] as const) {
        for (const renewal of [0, 60, 150]) for (const answer of [0, 100]) for (const [by, clientOf] of Object.entries(clients)) {
          // A renewal says nothing of the access token beside the refresh token, and asks for no user.
          if (call === "refreshSession" && !what.includes("over") && !what.includes("renewal")) continue;
          const wrong: string[] = [];
          await timed(async () => {
            await forgetKeys();
            const [p, q] = [await supabase.issue("a", kind), await supabase.issue("q", /renewal|expired/.test(what) ? "expired" : "live", { user: Q })];
            const jar = browser([[p, DOMAIN]]);
            supabase.add(q);
            const { tokens, fails, status = 0 } = refuse(q);
            const isOfQ = (init?: RequestInit) => supabase.sessionOf(init) !== "a";
            globalThis.fetch = async (input, init) => {
              const url = String(input);
              if (url.includes("jwks")) return supabase.fetch(input, init);
              await waiting(isOfQ(init) ? answer : renewal);
              return fails && url.includes(fails) && isOfQ(init) ? json(status, { code: "x", message: "x" }) : supabase.fetch(input, init);
            };
            const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
            let error: unknown;
            const lines = await inRoute(request, async (response) => {
              ({ error } = await way(await clientOf(request, response), tokens));
              await waiting(500);
            });
            if (!error) wrong.push("no error");
            if (lines.some((line) => /-(signed-in|person)/.test(line.split("=")[0]!) || line.includes(tokens.refresh_token))) wrong.push(`writes ${lines.map((line) => line.split("=")[0])}`);
            jar.receive(lines);
            globalThis.fetch = supabase.fetch;
            for (const host of [HOME, DASHBOARD, HOME]) {
              const seen = await visit(jar, host)();
              seen.receive();
              if (seen.who !== SOMEONE) wrong.push(`${host} shows ${seen.who}`);
            }
          });
          add(`${what}, ${kind}, renewal ${renewal}, answer ${answer}, ${by}`, { wrong: wrong.join("; ") });
        }
      }
    }));
  }

  it("is saved when Supabase takes it, with a renewal on its way or without", async (t) => check(t, "sessions", async (add) => {
    for (const [call, way] of Object.entries(ways)) for (const kind of ["live", "expired"] as const) for (const read of ["live", "expired"] as const) {
      for (const renewal of [0, 60, 150]) for (const answer of [0, 100]) {
        const { value: wrong } = await timed(async () => {
          await forgetKeys();
          const [p, q] = [await supabase.issue("a", read), await supabase.issue("q", kind, { user: Q })];
          const jar = browser([[p, DOMAIN]]);
          supabase.add(q);
          globalThis.fetch = async (input, init) => {
            if (!String(input).includes("jwks")) await waiting(supabase.sessionOf(init) === "a" ? renewal : answer);
            return supabase.fetch(input, init);
          };
          const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
          let given: Awaited<ReturnType<typeof way>> & { data?: { user?: { id: string } | null } } = { error: "none" };
          jar.receive(await inRoute(request, async (response) => {
            given = await way(createRouteClient(request, response), bodyOf(q));
            await waiting(500);
          }));
          globalThis.fetch = supabase.fetch;
          const who = [given.data?.user?.id];
          for (const host of [HOME, DASHBOARD, HOME]) {
            const seen = await visit(jar, host)();
            seen.receive();
            who.push(seen.who);
          }
          return who.every((one) => one === Q) && !given.error ? await signOutOfBoth(jar) : `${who} ${given.error}`;
        });
        add(`${call}, ${kind} over ${read}, renewal ${renewal}, answer ${answer}`, { wrong });
      }
    }
  }));

  // What Supabase said of it is for that sign-in, and not for the next renewal, which has to end the token it sends.
  it("is renewed by Supabase when the site asks for it later in the same client", async () => {
    for (const kind of ["live", "expired"] as const) {
      const [p, q] = [await supabase.issue("a", "live"), await supabase.issue("q", kind, { user: Q })];
      const jar = browser([[p, DOMAIN]]);
      supabase.add(q);
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      const tokens: string[] = [];
      await inRoute(request, async (response) => {
        const { auth } = createRouteClient(request, response);
        const { data } = await auth.setSession(bodyOf(q));
        const { data: renewed, error } = await auth.refreshSession();
        assert.equal(error, null);
        tokens.push(data.session!.refresh_token, renewed.session!.refresh_token);
      });
      assert.notEqual(tokens[0], tokens[1], kind);
      assert.equal(supabase.calls.filter(({ url }) => url.includes("grant_type=refresh_token")).length, kind === "live" ? 1 : 2);
    }
  });

  // Of the first call of a client nobody has read the cookies yet, and the last one is not the one it reads.
  it("is a sign-in when it is of another cookie than the one that is read, also with refreshSession", async () => {
    const [p, q] = [await supabase.issue("a", "live"), await supabase.issue("q", "live", { user: Q })];
    for (const held of [[[q, ""], [p, DOMAIN]], [[p, DOMAIN], [q, ""]]] as [HeldSession, string][][]) {
      const jar = browser(held);
      jar.receive([`${SIGNED_IN}=a; Path=/${DOMAIN}`]);
      assert.equal((await visit(jar, HOME)()).who, SOMEONE);
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      jar.receive(await inRoute(request, async (response) =>
        assert.equal((await createRouteClient(request, response).auth.refreshSession({ refresh_token: bodyOf(q).refresh_token })).error, null)));
      assert.ok(jar.header().includes(`${SIGNED_IN}=q`), jar.header());
      assert.deepEqual(await shown(jar), six(Q));
    }
  });

  it("asks Supabase once about it, and not at all to renew the one of the visitor", async () => {
    const [p, q] = [await supabase.issue("a", "live"), await supabase.issue("q", "live", { user: Q })];
    const jar = browser([[p, DOMAIN]]);
    supabase.add(q);
    const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
    const { access_token, refresh_token } = tokensOf(q);
    await inRoute(request, async (response) => void (await createRouteClient(request, response).auth.setSession({ access_token, refresh_token })));
    assert.deepEqual(supabase.calls.map(({ url }) => new URL(url).pathname).filter((path) => !path.includes("jwks")), ["/auth/v1/user"]);
  });
});

describe("the session of a sign-in, whatever ends after it", () => {
  const sizes: Record<string, SessionOptions> = { "short tokens": {}, "tokens of 2,400 characters": { pad: 1500 }, "tokens of 4,400": { pad: 3000 }, "in chunks": { size: 4000 } };

  it("is read under a renewal of another host, also with sessions before it", async (t) => check(t, "states", async (add) => {
    for (const [what, size] of Object.entries(sizes)) for (const before of [0, 1, 3]) for (const place of [DOMAIN, ""]) {
      const p = await supabase.issue("a", "live", { ...size, life: 1000 });
      const jar = browser([[p, place, DASHBOARD]]);
      for (let i = 0; i < before; i++) await signIn(jar, HOME, await supabase.issue(`s${i}`, "live", { ...size, user: `u${i}` }));
      const start = Date.now();
      mock.timers.tick(HOUR);
      const renewal = visit(jar, DASHBOARD);
      await signIn(jar, HOME, await supabase.issue("q0", "live", { ...size, user: Q }));
      (await renewal()).receive();
      const who = await shown(jar);
      add(`${what}, ${before} before, ${place ? "of the domain" : "of the host alone"}`, { wrong: `${who}` === `${six(Q)}` ? await signOutOfBoth(jar) : `shows ${who}` });
      mock.timers.setTime(start);
    }
  }));

  // Only this host saw it until now, so the sign-in that writes over it keeps nothing of it.
  it("writes over one that a visit has just taken from the cookie of its host alone, and a sign-out finds it", async (t) => check(t, "states", async (add) => {
    // Beside one of the domain that is over, or alone, or with one of somebody else signed in.
    for (const beside of ["over", "none", "good"]) for (const user of [SOMEONE, Q]) for (const kind of ["expired", "live"] as const) {
      const [mine, other] = [await supabase.issue("m", kind), await supabase.issue("o", kind)];
      const jar = browser([[mine, "", DASHBOARD], ...(beside === "none" ? [] : [[other, DOMAIN] as [HeldSession, string]])]);
      if (beside === "over") supabase.valid.delete("o");
      const arrive = await signInLater(jar, HOME, await supabase.issue("q", "live", { user }));
      (await visit(jar, DASHBOARD)()).receive();
      arrive();
      const who = await shown(jar);
      add(`${beside}, ${kind}, by ${user}`, { wrong: `${who}` === `${six(user)}` ? await signOutOfBoth(jar) : `shows ${who}` });
    }
  }));

  // Node.js takes 16 KB of headers, and the browser sends some 1,000 characters besides the cookies.
  it("leaves room in the header for the rest, however long the sessions, and none is lost without a word", async (t) => {
    let most = 0;
    await check(t, "sizes", async (add) => {
      for (const size of [{}, { pad: 1500 }, { pad: 2200 }, { pad: 3000 }, { size: 3000 }, { size: 4000, pad: 1500 }, { size: 6000 }, { size: 8000 }, { size: 9000 }]) for (const place of [DOMAIN, ""]) {
        const jar = browser([[await supabase.issue("a", "live", { ...size, life: 1000 }), place, DASHBOARD]]);
        const start = Date.now();
        const headers: number[] = [];
        const wrong: string[] = [];
        const see = async (host: string, user?: string) => {
          const answer = await visit(jar, host)();
          answer.receive();
          if (user && answer.who !== user) wrong.push(`${host} shows ${answer.who} and not ${user}`);
          headers.push(...[HOME, DASHBOARD].map((one) => jar.header(one).length));
        };
        for (let i = 0; i < 8; i++) {
          await signIn(jar, i % 2 ? DASHBOARD : HOME, await supabase.issue(`s${i}`, "live", { ...size, user: `u${i}` }));
          headers.push(...[HOME, DASHBOARD].map((one) => jar.header(one).length));
          await see(DASHBOARD, `u${i}`);
          if (i % 3 === 2) mock.timers.tick(HOUR);
          await see(HOME, `u${i}`);
        }
        most = Math.max(most, ...(headers.filter((one) => one <= 14_500)));
        // What 0.1.7 has: the session cookies, twice where the host has its own. Longer than that nothing can be done.
        const held = (place ? 1 : 2) * linesOf((await supabase.issue("s9", "live", size)).cookies, "").join("").length;
        if (Math.max(...headers) > Math.max(14_500, held + 1_300)) wrong.push(`${Math.max(...headers)} characters`);
        const left = await signOutOfBoth(jar);
        if (left) wrong.push(left);
        add(`${JSON.stringify(size)}, ${place ? "of the domain" : "of the host alone"}`, { wrong: wrong.join("; ") });
        mock.timers.setTime(start);
      }
    });
    t.diagnostic(`${most} characters of cookies at most`);
  });

  it("stays when a visit that found its own session over removes the cookie", async () => {
    for (const host of [HOME, DASHBOARD]) {
      const jar = browser([[await supabase.issue("a", "expired"), DOMAIN]]);
      supabase.valid.delete("a");
      const late = await visit(jar, host)();
      await signIn(jar, HOME, await supabase.issue("q", "live", { user: Q }));
      late.receive();
      assert.deepEqual(await shown(jar), six(Q));
      assert.equal(await signOutOfBoth(jar), "");
    }
  });

  it("is found by a sign-out when two people sign in at once", async () => {
    for (const isReversed of [false, true]) {
      const jar = browser([]);
      const both = [await signInLater(jar, HOME, await supabase.issue("a", "live")), await signInLater(jar, DASHBOARD, await supabase.issue("q", "live", { user: Q }))];
      for (const receive of isReversed ? both.toReversed() : both) receive();
      assert.deepEqual(await shown(jar), six(isReversed ? SOMEONE : Q));
      assert.equal(await signOutOfBoth(jar), "");
    }
  });

  it("leaves one copy, short after the next renewal, and none after the second", async () => {
    const jar = browser([]);
    await signIn(jar, HOME, await supabase.issue("q", "live", { user: Q }));
    const kept = () => jar.entries().filter(([name]) => name.includes("-kept-")).map(([, value]) => value.startsWith("..q."));
    assert.deepEqual(kept(), [false]);
    const start = Date.now();
    for (const after of [[true], []]) {
      mock.timers.tick(HOUR);
      (await visit(jar, DASHBOARD)()).receive();
      assert.deepEqual(kept(), after);
    }
    mock.timers.setTime(start);
  });

  const renewals = () => supabase.calls.splice(0).filter(({ url }) => url.includes("grant_type=refresh_token")).length;
  it("goes with its copy when it is over, whoever ended it: no later visit asks for it", async () => {
    for (const times of [0, 1, 2]) for (const host of [HOME, DASHBOARD]) {
      const jar = browser([]);
      const start = Date.now();
      await signIn(jar, HOME, await supabase.issue("q", "live", { user: Q }));
      for (let i = 0; i < times; i++) {
        mock.timers.tick(HOUR);
        (await visit(jar, DASHBOARD)()).receive();
      }
      mock.timers.tick(HOUR);
      supabase.valid.delete("q");
      renewals();
      const answers = [];
      for (const each of [host, HOME, DASHBOARD]) {
        const { who, receive } = await visit(jar, each)();
        receive();
        answers.push([who, renewals()]);
      }
      assert.deepEqual(answers, [[undefined, 1], [undefined, 0], [undefined, 0]], `${times} renewals before, ${host}`);
      assert.ok(!jar.header().includes("-kept-"), jar.header());
      mock.timers.setTime(start);
    }
  });

  // What is over is then of another session, or nobody knows of which.
  it("keeps its copy when the one that is over only says to be it", async () => {
    // With tokens this long the first chunk ends between the expiry of one and the refresh token of the other.
    const long = { size: 6000, pad: 1388 };
    const over = await supabase.issue("x", "expired", { user: Q, ...long });
    const says: Record<string, [size: SessionOptions, cookiesOf: (own: HeldSession) => HeldSession["cookies"]]> = {
      // In one cookie: only its signature says that it is not that session.
      "a forged one": [{}, (own) => forge(own, -60)],
      "a mix of chunks": [long, (own) => [own.cookies[0]!, ...over.cookies.slice(1)]],
    };
    for (const [what, [size, cookiesOf]] of Object.entries(says)) {
      const jar = browser([]);
      const own = await supabase.issue("q", "live", { user: Q, ...size });
      await signIn(jar, HOME, own);
      const start = Date.now();
      mock.timers.tick(HOUR);
      const before = jar.names().filter((name) => name.includes("-kept-"));
      assert.equal(before.length, 1);
      for (const [name] of jar.entries().filter(([name]) => name.startsWith(`${COOKIE_NAME} `) || name.startsWith(`${COOKIE_NAME}.`))) jar.receive([`${name.split(" ")[0]}=; Max-Age=0; Path=/${DOMAIN}`]);
      jar.receive([`${SIGNED_IN}=; Max-Age=0; Path=/${DOMAIN}`, ...linesOf(cookiesOf(own), DOMAIN)]);
      // The visit goes on with another one or with nobody, and a sign-out still finds it.
      (await visit(jar, HOME)()).receive();
      assert.equal(await signOutOf(jar, HOME), null, what);
      assert.deepEqual([...supabase.valid.keys()], [], what);
      mock.timers.setTime(start);
    }
  });

  // Its tokens say when it was given: with one that lasts for days, or that does not say it, that may be long ago
  // although it ran out just now.
  it("keeps its copy when the one that is over was given a day ago, or does not say when", async () => {
    // Without an `iat`, that is.
    for (const [what, life, isLeft] of [["given an hour ago", 3600, false], ["given three days ago", 3 * 86_400, true], ["with no word of when", NaN, true]] as const) {
      const [old, newest] = [await supabase.issue("a", "expired", { life }), await supabase.issue("a", "live")];
      // With no room for its access token, so the older one is read.
      const [copy] = await keptCookiesOf({ ...storedSessions([newest.cookies], SUPABASE_URL)[0]!, accessToken: "" }, SUPABASE_URL);
      const jar = browser([[old, DOMAIN]]);
      jar.receive(linesOf([copy!], DOMAIN));
      const its = bodyOf(old).refresh_token;
      globalThis.fetch = async (input, init) => (String(init?.body).includes(its) ? json(400, { code: "refresh_token_not_found", message: "Not found" }) : supabase.fetch(input, init));
      const answer = await visit(jar, HOME)();
      globalThis.fetch = supabase.fetch;
      answer.receive();
      assert.deepEqual([answer.who, jar.header().includes(bodyOf(newest).refresh_token)], [undefined, isLeft], what);
    }
  });

  // Supabase deletes a refresh token a day after it was used: the session goes on, and the copy that is kept is the one
  // to go on with. A cookie of one host alone gets that old when nobody visits that host.
  it("keeps its copy when the one that is over is an older one, of a host nobody visited for a day", async (t) => check(t, "states", async (add) => {
    // With long tokens the copy has no room for its access token, and the older one is read.
    for (const signIns of [1, 2, 3, 4]) for (const gitHub of [false, true]) for (const pad of [0, 1500]) {
      const start = Date.now();
      const days = signIns % 2 ? 1.1 : 3;
      const [old, newest] = [await supabase.issue("a", "expired", { ago: days * 86_400, gitHub }), await supabase.issue("a", "live", { gitHub })];
      const jar = browser([[old, "", DASHBOARD], [newest, DOMAIN]]);
      const others = await Promise.all(Array.from({ length: signIns }, (_, i) => supabase.issue(`u${i}`, "live", { user: `user-${i}`, gitHub, pad })));
      for (const one of others) await signIn(jar, HOME, one);
      // The ones who signed in are over: the dashboard goes on with its own.
      for (const { id } of others) supabase.valid.delete(id);
      mock.timers.tick(HOUR);
      for (const host of [HOME, DASHBOARD]) (await visit(jar, host)()).receive();
      const left = await signOutOfBoth(jar) || (supabase.valid.has("a") ? "still valid, with an error" : "");
      add(`${signIns} sign-ins${gitHub ? ", of GitHub" : ""}, ${pad} more, ${days} days`, { wrong: left });
      mock.timers.setTime(start);
    }
  }));

  // Two visits renew it at once and get the same. The answer of one arrives after the site has renewed it again, so
  // the cookie of the domain is the older one, and the copy the newest.
  it("keeps its copy when the one that is over is an older one, in the cookie of the domain", async (t) => check(t, "states", async (add) => {
    for (const before of [0, 1, 3]) for (const gitHub of [false, true]) for (const hours of [1.1, 24.5, 72]) for (const next of [HOME, DASHBOARD]) {
      const start = Date.now();
      const jar = browser([]);
      for (let i = 0; i < before; i++) await signIn(jar, HOME, await supabase.issue(`s${i}`, "live", { user: `u${i}`, gitHub }));
      await signIn(jar, HOME, await supabase.issue("q", "live", { user: Q, gitHub }));
      mock.timers.tick(HOUR);
      const [first, late] = [await visit(jar, HOME)(), await visit(jar, DASHBOARD)()];
      first.receive();
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      jar.receive(await inRoute(request, async (response) => assert.equal((await createRouteClient(request, response).auth.refreshSession()).error, null)));
      late.receive();
      mock.timers.tick(hours * 3600_000);
      // The first one finds that the token is not there, and the next one reads the copy.
      (await visit(jar, next)()).receive();
      const answer = await visit(jar, HOME)();
      answer.receive();
      add(`${before} before${gitHub ? ", of GitHub" : ""}, ${hours} hours, ${next}`, { wrong: answer.who === Q ? await signOutOfBoth(jar) || [...supabase.valid.keys()].join() : `shows ${answer.who}` });
      mock.timers.setTime(start);
    }
  }));

  // The visit renews it, and removed the copy the first of the two had just kept, with the same name.
  it("is found by a sign-out when two others sign in while a visit renews it", async (t) => check(t, "states", async (add) => {
    for (const [what, size] of Object.entries(sizes)) for (const renewals of [0, 1, 2, 3]) for (const host of [HOME, DASHBOARD]) for (const isLast of [false, true]) {
      const jar = browser([]);
      const start = Date.now();
      await signIn(jar, HOME, await supabase.issue("q0", "live", { ...size, user: Q }));
      for (let i = 0; i < renewals; i++) {
        mock.timers.tick(HOUR);
        (await visit(jar, DASHBOARD)()).receive();
      }
      mock.timers.tick(HOUR);
      const renewal = await visit(jar, host)();
      await signIn(jar, HOME, await supabase.issue("p", "live", { ...size, user: "p" }));
      const arrive = await signInLater(jar, DASHBOARD, await supabase.issue("r", "live", { ...size, user: "r" }));
      for (const receive of isLast ? [arrive, renewal.receive] : [renewal.receive, arrive]) receive();
      const who = await shown(jar);
      add(`${what}, ${renewals} renewals before, ${host}, ${isLast ? "the visit" : "the sign-in"} last`, { wrong: `${who}` === `${six("r")}` ? await signOutOfBoth(jar) : `shows ${who}` });
      mock.timers.setTime(start);
    }
  }));

  // Without `proxy.ts` they know of it only as the browser had it. The visit has a reason to write its cookies again,
  // and the copy of the one it reads is not among what the browser loses.
  it("is found by a sign-out when two others sign in, in routes without proxy.ts, while a visit renews it and removes an older one", async () => {
    const jar = browser([]);
    const start = Date.now();
    const older = await supabase.issue("q0", "expired", { user: Q });
    await signIn(jar, HOME, await supabase.issue("q0", "live", { user: Q }));
    mock.timers.tick(HOUR);
    jar.receive(linesOf(older.cookies, ""), DASHBOARD);
    const signing = async (id: string) => {
      const session = await supabase.issue(id, "live", { user: id });
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      globalThis.fetch = async (input, init) => (String(input).includes("grant_type=password") ? (supabase.add(session), json(200, bodyOf(session))) : supabase.fetch(input, init));
      const lines = await inRoute(request, async (response) => assert.equal((await withPassword(createRouteClient(request, response), session)).error, null));
      globalThis.fetch = supabase.fetch;
      return () => jar.receive(lines);
    };
    const renewal = await visit(jar, DASHBOARD)();
    (await signing("p"))();
    const arrive = await signing("r");
    renewal.receive();
    arrive();
    assert.equal(await signOutOfBoth(jar), "");
    mock.timers.setTime(start);
  });

  // By the clock of a host an hour ahead every token has run out, so each visit there renews it. And a site may renew
  // it by itself. What was on its way when somebody signed in still is.
  it("is read, and none is lost, when it is renewed long before its time", async (t) => check(t, "states", async (add) => {
    const ways: Record<string, (jar: Jar) => Promise<void>> = {
      "refreshSession": async (jar) => {
        const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
        jar.receive(await inRoute(request, async (response) => assert.equal((await createRouteClient(request, response).auth.refreshSession()).error, null)));
      },
    };
    for (const ahead of [HOUR / 1000, 7200, 86400]) ways[`a host ${ahead} s ahead`] = (jar) => withClock(ahead, async () => (await visit(jar, DASHBOARD)()).receive());
    for (const [what, way] of Object.entries(ways)) for (const times of [1, 2, 3]) for (const place of [DOMAIN, ""]) for (const late of ["visit", "sign-in"]) {
      const jar = browser([[await supabase.issue("a", "expired"), place]]);
      const visited = late === "visit" ? await visit(jar, HOME)() : undefined;
      const receive = visited?.receive ?? (await signInLater(jar, HOME, await supabase.issue("r", "live", { user: "r" })));
      await signIn(jar, HOME, await supabase.issue("q", "live", { user: Q }));
      for (let i = 0; i < times; i++) await way(jar);
      receive();
      const who = await shown(jar);
      const last = late === "visit" ? Q : "r";
      add(`${what}, ${times} times, ${place ? "of the domain" : "of the host alone"}, a late ${late}`, { wrong: `${who}` === `${six(last)}` ? await signOutOfBoth(jar) : `shows ${who}` });
    }
  }));

  // A copy takes a thousand characters, so only what may be written over leaves one: less than half of a token's life
  // after the one before.
  it("leaves a copy when it is renewed in the first half of its life, and not later", async () => {
    for (const [left, isCopied] of [[3500, true], [1900, true], [1700, false], [120, false]] as const) {
      const jar = browser([]);
      const start = Date.now();
      const session = await supabase.issue("q", "live", { user: Q });
      supabase.add(session);
      mock.timers.tick((3600 - left) * 1000);
      jar.receive([`${COOKIE_NAME}=${encodeURIComponent(ofDomain(session).value)}; Path=/${DOMAIN}`]);
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      jar.receive(await inRoute(request, async (response) => assert.equal((await createRouteClient(request, response).auth.refreshSession()).error, null)));
      assert.equal(jar.header().includes("-kept-"), isCopied, `${left} s left`);
      mock.timers.setTime(start);
    }
  });

  // A host whose clock is ahead renews it at once, and what was on its way when somebody signed in still is.
  it("keeps its place among the copies when it is renewed long before its time", async () => {
    for (const [size, others, isDown] of [[{ size: 7000 }, 16, false], [{ pad: 600 }, 7, true]] as const) for (const ahead of [HOUR / 1000, 86400]) {
      const jar = browser([]);
      for (let i = 0; i < others; i++) await signIn(jar, HOME, await supabase.issue(`s${i}`, "live", { ...size, user: `u${i}`, life: i === others - 1 ? 30 : 3000 }));
      const late = await visit(jar, HOME)();
      await signIn(jar, HOME, await supabase.issue("q0", "live", { ...size, user: Q }));
      await withClock(ahead, async () => (await visit(jar, DASHBOARD)()).receive());
      late.receive();
      if (isDown) globalThis.fetch = async (input, init) => (String(input).includes("/token") ? json(500, {}) : supabase.fetch(input, init));
      assert.equal((await visit(jar, HOME)()).who, Q, `${others} others, ${ahead} s ahead`);
      globalThis.fetch = supabase.fetch;
    }
  });

  // A sign-out finds the ones before, or says so: only the new one has nobody to say it.
  it("has the first place among the copies, and one with its access token, however many there are", async () => {
    for (const [size, others, isDown] of [[{ size: 7000 }, 16, false], [{ pad: 600 }, 7, true]] as const) {
      const jar = browser([]);
      for (let i = 0; i < others; i++) await signIn(jar, HOME, await supabase.issue(`s${i}`, "live", { ...size, user: `u${i}`, life: i === others - 1 ? 30 : 3000 }));
      const late = await visit(jar, HOME)();
      await signIn(jar, HOME, await supabase.issue("q0", "live", { ...size, user: Q }));
      late.receive();
      if (isDown) globalThis.fetch = async (input, init) => (String(input).includes("/token") ? json(500, {}) : supabase.fetch(input, init));
      assert.equal((await visit(jar, HOME)()).who, Q, `${others} others`);
      globalThis.fetch = supabase.fetch;
    }
  });

  it("is read when the cookie of the domain has some chunks of a visit that ended later in an older version", async (t) => check(t, "states", async (add) => {
    // Its token is cut between the two chunks, at each place that matters.
    for (let pad = 1400; pad < 1800; pad += 20) {
      const [p, q] = [await supabase.issue("a", "live", { pad, size: 900, life: 3000 }), await supabase.issue("q", "live", { pad, size: 900, user: Q })];
      const jar = browser([[p, DOMAIN]]);
      await signIn(jar, HOME, q);
      const last = p.cookies.filter(({ name }) => name.endsWith(".1"));
      assert.equal(last.length, 1);
      jar.receive(linesOf(last, DOMAIN));
      const who = await shown(jar);
      add(`${pad}`, { wrong: `${who}` === `${six(Q)}` ? await signOutOfBoth(jar) : `shows ${who}` });
    }
  }));

  it("is nobody, and the cookies stay, when its copy has no access token and Supabase does not renew it", async () => {
    const long = { pad: 3000 };
    const jar = browser([[await supabase.issue("a", "live", long), DOMAIN]]);
    const late = await visit(jar, HOME)();
    const request = await signInLater(jar, HOME, await supabase.issue("q", "live", { ...long, user: Q }));
    request();
    // The cookie of the domain is of the person before again, whole.
    jar.receive(linesOf((await supabase.issue("a", "live", long)).cookies, DOMAIN));
    late.receive();
    const had = jar.header();
    globalThis.fetch = async (input, init) => (String(input).includes("grant_type=refresh_token") ? json(500, {}) : supabase.fetch(input, init));
    const answer = await visit(jar, HOME)();
    answer.receive();
    assert.deepEqual([answer.who, jar.header()], [undefined, had]);
    globalThis.fetch = supabase.fetch;
    assert.equal((await visit(jar, HOME)()).who, Q);
  });

  it("is the one the page reads behind proxy.ts, under a planted id the browser sends after it", async () => {
    const jar = browser([[await supabase.issue("a", "live"), DOMAIN]]);
    await signIn(jar, HOME, await supabase.issue("q", "live", { user: Q }));
    jar.receive([`${SIGNED_IN}=a; Path=/`], DASHBOARD);
    const start = Date.now();
    mock.timers.tick(HOUR);
    assert.equal((await visit(jar, DASHBOARD)()).who, Q);
    mock.timers.setTime(start);
  });

  // One of the host alone is seen by no other: neither a sign-in nor a sign-out there removes it.
  it("does not give way to a planted id of the host alone after its next renewal there", async () => {
    const jar = browser([[await supabase.issue("a", "live"), DOMAIN]]);
    jar.receive([`${SIGNED_IN}=a; Path=/`], DASHBOARD);
    await signIn(jar, HOME, await supabase.issue("q", "live", { user: Q }));
    const start = Date.now();
    mock.timers.tick(HOUR);
    (await visit(jar, DASHBOARD)()).receive();
    assert.deepEqual(jar.names().filter((name) => name.startsWith(SIGNED_IN)), [`${SIGNED_IN} .moilolon.com`]);
    assert.deepEqual(await shown(jar), six(Q));
    mock.timers.setTime(start);
  });
});

describe("several things at once in one client", () => {
  /** A route with a client, for a browser with a session, an expired one if nothing is said. Each sign-in gets the next of `sessions`. */
  async function route(sessions: HeldSession[], run: (client: Client) => Promise<unknown>, wait: (url: string) => Promise<void> = async () => {}, size: SessionOptions = {}, kind: "expired" | "live" = "expired", answered: (url: string) => void = () => {}): Promise<Jar> {
    const jar = browser([[await supabase.issue("a", kind, size), DOMAIN]]);
    const next = [...sessions];
    globalThis.fetch = async (input, init) => {
      const url = String(input);
      await wait(url);
      if (!url.includes("grant_type=password")) return supabase.fetch(input, init).finally(() => answered(url));
      const session = next.shift()!;
      supabase.add(session);
      return json(200, bodyOf(session));
    };
    const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
    jar.receive(await inRoute(request, async (response) => {
      await run(createRouteClient(request, response));
      await afterTurns(50);
    }));
    globalThis.fetch = supabase.fetch;
    return jar;
  }
  /** A client of a route, to see what it has. */
  async function inClient(): Promise<Client> {
    const request = new NextRequest(`https://${HOME}/route`);
    let client: Client | undefined;
    await inRoute(request, async (response) => void (client = createRouteClient(request, response)));
    return client!;
  }
  const enter = (client: Client) => client.auth.signInWithPassword({ email: "someone@example.com", password: "x" });
  const issue = (ids: string[]) => Promise.all(ids.map((id) => supabase.issue(id, "live", { user: `user-of-${id}` })));

  it("three sign-ins: a sign-out finds the three", async () => {
    for (const isAtOnce of [true, false]) {
      const jar = await route(await issue(["c", "d", "e"]), async (client) => {
        if (isAtOnce) return Promise.all([enter(client), enter(client), enter(client)]);
        for (let i = 0; i < 3; i++) await enter(client);
      });
      assert.equal(supabase.valid.size, 4);
      assert.equal(await signOutOfBoth(jar), "");
    }
  });

  it("a sign-in, a sign-out and another sign-in: nothing stays of the one signed out, and it is asked for once", async () => {
    const [c, d] = await issue(["c", "d"]);
    let asked = 0;
    const jar = await route([c!, d!], async (client) => {
      await enter(client);
      assert.equal((await client.auth.signOut({ scope: "local" })).error, null);
      await enter(client);
    }, async (url) => void (url.includes("/logout") && asked++));
    assert.equal(asked, 2, "the one before and the one of the sign-in");
    assert.ok(!jar.header().includes(bodyOf(c!).refresh_token), jar.header());
    assert.deepEqual([[...supabase.valid.keys()], await shown(jar)], [["d"], six("user-of-d")]);
  });

  // The first renewal gave a token that the second one used, and Supabase ends a session when one comes back.
  it("two renewals and a sign-out: it asks only with what the last one gave", async () => {
    const jar = browser([[await supabase.issue("a", "expired"), DOMAIN]]);
    const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
    jar.receive(await inRoute(request, async (response) => {
      const { auth } = createRouteClient(request, response);
      for (let i = 0; i < 2; i++) assert.equal((await auth.refreshSession()).error, null);
      assert.equal((await auth.signOut({ scope: "local" })).error, null);
    }));
    assert.equal(supabase.calls.filter(({ url }) => url.includes("/logout")).length, 1);
    assert.deepEqual([[...supabase.valid.keys()], jar.names()], [[], []]);
  });

  // The same of a session that takes the place of one that is over.
  it("a renewal, a sign-in that ends elsewhere, the session before renewed again and a sign-out: it asks only with what the last one gave", async () => {
    const start = Date.now();
    let first = "";
    await route([await supabase.issue("c", "live")], async (client) => {
      first = (await client.auth.refreshSession()).data.session!.refresh_token;
      const { data: { session } } = await enter(client);
      // With a token given supabase-js reads the cookies again, and so knows the one before from the one that ends.
      assert.equal((await client.auth.refreshSession({ refresh_token: session!.refresh_token })).error, null);
      supabase.valid.delete("c");
      mock.timers.tick(HOUR);
      assert.equal((await client.auth.getUser()).data.user?.id, SOMEONE);
      supabase.calls.length = 0;
      assert.equal((await client.auth.signOut({ scope: "local" })).error, null);
    });
    mock.timers.setTime(start);
    const sent = supabase.calls.map(({ body }) => (body as { refresh_token?: string } | undefined)?.refresh_token);
    assert.deepEqual([sent.includes(first), [...supabase.valid.keys()]], [false, []]);
  });

  // The clocks stand still here: a call that waited for that one to be written would never end.
  it("a sign-out, a renewal and a sign-in that is refused: it does not wait for what supabase-js drops", async () => {
    const renewal = gate();
    await route(await issue(["c"]), (client) => Promise.all([client.auth.signOut({ scope: "local" }), client.auth.refreshSession(), enter(client)]), async (url) => {
      if (url.includes("grant_type=password")) throw new TypeError("fetch failed");
      if (url.includes("/logout")) await renewal.passed.then(() => afterTurns(9));
    }, {}, "live", (url) => void (url.includes("grant_type=refresh_token") && renewal.open()));
  });

  it("a sign-out after another asks for nothing more", async () => {
    let asked = 0;
    await route(await issue(["c"]), async (client) => {
      await enter(client);
      for (let i = 0; i < 2; i++) assert.equal((await client.auth.signOut({ scope: "local" })).error, null);
    }, async (url) => void (url.includes("/logout") && asked++));
    assert.equal(asked, 2, "the one before and the one of the sign-in");
  });

  it("a sign-in and a sign-out: the session before is over, or the sign-out says so", async () => {
    for (const [signing, renewal] of [[0, 0], [5, 0], [0, 5], [10, 10], [20, 5]] as const) {
      let error: unknown;
      await route(await issue(["c"]), async (client) => {
        const signed = enter(client);
        ({ error } = await client.auth.signOut({ scope: "local" }));
        await signed;
      }, async (url) => {
        await afterTurns(url.includes("grant_type=password") ? signing : url.includes("grant_type=refresh_token") ? renewal : 0);
      });
      assert.ok(error || !supabase.valid.has("a"), `${signing} and ${renewal}: valid, and no error`);
    }
  });

  // supabase-js signs out the session it has by then, which may be the new one.
  it("a sign-out that has waited as long as it does for a sign-in ends the session read, and leaves none that no cookie has, whenever that one is answered", async (t) => check(t, "states", async (add) => {
    for (const kind of ["live", "expired"] as const) for (let steps = 0; steps < 40; steps++) {
      const start = Date.now();
      const jar = browser([[await supabase.issue("a", kind), DOMAIN]]);
      const [session] = await issue(["c"]);
      let answer = () => {};
      const answered = new Promise<void>((resolve) => (answer = resolve));
      globalThis.fetch = async (input, init) => {
        if (!String(input).includes("grant_type=password")) return supabase.fetch(input, init);
        await answered;
        supabase.add(session!);
        return json(200, bodyOf(session!));
      };
      let error: unknown;
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      const lines = await inRoute(request, async (response) => {
        const client = createRouteClient(request, response);
        const signed = enter(client);
        const out = client.auth.signOut({ scope: "local" });
        await afterTurns(20);
        mock.timers.tick(AUTH_TIMEOUT_MS);
        await afterSteps(steps);
        answer();
        ({ error } = await out);
        await signed;
      });
      globalThis.fetch = supabase.fetch;
      jar.receive(lines);
      const { who } = await visit(jar, HOME)();
      const isLeft = jar.header().includes(bodyOf(session!).refresh_token) || jar.header().includes(`${SIGNED_IN}=c`);
      const isRight = !supabase.valid.has("a") && supabase.valid.has("c") === (who === "user-of-c") && supabase.valid.has("c") === isLeft;
      add(`${kind}, after ${steps}`, { wrong: error || isRight ? "" : `shows ${who}, ${[...supabase.valid.keys()]} valid, and no error` });
      mock.timers.setTime(start);
    }
  }));

  // The sign-in is waiting for the renewal of the session before, to write what it gives, when the sign-out ends both.
  it("a sign-out that has waited as long as it does for a sign-in is the last to write, also when that one waits for a renewal", async () => {
    const start = Date.now();
    const jar = browser([[await supabase.issue("a", "live"), DOMAIN]]);
    const [session] = await issue(["c"]);
    let renewals = 0;
    let answer = () => {};
    const answered = new Promise<void>((resolve) => (answer = resolve));
    globalThis.fetch = async (input, init) => {
      if (String(input).includes("grant_type=refresh_token") && renewals++ === 0) return hang();
      if (!String(input).includes("grant_type=password")) return supabase.fetch(input, init);
      await answered;
      supabase.add(session!);
      return json(200, bodyOf(session!));
    };
    const later = async (ms: number) => {
      mock.timers.tick(ms);
      await afterTurns(50);
    };
    const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
    jar.receive(await inRoute(request, async (response) => {
      const client = createRouteClient(request, response);
      await later(0);
      const signed = enter(client);
      const out = client.auth.signOut();
      await later(3000);
      const read = client.auth.refreshSession();
      await later(1000);
      answer();
      await later(0);
      await later(1000);
      // The clocks stand still here: a sign-out that waited for that renewal would never end.
      assert.equal((await out).error, null);
      for (let i = 0; i < 3; i++) await later(1000);
      await Promise.all([signed, read]);
    }));
    globalThis.fetch = supabase.fetch;
    assert.equal(renewals, 1);
    assert.deepEqual([[...supabase.valid.keys()], jar.names()], [[], []]);
    mock.timers.setTime(start);
  });

  // With more than eight other sessions the sign-out looks at their signatures first, and the sign-in is answered
  // meanwhile. supabase-js then signs out the new session, so the one read is asked for apart: at once, as the others
  // take all the time there is.
  it("a sign-out ends the session read at once when a sign-in was answered meanwhile, also when the sign-out of the new one fails", async () => {
    const start = Date.now();
    const [read, others] = [await supabase.issue("a", "live"), await Promise.all([..."defghijkl"].map((id) => supabase.issue(id, "expired", { user: `user-of-${id}` })))];
    const [session] = await issue(["c"]);
    const kept = (await Promise.all(others.map(({ cookies }) => keptCookiesOf(storedSessions([cookies], SUPABASE_URL)[0]!, SUPABASE_URL)))).flat();
    for (const scope of ["local", "global"] as const) {
      supabase.start([read, ...others], "families");
      const { client } = clientWith([...kept, ...read.cookies], { fetch: async (input, init) => {
        const [url, id] = [String(input), supabase.sessionOf(init)];
        if (url.includes("grant_type=password")) {
          await waiting(6000);
          supabase.add(session!);
          return json(200, bodyOf(session!));
        }
        await waiting(url.includes("jwks") ? 2400 : id === "a" || id === "c" ? 10 : 2000);
        return id === "c" ? json(500, { code: "unexpected_failure", message: "x" }) : supabase.fetch(input, init);
      } });
      const { value: { error } } = await timed(async () => {
        await forgetKeys();
        const signed = client.auth.signInWithPassword({ email: "someone@example.com", password: "x" });
        const out = await client.auth.signOut({ scope });
        await signed;
        return out;
      });
      assert.deepEqual([(error as { status?: number } | null)?.status, [...supabase.valid.keys()]], [500, ["c"]], scope);
    }
    mock.timers.setTime(start);
  });

  // supabase-js would sign in with it, and a client that does not write it again would leave the browser without it.
  it("a session whose sign-out failed, given again to the same client, is written", async () => {
    const [session] = await issue(["c"]);
    const { access_token, refresh_token } = bodyOf(session!);
    const jar = await route([], async (client) => {
      supabase.add(session!);
      assert.equal((await client.auth.setSession({ access_token, refresh_token })).error, null);
      assert.ok((await client.auth.signOut()).error);
      assert.equal((await client.auth.setSession({ access_token, refresh_token })).error, null);
    }, async (url) => {
      if (url.includes("/logout")) throw new TypeError("fetch failed");
    });
    assert.deepEqual(await shown(jar), six("user-of-c"));
  });

  // The chunks of the longer one would stay after those of the new one, which would not read.
  it("a sign-in after a renewal that failed leaves no chunk of the session before", async () => {
    for (const size of [0, 3000]) {
      const jar = await route([await supabase.issue("c", "live", { size, user: "user-of-c" })], async (client) => {
        assert.equal((await client.auth.getSession()).data.session, null);
        await enter(client);
      }, async (url) => {
        if (url.includes("grant_type=refresh_token")) throw new TypeError("fetch failed");
      }, { size: 6000 });
      assert.deepEqual(await shown(jar), six("user-of-c"), `${size}`);
      assert.equal(await signOutOfBoth(jar), "");
    }
  });

  // By that clock every session has run out, also when it has just been renewed: supabase-js renews the one of the
  // visitor as soon as there is a client, and would renew the one given twice.
  it("a session the site gives on a host an hour ahead is the one it answers with, and is renewed once", async (t) => check(t, "states", async (add) => {
    for (const how of ["setSession", "refreshSession"] as const) for (const kind of ["live", "expired"] as const) for (const turns of [[0, 0], [9, 0], [0, 9], [30, 9], [9, 30]]) {
      const jar = browser([[await supabase.issue("a", kind), DOMAIN]]);
      const q = await supabase.issue("q", "live", { user: Q });
      supabase.add(q);
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      let renewals = 0;
      globalThis.fetch = async (input, init) => {
        const isOfIt = supabase.sessionOf(init) === "q";
        await afterTurns(turns[isOfIt ? 0 : 1]!);
        return String(input).includes("/token") && isOfIt && ++renewals > 1 ? json(429, { code: "over_request_rate_limit", message: "x" }) : supabase.fetch(input, init);
      };
      let given: { error: unknown; data: { user: { id: string } | null } } | undefined;
      await withClock(HOUR / 1000, async () => jar.receive(await inRoute(request, async (response) => {
        given = await createRouteClient(request, response).auth[how](bodyOf(q));
      })));
      globalThis.fetch = supabase.fetch;
      const who = await shown(jar);
      const isRight = !given!.error && given!.data.user?.id === Q && renewals === 1 && `${who}` === `${six(Q)}`;
      add(`${how}, ${kind}, after ${turns}`, { wrong: isRight ? await signOutOfBoth(jar) : `${given!.error}, gives ${given!.data.user?.id}, ${renewals} renewals, shows ${who}` });
    }
  }));

  // supabase-js writes the one it saved last, which may not be the one Supabase answered last.
  it("two sign-ins of different kinds at once: the browser has both, in whichever order they are answered", async (t) => check(t, "orders", async (add) => {
    const steps = Array.from({ length: 25 }, (_, i) => 3 * i - 36);
    const others = [["given", 3600, 0], ["given with a minute left", 60, 0], ["code on a host an hour ahead", 3600, HOUR / 1000]] as const;
    for (const [other, life, ahead] of others) for (const held of ["none", "two"]) for (const isOtherFirst of [true, false]) for (const step of steps) {
      const jar = browser(held === "none" ? [] : [[await supabase.issue("a", "live"), DOMAIN], [await supabase.issue("b", "expired"), "", HOME]]);
      jar.receive([`${COOKIE_NAME}-code-verifier=${encodeURIComponent(JSON.stringify("x"))}; Path=/${DOMAIN}`]);
      const [c, d] = [await supabase.issue("c", "live", { user: "user-of-c", life }), await supabase.issue("d", "live", { user: "user-of-d" })];
      for (const session of [c, d]) supabase.add(session);
      globalThis.fetch = async (input, init) => {
        const url = String(input);
        const [isPassword, isCode] = [url.includes("grant_type=password"), url.includes("grant_type=pkce")];
        const isOfThese = isPassword || isCode || (url.endsWith("/user") && supabase.sessionOf(init) === "c");
        if (isOfThese) await afterSteps(isPassword ? step : -step);
        return isPassword || isCode ? json(200, bodyOf(isCode ? c : d)) : supabase.fetch(input, init);
      };
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      let errors: unknown[] = [];
      await withClock(ahead, async () => jar.receive(await inRoute(request, async (response) => {
        const client = createRouteClient(request, response);
        const calls = [() => (ahead ? client.auth.exchangeCodeForSession("x") : client.auth.setSession(bodyOf(c))), () => enter(client)];
        errors = (await Promise.all((isOtherFirst ? calls : calls.toReversed()).map((run) => run()))).map(({ error }) => error).filter(Boolean);
      })));
      globalThis.fetch = supabase.fetch;
      const cookies = jar.entries().map(([key, value]) => ({ name: key.split(" ")[0]!, value }));
      const ids = [...storedSessions([cookies], SUPABASE_URL), ...keptSessions([cookies], SUPABASE_URL)].map(({ id }) => id);
      const lost = ["c", "d"].filter((id) => !ids.includes(id));
      const { who } = await visit(jar, HOME)();
      const isRight = errors.length === 0 && lost.length === 0 && ["user-of-c", "user-of-d"].includes(who ?? "");
      add(`${other}, ${held}, ${isOtherFirst ? "that" : "the password"} first, ${step}`, { wrong: isRight ? await signOutOfBoth(jar) : `lost ${lost}, shows ${who}, ${errors}` });
    }
  }));

  // The cookies the client has read may still have the other one when that is written.
  it("a code asked for beside two sign-ins changes nobody at the next renewal", async (t) => check(t, "orders", async (add) => {
    for (const held of ["c", "d"]) for (const isGivenLast of [true, false]) for (let step = 0; step < 100; step += 4) {
      const [c, d] = [await supabase.issue("c", "live", { user: "user-of-c" }), await supabase.issue("d", "live", { user: "user-of-d" })];
      const jar = browser([[held === "c" ? c : d, DOMAIN]]);
      for (const session of [c, d]) supabase.add(session);
      globalThis.fetch = async (input, init) => {
        const url = String(input);
        return url.includes("/recover") ? json(200, {}) : url.includes("grant_type=password") ? json(200, bodyOf(d)) : supabase.fetch(input, init);
      };
      const after = async <T>(steps: number, run: () => Promise<T>) => {
        await afterSteps(steps);
        return run();
      };
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      const who: (string | undefined)[] = [];
      jar.receive(await inRoute(request, async (response) => {
        const client = createRouteClient(request, response);
        await Promise.all([
          after(isGivenLast ? 20 : 0, () => client.auth.setSession(bodyOf(c))),
          after(isGivenLast ? 0 : 20, () => enter(client)),
          after(step, () => client.auth.resetPasswordForEmail("someone@example.com")),
        ]);
        who.push((await client.auth.getUser()).data.user?.id, (await client.auth.refreshSession()).data.user?.id);
      }));
      globalThis.fetch = supabase.fetch;
      who.push((await visit(jar, HOME)()).who);
      add(`${held} before, ${isGivenLast ? "the one given" : "the password"} last, ${step}`, { wrong: who[0] && new Set(who).size === 1 ? await signOutOfBoth(jar) : `is ${who}` });
    }
  }));

  // The renewal gets one of the new sessions, and supabase-js takes it only with all that Supabase gave. That the
  // session changed meanwhile it may say.
  it("a renewal that fails beside two sessions the site gives at once does not say that there is none", async () => {
    for (let asking = 0; asking < 24; asking += 4) {
      await forgetKeys();
      const jar = browser([[await supabase.issue("a", "expired"), DOMAIN], [await supabase.issue("b", "live"), "", HOME]]);
      const [c, d] = await Promise.all(["c", "d"].map((id) => supabase.issue(id, "expired", { user: "user-of-c" })));
      for (const session of [c!, d!]) supabase.add(session);
      globalThis.fetch = async (input, init) => {
        const isFirst = supabase.sessionOf(init) === "a";
        if (!String(input).includes("jwks")) await afterSteps(isFirst ? 0 : asking);
        return isFirst ? json(500, { code: "unexpected_failure", message: "x" }) : supabase.fetch(input, init);
      };
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      jar.receive(await inRoute(request, async (response) => {
        const { auth } = createRouteClient(request, response);
        const [first, renewed, second] = await Promise.all([auth.setSession(bodyOf(c!)), auth.refreshSession(), auth.setSession(bodyOf(d!))]);
        assert.deepEqual([first.error, second.error], [null, null]);
        assert.notEqual(renewed.error?.name, "AuthSessionMissingError", `${asking}`);
      }));
      globalThis.fetch = supabase.fetch;
      assert.deepEqual(await shown(jar), six("user-of-c"));
    }
  });

  // The renewal of the first one waits for the second, which takes its place. That of the second is answered after it, as
  // the last one is the one saved last.
  it("each of two sessions the site gives at once on a host an hour ahead is the one its call answers with", async () => {
    for (const how of ["setSession", "refreshSession"] as const) for (let turns = 0; turns < 12; turns++) {
      const jar = browser([[await supabase.issue("a", "live"), DOMAIN]]);
      const sessions = [await supabase.issue("p", "live"), await supabase.issue("q", "live", { user: Q })];
      for (const session of sessions) supabase.add(session);
      const first = gate();
      globalThis.fetch = async (input, init) => {
        const answer = await supabase.fetch(input, init);
        const id = String(input).includes("grant_type=refresh_token") ? supabase.sessionOf(init) : undefined;
        if (id === "p") first.open();
        if (id === "q") await first.passed;
        return answer;
      };
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      let users: (string | undefined)[] = [];
      await withClock(HOUR / 1000, async () => jar.receive(await inRoute(request, async (response) => {
        const { auth } = createRouteClient(request, response);
        users = (await Promise.all(sessions.map(async (session, i) => {
          await afterTurns(i * turns);
          return auth[how](bodyOf(session));
        }))).map(({ data }) => data.user?.id);
      })));
      globalThis.fetch = supabase.fetch;
      assert.deepEqual(users, [SOMEONE, Q], `${how}, ${turns} later`);
      assert.deepEqual(await shown(jar), six(Q), `${how}, ${turns} later`);
    }
  });

  // At once, the sign-out removed the cookies of the new one, and nobody ended it.
  it("a sign-in and a sign-out go one after the other, in the order they were called", async (t) => check(t, "orders", async (add) => {
    const ways: Record<string, (client: Client, session: HeldSession) => Promise<{ error: unknown }>> = {
      signInWithPassword: enter,
      verifyOtp: (client) => client.auth.verifyOtp({ email: "someone@example.com", token: "1", type: "email" }),
      setSession: (client, session) => client.auth.setSession(bodyOf(session)),
      refreshSession: (client, session) => client.auth.refreshSession({ refresh_token: bodyOf(session).refresh_token }),
    };
    for (const [what, way] of Object.entries(ways)) for (const kind of ["live", "expired"] as const) for (const isFirst of [true, false]) for (const scope of ["local", "global"] as const) {
      for (const turns of [[0, 0], [9, 0], [0, 9], [30, 9], [9, 30]]) {
        const jar = browser([[await supabase.issue("a", kind), DOMAIN]]);
        const [session] = await issue(["c"]);
        supabase.add(session!);
        globalThis.fetch = async (input, init) => {
          const isOfIt = /grant_type=password|\/verify|\/user/.test(String(input)) || supabase.sessionOf(init) === "c";
          await afterTurns(turns[isOfIt ? 0 : 1]!);
          return /grant_type=password|\/verify/.test(String(input)) ? json(200, bodyOf(session!)) : supabase.fetch(input, init);
        };
        const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
        let errors: unknown[] = [];
        jar.receive(await inRoute(request, async (response) => {
          const client = createRouteClient(request, response);
          const calls = [() => way(client, session!), () => client.auth.signOut({ scope })];
          errors = (await Promise.all((isFirst ? calls : calls.toReversed()).map((run) => run()))).map(({ error }) => error).filter(Boolean);
        }));
        globalThis.fetch = supabase.fetch;
        const valid = `${[...supabase.valid.keys()]}`;
        const { who } = await visit(jar, HOME)();
        const isRight = errors.length === 0 && (isFirst ? who === undefined && valid === "" : who === "user-of-c" && valid === "c");
        add(`${what}, ${kind}, ${isFirst ? "sign-in" : "sign-out"} first, ${scope}, after ${turns}`, { wrong: isRight ? "" : `shows ${who}, valid ${valid}, ${errors}` });
      }
    }
  }));

  // Which ones are sign-ins is known by their names, as the turn is given before they ask anything. Here by what
  // they ask: a version of supabase-js with one more fails here, not in a site.
  it("so do all the calls of supabase-js that give a session, whatever their names", async (t) => check(t, "calls", async (add) => {
    type Call = (...args: unknown[]) => Promise<{ error?: unknown }>;
    type Calls = Record<string, Call>;
    const placesOf = ({ auth }: Client) => ({ auth, mfa: auth.mfa, recoveryCodes: auth.mfa.recoveryCodes, passkey: auth.passkey, webauthn: auth.mfa.webauthn }) as unknown as Record<string, Calls>;
    const [session] = await issue(["c"]);
    // All that any of them needs, and the only arguments are these, the tokens apart.
    const credential = { id: "x", rawId: "x", type: "public-key", response: {}, clientExtensionResults: {}, toJSON: () => ({}) };
    const all = {
      ...bodyOf(session!), email: "someone@example.com", password: "x", token: "1", type: "email", provider: "google", chain: "ethereum", message: "x", signature: "0x00",
      factorId: "f", challengeId: "c", code: "1", credential, credentialResponse: credential, webauthn: { type: "request", credential_response: credential }, options: {},
    };
    const argsOf: Record<string, unknown[]> = { exchangeCodeForSession: ["code"] };
    const isSession = (url: string) => /\/token\?grant_type=(?!refresh)|\/signup$|\/verify$/.test(url.replace(/[?&]redirect_to.*/, ""));
    const answers = (url: string) => (url.endsWith("/challenge") ? json(200, { id: "c", type: "totp", expires_at: 1 }) : undefined);
    // Runs one, and says whether it asked for a session.
    const asking = async (place: string, name: string, before: (client: Client) => Promise<unknown> | undefined, isFirst: boolean) => {
      const jar = browser([[await supabase.issue("a", "live"), DOMAIN]]);
      jar.receive([`${COOKIE_NAME}-code-verifier=${JSON.stringify("x".repeat(43))}; Path=/${DOMAIN}`]);
      let isAsked = false;
      globalThis.fetch = async (input, init) => {
        const url = String(input);
        if (isSession(url)) isAsked = true;
        await afterTurns(5);
        if (isSession(url)) return supabase.add(session!), json(200, bodyOf(session!));
        return answers(url) ?? supabase.fetch(input, init).catch(() => json(404, { code: "x", message: "x" }));
      };
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      jar.receive(await inRoute(request, async (response) => {
        const client = createRouteClient(request, response);
        // Off by default, and then the call throws.
        Object.assign((client.auth as unknown as { experimental: object }).experimental, { recoveryCodes: true });
        const run = async () => void (await placesOf(client)[place]![name]!(...(argsOf[name] ?? [all])));
        const calls = [() => run().catch(() => undefined), async () => void (await before(client))];
        await Promise.all((isFirst ? calls : calls.toReversed()).map((one) => one()));
      }));
      globalThis.fetch = supabase.fetch;
      return { isAsked, jar };
    };
    const found: string[] = [];
    const nothing = () => undefined;
    const names = placesOf(await inClient());
    for (const [place, on] of Object.entries(names)) {
      const all = new Set<string>();
      for (let its: object | null = on; its && its !== Object.prototype; its = Object.getPrototypeOf(its)) for (const name of Object.getOwnPropertyNames(its)) all.add(name);
      for (const name of all) {
        // What is private, or no call to Supabase, or waits for a page.
        if (/^_|^constructor$|^on[A-Z]|AutoRefresh$|^dispose$|^signOut$/.test(name) || typeof on[name] !== "function") continue;
        if (!(await asking(place, name, nothing, true)).isAsked) continue;
        found.push(`${place}.${name}`);
        for (const isFirst of [true, false]) {
          const { jar, isAsked } = await asking(place, name, (client) => client.auth.signOut({ scope: "local" }), isFirst);
          const valid = `${[...supabase.valid.keys()]}`;
          const { who } = await visit(jar, HOME)();
          // After a sign-out the one that needs a session, or the verifier of a code, asks for nothing.
          const isRight = isFirst || !isAsked ? !who && valid === "" : who === "user-of-c" && valid === "c";
          add(`${place}.${name}, ${isFirst ? "it" : "the sign-out"} first`, { wrong: isRight ? "" : `shows ${who}, valid ${valid}` });
        }
      }
    }
    t.diagnostic(`${found.join(", ")}`);
    assert.ok(found.length >= 12, `${found}`);
  }));

  // supabase-js removes what it cannot read, and the answer of the sign-in may be there before.
  it("a sign-in over a session that was signed out is written, however soon it is answered", async () => {
    const jar = browser([[await supabase.issue("a", "live"), DOMAIN]]);
    const again = jar.entries().find(([name]) => name.startsWith(`${COOKIE_NAME} `))![1];
    await signOutOf(jar, HOME);
    jar.receive([`${COOKIE_NAME}=${again}; Path=/${DOMAIN}`]);
    const [session] = await issue(["c"]);
    globalThis.fetch = async (input, init) => (String(input).includes("grant_type=password") ? json(200, bodyOf(session!)) : supabase.fetch(input, init));
    supabase.add(session!);
    const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
    jar.receive(await inRoute(request, async () => void (await enter(await createClient()))));
    globalThis.fetch = supabase.fetch;
    assert.deepEqual(await shown(jar), six("user-of-c"));
  });

  // While supabase-js is reading the session it begins with, a sign-in ends before it is written. And the renewal
  // of that session may have been answered, and not written yet.
  it("a sign-in is written, and the session before is kept, when the process was busy past the time limit", async (t) => check(t, "states", async (add) => {
    const places = { "one cookie": [DOMAIN], "two people": ["", DOMAIN], "two people, the host last": [DOMAIN, ""] };
    for (const kind of ["live", "expired"] as const) for (const [what, domains] of Object.entries(places)) for (let turns = 0; turns < 25; turns += 4) {
      const start = Date.now();
      const held = await Promise.all(domains.map((_, i) => supabase.issue(`a${i}`, kind, { user: `user-of-a${i}` })));
      const jar = browser(held.map((session, i) => [session, domains[i]!]));
      const [session] = await issue(["c"]);
      supabase.add(session!);
      let isBusy = false;
      globalThis.fetch = async (input, init) => {
        if (!String(input).includes("grant_type=password")) return supabase.fetch(input, init);
        await afterTurns(turns);
        mock.timers.tick(AUTH_TIMEOUT_MS + 200);
        isBusy = true;
        return json(200, bodyOf(session!));
      };
      const request = new NextRequest(`https://${HOME}/route`, { headers: { cookie: jar.header() } });
      let isDone = false;
      const answered = inRoute(request, async (response) => void (await enter(createRouteClient(request, response)))).finally(() => void (isDone = true));
      // The timers that are due then run, with no wait.
      while (!isDone) {
        await afterTurns(1);
        if (isBusy) mock.timers.tick(0);
      }
      jar.receive(await answered);
      globalThis.fetch = supabase.fetch;
      const who = await shown(jar);
      add(`${what}, ${kind}, after ${turns}`, { wrong: `${who}` === `${six("user-of-c")}` ? await signOutOfBoth(jar) : `shows ${who}` });
      mock.timers.setTime(start);
    }
  }));
});

// By the clock of a host an hour or more ahead the session has run out as soon as Supabase gives it.
it("a session the site gives on a host hours ahead is the one of the visitor in the others", async () => {
  for (const ahead of [HOUR / 1000, 86400]) {
    const jar = browser([[await supabase.issue("a", "live"), DOMAIN]]);
    const q = await supabase.issue("q", "live", { user: Q });
    await withClock(ahead, () => signIn(jar, DASHBOARD, q, (client) => client.auth.setSession(bodyOf(q))));
    assert.equal((await visit(jar, HOME)()).who, Q);
  }
});
