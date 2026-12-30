// A renewal Supabase refuses for a reason other than the session, in a visit or in the `proxy.ts` of
// the request that signs out: a hook, a ban, a gateway. The visit writes nothing, as with a 429, and
// the sign-out finds every session and revokes it.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { check, DOMAIN, everyPair, inRoute, linesOf, routes, signOut, signOuts, supabase, visits, whileRefusing, type Jar } from "./sign-out-harness.ts";
import { NextRequest } from "next/server.js";
import { createClient, createRouteClient } from "../src/next.ts";
import { keptCookiesOf, storedSessions, type Cookie } from "../src/stored-session.ts";
import { afterSteps, afterTurns, bodyOf, browserJar, COOKIE_NAME, giveKeys, hang, json, SUPABASE_URL, timed, waiting, type HeldSession, type TestKey } from "./helpers.ts";
import { clientWith } from "./visit-harness.ts";

const refreshOf = (session: HeldSession) => storedSessions([session.cookies], SUPABASE_URL)[0]!.refreshToken;
/** The cookies a visit keeps a session in: whole, or short once it has been renewed. */
const keep = (cookies: Cookie[], short = false) => keptCookiesOf(storedSessions([cookies], SUPABASE_URL)[0]!, SUPABASE_URL, short);
/** The signing keys of the project, for the process to have them. */
const keysOf = async () => ((await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json()).keys as TestKey["jwk"][]).map((jwk) => ({ jwk }) as TestKey);

const refusals: Record<string, () => Response> = {
  "400 with no code": () => json(400, { message: "Bad Request" }),
  "400 invalid_grant": () => json(400, { error: "invalid_grant", error_description: "Invalid Refresh Token" }),
  "400 user_banned": () => json(400, { code: "user_banned", message: "Invalid Refresh Token: User Banned" }),
  "401 of a gateway": () => json(401, { message: "Invalid API key" }),
  "403 of a hook": () => json(403, { code: "unknown", message: "This account may not sign in" }),
  "403 that is no JSON": () => new Response("<h1>Forbidden</h1>", { status: 403 }),
  "404": () => json(404, { message: "no Route matched with those values" }),
  "408": () => json(408, { code: "request_timeout", message: "Timed out" }),
  "422 hook_timeout": () => json(422, { code: "hook_timeout", message: "Failed to reach hook" }),
  "422 hook_timeout, an earlier version": () => Response.json({ code: 422, error_code: "hook_timeout", msg: "No" }, { status: 422 }),
  "a 200 with no session": () => json(200, {}),
  "a 200 that is no JSON": () => new Response("<h1>Hello</h1>"),
};
const kinds = ["live", "expired", "dead"] as const;
const shapes = { whole: {}, chunks: { size: 3000 } };
const all = Object.entries(refusals);
// Each answer comes with a third of the states: they are two things that do not touch each other.
const refusalsOf = (i: number) => all.filter((_, j) => (i + j) % 3 === 0);
const cases = (await everyPair([...kinds], shapes)).filter((_, i) => i % 2 === 0);
// And one session alone, which comes with every answer: nothing but its cookie says that it is there.
const alone = (await Promise.all(Object.entries(shapes).map(async ([shape, size]) => {
  const session = await supabase.issue("alone", "expired", size);
  return ["", DOMAIN].map((place) => ({
    what: `expired ${shape} of the ${place ? "domain" : "host"}, alone`,
    sessions: [session],
    lines: linesOf(session.cookies, place),
  }));
}))).flat();
const states = [
  ...cases.flatMap((one, i) => refusalsOf(i).map(([answer, refusal]) => ({ ...one, i, answer, refusal }))),
  ...alone.flatMap((one, i) => all.map(([answer, refusal]) => ({ ...one, i, answer, refusal }))),
];

describe("a visit whose renewal is refused", () => {
  for (const [how, visit] of Object.entries(visits)) {
    it(`changes no cookie, and a later sign-out revokes every session: ${how}`, (t) => check(t, "states", async (add) => {
      for (const { what, sessions, lines, i, answer, refusal } of states) {
        let wrong = "";
        const before = async (jar: Jar) => {
          const had = jar.entries();
          await whileRefusing(refusal, () => visit(jar));
          try {
            assert.deepEqual(jar.entries(), had);
          } catch {
            wrong = `changed ${jar.names()}`;
          }
        };
        const result = await signOut(sessions, lines, signOuts[i % 2]!, { before });
        add(`${what}, ${answer}`, { wrong: [wrong, result.wrong].filter(Boolean).join("; ") });
      }
    }));
  }
});

describe("a sign-out behind a proxy.ts whose renewal is refused", () => {
  for (const route of routes.filter(({ proxy }) => proxy)) {
    it(route.name, (t) => check(t, "states", async (add) => {
      for (const { what, sessions, lines, answer, refusal } of states) {
        add(`${what}, ${answer}`, await signOut(sessions, lines, route, { refusal }));
      }
    }));
  }
});

it("a visit whose renewal says that the session is over removes it, and keeps it for a sign-out if its token may be good", async () => {
  const session = await supabase.issue("a", "expired");
  const lines = session.cookies.map(({ name, value }) => `${name}=${value}; Path=/; Domain=.moilolon.com`);
  const codes = ["refresh_token_not_found", "refresh_token_already_used", "session_expired", "session_not_found", "user_not_found"];
  for (const code of codes) {
    // The code as each version of the API gives it.
    for (const refusal of [() => json(400, { code, message: "No" }), () => Response.json({ code: 400, error_code: code }, { status: 400 })]) {
      for (const [how, visit] of Object.entries(visits)) {
        let left = [COOKIE_NAME];
        const before = async (jar: Jar) => {
          await whileRefusing(refusal, () => visit(jar));
          left = jar.names();
        };
        await signOut([session], lines, signOuts[0]!, { before });
        // Of a refresh token that was used Supabase does not say that the session is over.
        const kept = left.filter((name) => name.startsWith(`${COOKIE_NAME}-kept-`));
        assert.deepEqual([left.length, kept.length], code === "refresh_token_already_used" ? [1, 1] : [0, 0], `${code}, ${how}: ${left}`);
      }
    }
  }
});

// supabase-js drops the session then, and a sign-out finds none: it asks for nothing and returns no error.
describe("a sign-out in the client whose renewal has just failed", () => {
  type Client = ReturnType<typeof createRouteClient>;
  const failures: Record<string, () => Response> = {
    "a 500": () => json(500, { code: "unexpected_failure", message: "x" }),
    "a 429": () => json(429, { code: "over_request_rate_limit", message: "x" }),
    "the network": () => {
      throw new TypeError("fetch failed");
    },
    "the 403 of a hook": refusals["403 of a hook"]!,
  };
  const calls: Record<string, (client: Client) => Promise<unknown>> = {
    getClaims: (client) => client.auth.getClaims(),
    getUser: (client) => client.auth.getUser(),
    getSession: (client) => client.auth.getSession(),
    refreshSession: (client) => client.auth.refreshSession(),
    // supabase-js renews it by itself.
    "something else awaited": () => afterTurns(50),
  };
  interface Options {
    scope?: "local" | "global" | "others";
    /** Whether any other renewal is refused too. */
    isDown?: boolean;
    /** Whether the route has the client that writes through `cookies()`. */
    isJar?: boolean;
    /** Another session, in a cookie of the host alone. */
    beside?: HeldSession;
  }
  /** Signs out after `call`, whose renewal is refused, and says what Supabase was asked for and what is left. */
  async function failing(session: HeldSession, refusal: () => Response | undefined | Promise<Response | undefined>, call: (client: Client) => Promise<unknown>, { scope = "local", isDown = false, isJar = false, beside }: Options = {}) {
    const asked: string[] = [];
    let isRefusing = true;
    supabase.start([session, ...(beside ? [beside] : []), await supabase.issue("other", "live")]);
    globalThis.fetch = async (input, init) => {
      const path = new URL(String(input)).pathname.split("/").at(-1)!;
      if (path !== "jwks.json") asked.push(path);
      return (path === "token" && isRefusing ? await refusal() : undefined) ?? supabase.fetch(input, init);
    };
    const jar = browserJar("moilolon.com");
    jar.receive([...linesOf(beside?.cookies ?? [], ""), ...linesOf(session.cookies, DOMAIN)]);
    const request = new NextRequest("https://moilolon.com/logout", { headers: { cookie: jar.header() } });
    let error: Error | null = null;
    jar.receive(await inRoute(request, async (response) => {
      const client = isJar ? await createClient() : createRouteClient(request, response);
      await call(client);
      isRefusing = isDown;
      ({ error } = await client.auth.signOut({ scope }));
    }));
    globalThis.fetch = supabase.fetch;
    return { error: error as Error | null, asked: `${asked}`, valid: `${[...supabase.valid.keys()].toSorted()}`, hasCookie: jar.names().some((name) => /-auth-token(\.\d)? /.test(name)) };
  }

  it("ends the session, or says that it could not", async (t) => check(t, "states", async (add) => {
    const session = await supabase.issue("a", "expired");
    for (const [what, refusal] of Object.entries(failures)) for (const [name, call] of Object.entries(calls)) for (const scope of ["local", "global"] as const) for (const isDown of [false, true]) {
      const { error, valid, hasCookie } = await failing(session, refusal, call, { scope, isDown, isJar: scope === "global" });
      const isRight = !hasCookie && Boolean(error) === isDown && valid === (isDown ? "a,other" : scope === "global" ? "" : "other");
      add(`${what}, ${name}, ${scope}${isDown ? ", and again" : ""}`, { wrong: isRight ? "" : `${valid} valid, ${error}${hasCookie ? ", and the cookie stays" : ""}` });
    }
  }));

  it("with the scope others says that it ended none, and the cookie stays", async () => {
    const session = await supabase.issue("a", "expired");
    for (const [what, refusal] of Object.entries(failures)) for (const [name, call] of Object.entries(calls)) {
      const { error, valid, hasCookie } = await failing(session, refusal, call, { scope: "others" });
      assert.deepEqual([Boolean(error), valid, hasCookie], [true, "a,other", true], `${what}, ${name}`);
    }
  });

  it("asks once more, and no more, when what fails is the renewal of the sign-out itself", async () => {
    for (const isDown of [false, true]) {
      let renewals = 0;
      const refuse = () => (renewals++ === 0 || isDown ? failures["a 500"]!() : undefined);
      const { error, asked, valid } = await failing(await supabase.issue("a", "expired"), refuse, async () => {}, { isDown: true });
      assert.deepEqual([Boolean(error), asked, valid], isDown ? [true, "token,token", "a,other"] : [false, "token,token,logout", "other"]);
    }
  });

  // All that asks for a renewal of one client shares it, so the sign-out gets that refusal and supabase-js asks for nothing.
  it("ends the session when it is called while that renewal is on its way", async (t) => check(t, "states", async (add) => {
    const session = await supabase.issue("a", "expired");
    const before = { "at once": () => undefined, "a step later": () => afterSteps(1), "a turn later": () => afterTurns(1), "some turns later": () => afterTurns(8) };
    for (const [what, refusal] of Object.entries(failures)) for (const [name, call] of Object.entries(calls)) for (const [when, wait] of Object.entries(before)) for (const scope of ["local", "global"] as const) for (const isDown of [false, true]) {
      let renewals = 0;
      const refuse = async () => {
        const isFirst = renewals++ === 0;
        await afterTurns(20);
        return isFirst || isDown ? refusal() : undefined;
      };
      let visit: Promise<unknown> | undefined;
      const start = async (client: Client) => {
        visit = call(client);
        await wait();
      };
      const { error, asked, valid, hasCookie } = await failing(session, refuse, start, { scope, isDown: true, isJar: scope === "global" });
      await visit;
      const isRight = !hasCookie && Boolean(error) === isDown && valid === (isDown ? "a,other" : scope === "global" ? "" : "other") && asked === (isDown ? "token,token" : "token,token,logout");
      add(`${what}, ${name}, ${when}, ${scope}${isDown ? ", and again" : ""}`, { wrong: isRight ? "" : `${asked}; ${valid} valid, ${error}${hasCookie ? ", and the cookie stays" : ""}` });
    }
  }));

  it("does not ask again when Supabase says that its refresh token was used, and says so", async () => {
    const used = () => json(400, { code: "refresh_token_already_used", message: "x" });
    const { error, asked } = await failing(await supabase.issue("a", "expired"), used, async () => {}, { isDown: true });
    assert.deepEqual([(error as { code?: string } | null)?.code, asked], ["refresh_token_already_used", "token"]);
  });

  // supabase-js keeps a session whose token is still good when its renewal fails, and renews it again once it has run out.
  it("does not ask a third time when a renewal failed for something else and Supabase then says that the refresh token was used", async () => {
    const session = await supabase.issue("a", "live", { life: 80 });
    supabase.start([session], "families");
    let renewals = 0;
    const { client, paths } = clientWith(session.cookies, { answer: async (path) => {
      if (path.startsWith("token")) return renewals++ === 0 ? failures["a 500"]!() : json(400, { code: "refresh_token_already_used", message: "x" });
    }, fetch: supabase.fetch });
    const { value: { error } } = await timed(async () => {
      await client.auth.getUser();
      await waiting(81_000);
      return client.auth.signOut({ scope: "local" });
    });
    assert.deepEqual([(error as { code?: string } | null)?.code, paths.filter((path) => path.startsWith("token")).length], ["refresh_token_already_used", 2]);
  });

  it("takes no longer than its two time limits, however late the refusal comes, and ends the session when the second try has the time", async () => {
    const session = await supabase.issue("a", "expired");
    // When the first renewal is refused, how long the second one and the sign-out take, and what it comes to.
    for (const [first, second, took, isEnded] of [[1000, 1000, 3000, true], [4000, 900, 5800, true], [2600, 2300, 7200, true], [2600, 2500, 5000, false], [4999, 10, 4999, false], [Infinity, 0, 5000, false]] as const) {
      supabase.start([session], "families");
      let renewals = 0;
      const { client } = clientWith(session.cookies, { answer: async (path) => {
        if (path === "token" && renewals++ === 0) return first === Infinity ? hang() : (await waiting(first), failures["a 500"]!());
        await waiting(second);
      }, fetch: supabase.fetch });
      const run = await timed(() => client.auth.signOut({ scope: "local" }));
      assert.deepEqual([run.took, !run.value.error, supabase.valid.size === 0], [took, isEnded, isEnded], `refused at ${first}, a second try of ${second} for each call: how long it takes, and whether it ends the session`);
    }
  });

  // supabase-js goes by the expiry of the cookie, so that one is asked for apart in any case. Twice at once would send its
  // refresh token twice, and Supabase ends a session when one comes back.
  it("asks once for a session whose cookie has another expiry than its token", async () => {
    const session = await supabase.issue("a", "expired");
    const value = `base64-${Buffer.from(JSON.stringify({ ...bodyOf(session), expires_at: 1 })).toString("base64url")}`;
    const { error, asked, valid } = await failing({ ...session, cookies: [{ name: COOKIE_NAME, value }] }, failures["a 500"]!, calls.getUser!);
    assert.deepEqual([error, asked, valid], [null, "token,token,logout", "other"]);
  });

  // The cookies stay then, as Supabase did not say of the other one of that person.
  it("does not ask again for the session that a renewal said is over", async () => {
    const [session, next] = [await supabase.issue("a", "expired"), await supabase.issue("b", "expired")];
    const over = () => json(400, { code: "refresh_token_not_found", message: "x" });
    let renewals = 0;
    const { asked, hasCookie } = await failing(session, () => (renewals++ === 0 ? over() : failures["a 500"]!()), calls.getUser!, { beside: next });
    assert.deepEqual([asked, hasCookie], ["token,token,token,logout", false]);
  });
});

// What a sign-out does with an older copy of the session it reads, when the renewal of that one is refused.
describe("a sign-out from a browser that also has an older copy of the session", () => {
  interface Times {
    /** Which copy the kept cookie has: the one before the last (1), whose refresh token still gives the last, or the one before that (0). */
    kept?: 0 | 1;
    /** When Supabase refuses the first renewal of the last copy, if it does. */
    refusedAt?: number;
    /** Whether it refuses the first renewal of the kept copy too. */
    isOlderRefused?: boolean;
    older?: number;
    second?: number;
    logout?: number;
  }
  // The session cookie has the last copy, and a kept cookie an older one, whole or short: what a browser has from the first
  // renewal after a sign-in to the second. Another device has a session of the same person.
  async function signOutCounting(short: boolean, scope: "local" | "global", { kept = 1, refusedAt, isOlderRefused = false, older = 10, second = 10, logout = 10 }: Times) {
    const copies = [await supabase.issue("a", "expired", { ago: 8000 }), await supabase.issue("a", "expired", { ago: 4000 }), await supabase.issue("a", "expired")];
    const device = await supabase.issue("device", "live");
    const keys = await keysOf();
    supabase.start([...copies, device], "families");
    const [old, session] = [copies[kept]!, copies[2]!];
    const sent = [...(await keep(old.cookies, short)), ...session.cookies];
    const asked = new Map<string, number>();
    const refused = () => json(500, { code: "unexpected_failure", message: "x" });
    const { client } = clientWith(sent, { fetch: async (input, init) => {
      const refresh = String(input).includes("/token") ? JSON.parse(String(init?.body)).refresh_token as string : undefined;
      const nth = refresh ? asked.set(refresh, (asked.get(refresh) ?? 0) + 1).get(refresh)! : 0;
      if (refresh === refreshOf(session) && nth === 1 && refusedAt !== undefined) {
        await waiting(refusedAt);
        return refused();
      }
      await waiting(refresh === refreshOf(old) ? older : refresh ? second : logout);
      return refresh === refreshOf(old) && nth === 1 && isOlderRefused ? refused() : supabase.fetch(input, init);
    } });
    const { value: { error } } = await timed(async () => {
      await giveKeys(...keys);
      return client.auth.signOut({ scope });
    });
    return { isError: Boolean(error), valid: [...supabase.valid.keys()].toSorted(), renewals: asked.get(refreshOf(session)) ?? 0 };
  }
  async function signOutWith(short: boolean, scope: "local" | "global", times: Times) {
    const { isError, valid } = await signOutCounting(short, scope, times);
    return [isError, valid];
  }

  // Once a second try has renewed, the refresh token of the copy before is two behind: sent then, it ends the session
  // before that try signs out, and with `global` no other one of the person. So the copy before goes first, as it did.
  it("ends every session of the person from the copy before, whenever the refusal comes", async () => {
    const all: Times[] = [{ refusedAt: 100 }, { refusedAt: 2300, older: 100, second: 100, logout: 100 }, { refusedAt: 2450, older: 100, second: 100, logout: 100 },
      { refusedAt: 2600, older: 300, second: 10, logout: 300 }, { refusedAt: 1000, older: 10, second: 1500, logout: 1500 }];
    for (const short of [true, false]) for (const times of all) {
      const name = `${short ? "short" : "whole"}, ${JSON.stringify(times)}`;
      assert.deepEqual(await signOutWith(short, "global", times), [false, []], `${name}, global`);
      assert.deepEqual(await signOutWith(short, "local", times), [false, ["device"]], `${name}, local`);
    }
  });

  // The copy before ended the session, with the scope `local`, or signed its person out of everywhere, with `global`.
  it("does not ask again for the last copy when the copy before did end it", async () => {
    for (const short of [true, false]) for (const scope of ["local", "global"] as const) for (const refusedAt of [100, 2600]) {
      const { isError, valid, renewals } = await signOutCounting(short, scope, { refusedAt, older: 100, second: 100, logout: 100 });
      assert.deepEqual([isError, valid, renewals], [false, scope === "local" ? ["device"] : [], 1], `${short ? "short" : "whole"}, ${scope}, ${refusedAt}`);
    }
  });

  it("tries the last copy again after the copy before, when that one did not end the session", async () => {
    for (const short of [true, false]) for (const refusedAt of [100, 1000, 2600]) {
      const times = { refusedAt, isOlderRefused: true, older: 100, second: 100, logout: 100 };
      assert.deepEqual(await signOutWith(short, "global", times), [false, []], `${short ? "short" : "whole"}, ${refusedAt}, global`);
      assert.deepEqual(await signOutWith(short, "local", times), [false, ["device"]], `${short ? "short" : "whole"}, ${refusedAt}, local`);
    }
  });

  // No renewal is refused here. The sign-out of the last copy takes more than half the time, and the copy from two renewals
  // before is sent meanwhile: its refresh token ends the session, and the sign-out then ends no other one of the person.
  it("says that it did not end the other sessions of the person, also when the copy that ended this one has no access token", async () => {
    for (const short of [true, false]) {
      assert.deepEqual(await signOutWith(short, "global", { kept: 0, logout: 2600 }), [true, ["device"]], short ? "short" : "whole");
    }
  });
});

// Whether another call ended the session read is asked of that session and of its person, and not of any session: with
// two accounts in the browser the other one is ended, and the one read still needs its second try.
describe("a sign-out whose renewal Supabase refuses, from a browser that also has a session of somebody else", () => {
  for (const scope of ["local", "global"] as const) it(`asks once more for the one read when the other one was ended (${scope})`, async () => {
    const [session, theirs] = [await supabase.issue("a", "expired"), await supabase.issue("b", "live", { user: "someone-else" })];
    const keys = await keysOf();
    supabase.start([session, theirs], "families");
    let asked = 0;
    const { client } = clientWith([...(await keep(theirs.cookies)), ...session.cookies], { fetch: async (input, init) => {
      const refresh = String(input).includes("/token") ? JSON.parse(String(init?.body)).refresh_token as string : undefined;
      if (refresh === refreshOf(session) && ++asked === 1) return json(500, { code: "unexpected_failure", message: "x" });
      await waiting(10);
      return supabase.fetch(input, init);
    } });
    const { value: { error } } = await timed(async () => {
      await giveKeys(...keys);
      return client.auth.signOut({ scope });
    });
    assert.deepEqual([error, [...supabase.valid.keys()], asked], [null, [], 2]);
  });

  // Both share the renewal that is refused, and neither tries again while the other is on its way. The second one is
  // called half a second later and each call about the other session takes two: so it is still waiting for that one when
  // the first has ended, and then it has its second try.
  it("tries again in the sign-out that ends last, once another one of the same client has ended", async () => {
    const [session, theirs] = [await supabase.issue("a", "expired"), await supabase.issue("b", "live", { user: "someone-else" })];
    const keys = await keysOf();
    supabase.start([session, theirs], "families");
    let asked = 0;
    const { client } = clientWith([...(await keep(theirs.cookies)), ...session.cookies], { fetch: async (input, init) => {
      const refresh = String(input).includes("/token") ? JSON.parse(String(init?.body)).refresh_token as string : undefined;
      const isFirst = refresh === refreshOf(session) && ++asked === 1;
      await waiting(isFirst ? 1000 : supabase.sessionOf(init) === "b" ? 2000 : 10);
      return isFirst ? json(500, { code: "unexpected_failure", message: "x" }) : supabase.fetch(input, init);
    } });
    const { value: errors } = await timed(async () => {
      await giveKeys(...keys);
      const first = client.auth.signOut({ scope: "local" });
      await waiting(500);
      const second = client.auth.signOut({ scope: "local" });
      return [(await first).error, (await second).error].map(Boolean);
    });
    assert.deepEqual([errors, [...supabase.valid.keys()], asked], [[true, false], [], 2]);
  });
});

// Both share the renewal that is refused. One of them renews from the other copy and is about to sign out with it: a
// second try of the other one then would send the refresh token of the one read, which is two behind by then.
describe("two sign-outs at once of one client, from a browser that also has another copy of the session", () => {
  interface Times {
    /** Which copy the session cookie has: the last one (2) or the one before (1). The kept cookie has the other. */
    read: 1 | 2;
    token: number;
    logout: number;
    refusedAt: number;
  }
  async function signOutTwice(scope: "local" | "global", short: boolean, { read, token, logout, refusedAt }: Times) {
    const copies = [await supabase.issue("a", "expired", { ago: 8000 }), await supabase.issue("a", "expired", { ago: 4000 }), await supabase.issue("a", "expired")];
    const device = await supabase.issue("device", "live");
    const keys = await keysOf();
    supabase.start([...copies, device], "families");
    const [session, other] = [copies[read]!, copies[read === 2 ? 1 : 2]!];
    const sent = [...(await keep(other.cookies, short)), ...session.cookies];
    const asked = new Map<string, number>();
    // Supabase refuses the first renewal of each refresh token, for no reason of the session.
    const { client } = clientWith(sent, { fetch: async (input, init) => {
      const refresh = String(input).includes("/token") ? JSON.parse(String(init?.body)).refresh_token as string : undefined;
      const nth = refresh ? asked.set(refresh, (asked.get(refresh) ?? 0) + 1).get(refresh)! : 0;
      if (refresh && nth === 1 && [refreshOf(session), refreshOf(other)].includes(refresh)) {
        await waiting(refusedAt);
        return json(500, { code: "unexpected_failure", message: "x" });
      }
      await waiting(refresh ? token : String(input).includes("/logout") ? logout : 0);
      return supabase.fetch(input, init);
    } });
    await timed(async () => {
      await giveKeys(...keys);
      return Promise.all([client.auth.signOut({ scope }), client.auth.signOut({ scope })]);
    });
    return [...supabase.valid.keys()].toSorted();
  }
  const all: Times[] = [];
  for (const read of [1, 2] as const) for (const [token, logout, refusedAt] of [[50, 100, 30], [10, 10, 10], [0, 10, 10], [600, 300, 350], [300, 2600, 1000]] as const) all.push({ read, token, logout, refusedAt });
  for (const short of [false, true]) it(`end every session of the person, as one of them does (the other copy kept ${short ? "short" : "whole"})`, async () => {
    const wrong: string[] = [];
    for (const times of all) {
      const valid = await signOutTwice("global", short, times);
      if (valid.length > 0) wrong.push(`${JSON.stringify(times)}: ${valid}`);
    }
    assert.deepEqual(wrong, []);
  });

  // The second one begins while the call of the first is on its way: what that call is answered is of the token it was
  // asked with, and not of what the client has asked since, which the second one has just cleared.
  it("return what Supabase answered, and no error of their own, when one begins while the call of the other is on its way", async () => {
    for (const scope of ["local", "global"] as const) for (const after of [0, 50, 150]) {
      const session = await supabase.issue("a", "live");
      const keys = await keysOf();
      supabase.start([session], "families");
      const { client } = clientWith(session.cookies, { fetch: async (input, init) => {
        await waiting(100);
        return supabase.fetch(input, init);
      } });
      const { value: errors } = await timed(async () => {
        await giveKeys(...keys);
        const first = client.auth.signOut({ scope });
        await waiting(after);
        return Promise.all([first, client.auth.signOut({ scope })]);
      });
      assert.deepEqual([errors.map(({ error }) => error?.message ?? null), [...supabase.valid.keys()]], [[null, null], []], `${scope}, after ${after} ms`);
    }
  });

  // A limit that stays (CLAUDE.md, *The limits that stay*): once the local one has ended the session Supabase takes no token
  // of it, so nothing can end the other sessions of the person, and the answer the one of everywhere gets is the one of a
  // session that is over, which is no error.
  it("returns no error from the one of everywhere when the local one ended the session first, and the other device stays signed in", async () => {
    for (const isRefused of [false, true]) for (const after of [100, 1000]) {
      const copies = [await supabase.issue("a", "expired", { ago: 4000 }), await supabase.issue("a", "expired")];
      const device = await supabase.issue("device", "live");
      const keys = await keysOf();
      supabase.start([...copies, device], "families");
      const asked = new Set<string>();
      // Supabase may refuse the first renewal of each refresh token, for no reason of the session.
      const { client } = clientWith([...(await keep(copies[0]!.cookies)), ...copies[1]!.cookies], { fetch: async (input, init) => {
        const refresh = String(input).includes("/token") ? JSON.parse(String(init?.body)).refresh_token as string : undefined;
        await waiting(10);
        if (!isRefused || !refresh || asked.has(refresh)) return supabase.fetch(input, init);
        asked.add(refresh);
        return json(500, { code: "unexpected_failure", message: "x" });
      } });
      const { value: errors } = await timed(async () => {
        await giveKeys(...keys);
        const local = client.auth.signOut({ scope: "local" });
        await waiting(after);
        return Promise.all([local, client.auth.signOut({ scope: "global" })]);
      });
      assert.deepEqual([errors.map(({ error }) => error?.message ?? null), [...supabase.valid.keys()].toSorted()], [[null, null], ["device"]], `refused: ${isRefused}, after ${after} ms`);
    }
  });
});

// With the scope `global`, an excuse that goes by the session being over would hide that the other sessions of the person
// go on. The session cookie has a copy from two renewals before, with a token that has not run out and that Supabase no
// longer takes (`bad_jwt`: its key was revoked, or it ran out on the way). The renewal made then sends its refresh token,
// which ends the session, and the last copy finds it over.
describe("a sign-out of everywhere from a copy two renewals behind whose token Supabase refuses", () => {
  async function signOutFrom(scope: "local" | "global", short: boolean) {
    const copies = [await supabase.issue("a", "live"), await supabase.issue("a", "live"), await supabase.issue("a", "live")];
    const device = await supabase.issue("device", "live");
    const keys = await keysOf();
    supabase.start([...copies, device], "families");
    const sent = [...(await keep(copies[2]!.cookies, short)), ...copies[0]!.cookies];
    const { client } = clientWith(sent, { fetch: async (input, init) => {
      const bearer = new Headers(init?.headers).get("authorization");
      if (String(input).includes("/logout") && bearer === `Bearer ${copies[0]!.token}`) return json(403, { code: "bad_jwt", message: "invalid JWT" });
      await waiting(50);
      return supabase.fetch(input, init);
    } });
    const { value: { error } } = await timed(async () => {
      await giveKeys(...keys);
      return client.auth.signOut({ scope });
    });
    return [Boolean(error), [...supabase.valid.keys()].toSorted()];
  }
  for (const short of [false, true]) it(`says that it did not end the other sessions of the person (the last copy kept ${short ? "short" : "whole"})`, async () => {
    const [isError, valid] = await signOutFrom("global", short);
    assert.deepEqual([isError, valid], [true, ["device"]], "global");
    assert.deepEqual((await signOutFrom("local", short))[1], ["device"], "local");
  });

  // A visit of the same client renewed the session, so the cookie the request brought is one behind. Supabase refuses
  // the token of that renewal, the sign-out renews once more, and the cookie the request brought, two behind by then and
  // sent at half the time, ends the session. That the client itself used that refresh token does not say that the
  // person was signed out of everywhere.
  it("says so also when a visit of the same client had renewed the session, and the cookie it came with ends it", async () => {
    const [session, device] = [await supabase.issue("a", "expired"), await supabase.issue("device", "live")];
    for (const scope of ["global", "local"] as const) {
      supabase.start([session, device], "families");
      const keys = await keysOf();
      let refused: string | undefined;
      // The client reads what it has written, as in a route, and the request still has the cookie it came with.
      const now = new Map(session.cookies.map(({ name, value }) => [name, value]));
      const store = {
        getAll: () => [...now].map(([name, value]) => ({ name, value })),
        setAll: (list: { name: string; value: string }[]) => void list.forEach(({ name, value }) => (value ? now.set(name, value) : now.delete(name))),
      };
      const { client } = clientWith(session.cookies, { store, fetch: async (input, init) => {
        const bearer = new Headers(init?.headers).get("authorization") ?? "";
        if (String(input).includes("/logout")) {
          // The first token a sign-out is asked with is no longer taken, and the sign-out with the next one is slow.
          if ((refused ??= bearer) === bearer) return json(403, { code: "bad_jwt", message: "invalid JWT" });
          await waiting(2600);
        } else await waiting(50);
        return supabase.fetch(input, init);
      } });
      const { value: { error } } = await timed(async () => {
        await giveKeys(...keys);
        await client.auth.getUser();
        return client.auth.signOut({ scope });
      });
      assert.deepEqual([(error as { code?: string } | null)?.code, [...supabase.valid.keys()]], [scope === "global" ? "refresh_token_already_used" : undefined, ["device"]], scope);
    }
  });
});
