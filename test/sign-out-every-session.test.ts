// A sign-out from a browser that follows the rules of cookies: no session cookie is left, and no
// session it held stays valid at Supabase. `sign-out-states.test.ts` goes through every state of
// two sessions; here are the ones with a name.
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it, type TestContext } from "node:test";
import { NextRequest, NextResponse } from "next/server.js";
import { createRouteClient, SKIP_RENEWAL_HEADER, updateSession } from "../src/next.ts";
import { storedSessions } from "../src/stored-session.ts";
import {
  browserJar,
  COOKIE_NAME,
  cookiesOf,
  fakeSupabase,
  forwarded,
  json,
  makeKey,
  nameOf,
  sessionCookie,
  sessionsAtSupabase,
  settled,
  signToken,
  standStill,
  SUPABASE_URL,
  type HeldSession,
  type Kind,
} from "./helpers.ts";

standStill();

const saved = { ...process.env };
beforeEach(() => {
  process.env.SUPABASE_URL = SUPABASE_URL;
  process.env.SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
  process.env.AUTH_COOKIE_DOMAIN = ".moilolon.com";
});
afterEach(() => {
  process.env = { ...saved };
});

const HOST = "moilolon.com";
const DOMAIN = "; Domain=.moilolon.com";
const now = () => Math.floor(Date.now() / 1000);

// A session is valid at Supabase from when it is made here, and short once renewed.
async function supabaseWithSessions(t: TestContext) {
  const supabase = await sessionsAtSupabase();
  t.mock.method(globalThis, "fetch", supabase.fetch);
  const held: HeldSession[] = [];
  async function session(id: string, kind: Kind, size = 0) {
    const one = await supabase.issue(id, kind, { size, after: {} });
    supabase.start([...held, one]);
    held.push(one);
    return one;
  }
  return { ...supabase, session };
}

type Supabase = Awaited<ReturnType<typeof supabaseWithSessions>>;
const lines = (session: HeldSession, domain = "") => session.cookies.map(({ name, value }) => `${name}=${value}; Path=/${domain}`);

// What the browser got, in order, and so sends in that order.
const starts: [string, (supabase: Supabase) => Promise<string[]>][] = [
  ["only the cookie of the domain", async ({ session }) => lines(await session("a", "live"), DOMAIN)],
  ["only the one of the host alone", async ({ session }) => lines(await session("a", "live"))],
  ["both, of the same session", async ({ session }) => {
    const one = await session("a", "live");
    return [...lines(one), ...lines(one, DOMAIN)];
  }],
  ["both, the first dead and the second live", async ({ session }) =>
    [...lines(await session("a", "dead")), ...lines(await session("b", "live"), DOMAIN)]],
  ["both, the first live and the second dead", async ({ session }) =>
    [...lines(await session("a", "live")), ...lines(await session("b", "dead"), DOMAIN)]],
  ["both live", async ({ session }) => [...lines(await session("a", "live")), ...lines(await session("b", "live"), DOMAIN)]],
  ["both to be renewed", async ({ session }) =>
    [...lines(await session("a", "expired")), ...lines(await session("b", "expired"), DOMAIN)]],
  ["chunks of the domain", async ({ session }) => lines(await session("a", "live", 6000), DOMAIN)],
  ["chunks of the host alone, to be renewed into one cookie", async ({ session }) => lines(await session("a", "expired", 6000))],
  ["chunks of both, the first dead and the second live", async ({ session }) =>
    [...lines(await session("a", "dead", 6000)), ...lines(await session("b", "live", 6000), DOMAIN)]],
  ["chunks of both, mixed up, one longer than the other", async ({ session }) => {
    const [a, b] = [lines(await session("a", "live", 3000)), lines(await session("b", "live", 6000), DOMAIN)];
    return [...a.slice(0, 1), ...b, ...a.slice(1)];
  }],
  ["one cookie of the host alone and chunks of the domain", async ({ session }) =>
    [...lines(await session("a", "live")), ...lines(await session("b", "live", 6000), DOMAIN)]],
  // No name comes twice, and what `proxy.ts` does with the one it reads removes the cookies of the
  // other.
  ["one cookie to be renewed and chunks", async ({ session }) =>
    [...lines(await session("a", "expired")), ...lines(await session("b", "live", 6000), DOMAIN)]],
  ["one dead cookie and chunks", async ({ session }) =>
    [...lines(await session("a", "dead")), ...lines(await session("b", "live", 6000), DOMAIN)]],
  ["one cookie that is no session and chunks", async ({ session }) =>
    [`${COOKIE_NAME}={}; Path=/`, ...lines(await session("a", "live", 6000), DOMAIN)]],
];

const url = `https://${HOST}/logout`;
for (const [route, proxy] of [["a route alone", false], ["a route after proxy.ts", true]] as const) {
  describe(`a sign-out in ${route} leaves no cookie and no session`, () => {
    for (const [name, start] of starts) {
      for (const scope of ["global", "local"] as const) {
        it(`from ${name} (${scope})`, async (t) => {
          const supabase = await supabaseWithSessions(t);
          const jar = browserJar(HOST);
          jar.receive(await start(supabase));
          const live = [...supabase.valid.keys()].sort();
          let request = new NextRequest(url, { headers: { cookie: jar.header() } });
          if (proxy) {
            const answer = await updateSession(request);
            jar.receive(answer.headers.getSetCookie());
            request = forwarded(url, answer);
          }
          const response = NextResponse.json(null);
          const { error } = await createRouteClient(request, response).auth.signOut({ scope });
          jar.receive(response.headers.getSetCookie());
          assert.deepEqual(jar.names(), []);
          assert.deepEqual([...supabase.revoked].sort(), live);
          assert.equal(error, null);
        });
      }
    }
  });
}

describe("a sign-out", () => {
  const visit = (cookie: string) => new NextRequest(url, { headers: { cookie } });

  it("removes both cookies of a name that was already on the response", async (t) => {
    const supabase = await supabaseWithSessions(t);
    const jar = browserJar(HOST);
    jar.receive(lines(await supabase.session("a", "expired")));
    const request = visit(jar.header());
    const response = NextResponse.json(null);
    // Another client of the route renews the session, onto the response.
    await createRouteClient(request, response).auth.getSession();
    assert.ok(response.cookies.get(COOKIE_NAME)?.value);
    await createRouteClient(request, response).auth.signOut();
    const removals = response.headers.getSetCookie().filter((line) => nameOf(line) === COOKIE_NAME);
    assert.deepEqual(removals.map((line) => /Domain=/i.test(line)).sort(), [false, true]);
    jar.receive(removals);
    assert.deepEqual(jar.names(), []);
    assert.deepEqual(supabase.revoked, ["a"]);
  });

  it("asks once for what two cookies hold twice, and for each when one is the other renewed", async (t) => {
    const supabase = await supabaseWithSessions(t);
    const [before, after] = [await supabase.session("a", "expired"), await supabase.session("a", "live")];
    // The renewal of what it was gets its answer once the session is over, if it ever is.
    t.mock.method(globalThis, "fetch", async (...args: Parameters<typeof fetch>) => {
      for (let i = 0; i < 1000 && String(args[0]).includes("/token") && supabase.valid.size > 0; i++) {
        await new Promise((resolve) => setImmediate(resolve));
      }
      return supabase.fetch(...args);
    });
    for (const [first, renewals] of [[after, 0], [before, 1]] as const) {
      supabase.start([after]);
      const cookies = [...first.cookies, ...after.cookies].map(({ name, value }) => `${name}=${value}`);
      const { error } = await createRouteClient(visit(cookies.join("; ")), NextResponse.json(null)).auth.signOut();
      const count = (path: string) => supabase.calls.filter(({ url }) => url.includes(path)).length;
      assert.deepEqual([count("/token"), count("/logout"), error, supabase.revoked], [renewals, 1, null, ["a"]]);
    }
  });

  for (const [what, others] of [["one session", 0], ["two", 1]] as const) {
    it(`says nothing failed when Supabase is busy for what a renewed session was before (${what}, in chunks)`, async (t) => {
      const supabase = await supabaseWithSessions(t);
      const sessions = [await supabase.issue("b", "live", { size: 6000 }), await supabase.issue("a", "expired", { size: 6000 })].slice(1 - others);
      supabase.start(sessions);
      const request = visit(sessions.flatMap(({ cookies }) => cookies).map(({ name, value }) => `${name}=${value}`).join("; "));
      const response = NextResponse.json(null);
      await createRouteClient(request, response).auth.getSession();
      t.mock.method(globalThis, "fetch", async (...args: Parameters<typeof fetch>) =>
        String(args[0]).includes("/token") ? json(429, {}) : supabase.fetch(...args));
      const { error } = await createRouteClient(request, response).auth.signOut();
      assert.deepEqual([...supabase.valid], []);
      assert.equal(error, null);
    });
  }

  for (const [what, expiresAt] of [["later", now() + 3600], ["missing", undefined]] as const) {
    it(`revokes a session to be renewed when the expires_at of its cookie is ${what}`, async (t) => {
      const supabase = await supabaseWithSessions(t);
      const { cookies, token } = await supabase.session("a", "expired");
      const { refresh_token } = JSON.parse(Buffer.from(cookies[0]?.value.slice(7) ?? "", "base64url").toString());
      const { name, value } = sessionCookie(token, { refresh_token, expires_at: expiresAt });
      const { error } = await createRouteClient(visit(`${name}=${value}`), NextResponse.json(null)).auth.signOut();
      assert.deepEqual([error, supabase.revoked], [null, ["a"]]);
    });
  }

  it("says so when Supabase is busy for the only session", async (t) => {
    const supabase = await supabaseWithSessions(t);
    const { cookies } = await supabase.session("a", "expired");
    t.mock.method(globalThis, "fetch", async () => json(429, {}));
    const { error } = await createRouteClient(visit(cookies.map(({ name, value }) => `${name}=${value}`).join("; ")), NextResponse.json(null)).auth.signOut();
    assert.equal(error?.status, 429);
  });

  it("says so when the renewal is refused for the publishable key, not for the session", async (t) => {
    const supabase = await supabaseWithSessions(t);
    const { cookies } = await supabase.session("a", "expired");
    t.mock.method(globalThis, "fetch", async () => json(401, { message: "Invalid API key" }));
    const { error } = await createRouteClient(visit(cookies.map(({ name, value }) => `${name}=${value}`).join("; ")), NextResponse.json(null)).auth.signOut();
    assert.equal(error?.status, 401);
  });

  it("with scope others keeps the cookies, and revokes none of the two", async (t) => {
    const supabase = await supabaseWithSessions(t);
    const both = [...(await supabase.session("a", "live")).cookies, ...(await supabase.session("b", "live")).cookies];
    const response = NextResponse.json(null);
    await createRouteClient(visit(both.map(({ name, value }) => `${name}=${value}`).join("; ")), response).auth.signOut({ scope: "others" });
    // Besides the keys, to know that Supabase signed the one it reads.
    const calls = supabase.calls.filter(({ url }) => !url.endsWith("/jwks.json"));
    assert.deepEqual(calls.map(({ url }) => url.split("/v1/")[1]), ["logout?scope=others"]);
    assert.deepEqual(response.headers.getSetCookie(), []);
  });

  it("says so when Supabase did not revoke one of them, and removes the cookies", async (t) => {
    const key = await makeKey();
    const [a, b] = [await signToken(key, { session_id: "a", sub: "a" }), await signToken(key, { session_id: "b", sub: "b" })];
    const supabase = fakeSupabase({ logout: (token) => (token === a ? json(500, {}) : new Response(null, { status: 204 })) });
    t.mock.method(globalThis, "fetch", supabase.fetch);
    const jar = browserJar(HOST);
    jar.receive([`${COOKIE_NAME}=${sessionCookie(a).value}; Path=/`, `${COOKIE_NAME}=${sessionCookie(b).value}; Path=/${DOMAIN}`]);
    const response = NextResponse.json(null);
    const { error } = await createRouteClient(visit(jar.header()), response).auth.signOut();
    assert.equal(error?.status, 500);
    jar.receive(response.headers.getSetCookie());
    assert.deepEqual(jar.names(), []);
  });

  it("renews an expired session to revoke it, when proxy.ts could not renew the one it read", async (t) => {
    const supabase = await supabaseWithSessions(t);
    const both = [...(await supabase.session("a", "expired")).cookies, ...(await supabase.session("b", "live")).cookies];
    const cookie = both.map(({ name, value }) => `${name}=${value}`).join("; ");
    const request = new NextRequest(url, { headers: { cookie, [SKIP_RENEWAL_HEADER]: "1" } });
    await createRouteClient(request, NextResponse.json(null)).auth.signOut({ scope: "local" });
    assert.deepEqual([...supabase.revoked].sort(), ["a", "b"]);
  });

  it("asks for no renewal of the others either, while their token is good, when one hung in proxy.ts", async (t) => {
    const supabase = await supabaseWithSessions(t);
    // With less than 90 seconds left, supabase-js wants to renew them.
    const sessions = await Promise.all(["a", "b"].map((id) => supabase.issue(id, "live", { life: 60 })));
    supabase.start(sessions);
    const cookie = sessions.flatMap(({ cookies }) => cookies).map(({ name, value }) => `${name}=${value}`).join("; ");
    const request = new NextRequest(url, { headers: { cookie, [SKIP_RENEWAL_HEADER]: "1" } });
    const { error } = await createRouteClient(request, NextResponse.json(null)).auth.signOut({ scope: "local" });
    assert.equal(error, null);
    assert.deepEqual([...supabase.revoked].sort(), ["a", "b"]);
    assert.deepEqual(supabase.calls.map(({ url }) => new URL(url).pathname), ["/auth/v1/logout", "/auth/v1/logout"]);
  });

  it("waits for the other sessions, removes the cookies and says so when supabase-js throws", async (t) => {
    const supabase = await supabaseWithSessions(t);
    const jar = browserJar(HOST);
    jar.receive([...lines(await supabase.session("a", "live")), ...lines(await supabase.session("b", "live"), DOMAIN)]);
    t.mock.method(globalThis, "fetch", async (...args: Parameters<typeof fetch>) => {
      await settled();
      return supabase.fetch(...args);
    });
    const response = NextResponse.json(null);
    const client = createRouteClient(visit(jar.header()), response);
    // Only the client of the site throws: those of the other sessions are made in the sign-out.
    client.auth.admin.signOut = () => {
      throw new TypeError("thrown by supabase-js");
    };
    const { error } = await client.auth.signOut({ scope: "local" });
    assert.match(error?.message ?? "", /thrown by supabase-js/);
    assert.deepEqual(supabase.revoked, ["a"]);
    jar.receive(response.headers.getSetCookie());
    assert.deepEqual(jar.names(), []);
  });

  it("returns what supabase-js throws for every session, as for a scope it does not know", async (t) => {
    const supabase = await supabaseWithSessions(t);
    const jar = browserJar(HOST);
    jar.receive([...lines(await supabase.session("a", "live")), ...lines(await supabase.session("b", "live"), DOMAIN)]);
    const response = NextResponse.json(null);
    const { error } = await createRouteClient(visit(jar.header()), response).auth.signOut({ scope: "everywhere" as "local" });
    assert.match(error?.message ?? "", /scope/);
    jar.receive(response.headers.getSetCookie());
    assert.deepEqual(jar.names(), []);
  });

  // A chunk may end inside a group of base64, so a mix may have at the cut a character that neither
  // token had: here `_` and `P` make a backslash, which with the `n` after it is a line break.
  for (const [who, last] of [["another session", "b"], ["the session the client reads", "a"]] as const) {
    it(`says nothing failed when a mix of chunks, as ${who}, has a token that cannot be sent`, async (t) => {
      const exp = now() + 3600;
      const payload = (id: string) => Buffer.from(JSON.stringify({ exp, session_id: id })).toString("base64url");
      const revoked: string[] = [];
      const chunksOf = (id: string, letter: string) => {
        const token = `x.${payload(id)}.${"s".repeat(40)}${letter}n${"s".repeat(40)}`;
        // The JSON is padded so that the letter is the first of a group of three, where the first
        // chunk ends: at its character 3,180, of which seven are `base64-`.
        const cut = 3180 - 7;
        const json = `{"access_token":"${token}","refresh_token":"${id}","expires_at":${exp},"user":{"id":"u"}}`;
        const at = json.indexOf(`${letter}n`);
        const padded = " ".repeat(((cut - 1) / 4) * 3 - at) + json;
        const value = Buffer.from(padded).toString("base64url");
        return { token, head: `base64-${value.slice(0, cut)}`, tail: value.slice(cut) };
      };
      const [a, b] = [chunksOf("a", "_"), chunksOf("b", "P")];
      const supabase = fakeSupabase({
        // A mix that can be sent has the refresh token of one of them, which gives that one again.
        token: ({ body }) => json(200, { access_token: (body as { refresh_token: string }).refresh_token === "a" ? a.token : b.token, refresh_token: "next", expires_in: 3600, user: { id: "u" } }),
        logout: (token) => {
          if (token !== a.token && token !== b.token) return json(403, { code: "bad_jwt", message: "invalid JWT" });
          revoked.push(token === a.token ? "a" : "b");
          return new Response(null, { status: 204 });
        },
      });
      t.mock.method(globalThis, "fetch", supabase.fetch);
      const heads = last === "a" ? [b.head, a.head] : [a.head, b.head];
      const tails = last === "a" ? [a.tail, b.tail] : [b.tail, a.tail];
      const cookie = [...heads.map((v) => `${COOKIE_NAME}.0=${v}`), ...tails.map((v) => `${COOKIE_NAME}.1=${v}`)].join("; ");
      const { error } = await createRouteClient(visit(cookie), NextResponse.json(null)).auth.signOut();
      assert.deepEqual(revoked.sort(), ["a", "b"]);
      assert.equal(error, null);
    });
  }

  it("writes nothing when there is no session cookie", async (t) => {
    await supabaseWithSessions(t);
    const response = NextResponse.json(null);
    assert.equal((await createRouteClient(visit("theme=dark"), response).auth.signOut()).error, null);
    assert.deepEqual(response.headers.getSetCookie(), []);
    assert.equal(response.headers.get("cache-control"), null);
  });

  it("takes for a session only what has the two tokens, as text", () => {
    const read = (session: unknown) => storedSessions([[{ name: COOKIE_NAME, value: JSON.stringify(session) }]], SUPABASE_URL).length;
    assert.equal(read({ access_token: "a.b.c", refresh_token: "r" }), 1);
    for (const wrong of [null, {}, { access_token: "a.b.c" }, { access_token: ["a.b.c"], refresh_token: "r" }, { access_token: "a.b.c", refresh_token: 1 }]) {
      assert.equal(read(wrong), 0);
    }
  });

  it("tries a bounded part of each list, whatever the header, and goes on to the next one", async (t) => {
    // Eight whole chunks of each of five names: 37,448 ways to put them together, none a session.
    const junk = Array.from({ length: 40 }, (_, i) => ({ name: `${COOKIE_NAME}.${i % 5}`, value: `${i}`.padStart(3180, "x") }));
    const real = cookiesOf(await signToken(await makeKey(), { session_id: "a" }), { user: { text: "a".repeat(5000) } });
    assert.equal(real.length, 3);
    const parse = t.mock.method(JSON, "parse");
    assert.deepEqual(storedSessions([junk], SUPABASE_URL), []);
    const calls = parse.mock.callCount();
    assert.ok(calls > 200 && calls <= 4_000_000 / 3180, `${calls} attempts`);
    assert.deepEqual(storedSessions([junk, junk, real], SUPABASE_URL).map(({ id }) => id), ["a"]);
  });

  // A forged token may have anything as its claims: what does not read back as it was written may
  // not make a sign-out ask again and again.
  for (const exp of ["[]", "{}", "1e999", '"soon"', "null", "true", "-1"]) {
    it(`ends, and revokes the real session, when a forged token has ${exp} as its expiry`, async (t) => {
      const supabase = await supabaseWithSessions(t);
      const real = await supabase.session("a", "live");
      let calls = 0;
      t.mock.method(globalThis, "fetch", async (...args: Parameters<typeof fetch>) => {
        // Never answered: the test fails by its error, not by running for ever.
        if (++calls > 10) return new Promise<Response>(() => {});
        return supabase.fetch(...args);
      });
      const payload = Buffer.from(`{"exp":${exp},"session_id":["a"],"sub":{}}`).toString("base64url");
      for (const expires_at of [now() + 3600, JSON.parse(exp)]) {
        supabase.start([real]);
        calls = 0;
        const forged = sessionCookie(`forged.${payload}.x`, { expires_at });
        const cookie = [...real.cookies, forged].map(({ name, value }) => `${name}=${value}`).join("; ");
        const { error } = await createRouteClient(visit(cookie), NextResponse.json(null)).auth.signOut();
        assert.equal(error, null);
        assert.deepEqual(supabase.revoked, ["a"]);
        assert.ok(calls <= 4, `${calls} calls`); // The forged one is also asked for by its refresh token.
      }
    });
  }

  it("does not count the empty cookies proxy.ts forwards for those it removed", async () => {
    const key = await makeKey();
    const all = await Promise.all(["a", "b"].map(async (id) =>
      cookiesOf(await signToken(key, { session_id: id }), { refresh_token: id, user: { text: id.repeat(11_000) } })));
    assert.deepEqual(all.map((chunks) => chunks.length), [5, 5]);
    const empty = all[0]?.map(({ name }) => ({ name, value: "" })) ?? [];
    assert.deepEqual(storedSessions([[...all.flat(), ...empty]], SUPABASE_URL).map(({ id }) => id), ["a", "b"]);
  });

  it("counts a chunk that comes many times once", async () => {
    // All of them: 2,000 of the first are more characters than are tried.
    const [start, end, ...rest] = cookiesOf(await signToken(await makeKey()), { user: { text: "a".repeat(3000) } });
    assert.ok(start && end && rest.length === 0);
    assert.equal(storedSessions([[...Array.from({ length: 2000 }, () => start), end]], SUPABASE_URL).length, 1);
  });

  it("asks Supabase a bounded number of times, whatever the header", async (t) => {
    const supabase = await supabaseWithSessions(t);
    const payload = Buffer.from(JSON.stringify({ exp: now() + 3600 })).toString("base64url");
    const value = (i: number) => sessionCookie(`forged.${payload}.${i}`, { refresh_token: `r${i}` }).value;
    const cookie = Array.from({ length: 200 }, (_, i) => `${COOKIE_NAME}=${value(i)}`).join("; ");
    t.mock.method(globalThis, "fetch", async () => (supabase.calls.push({ method: "POST", url: "" }), json(403, {})));
    await createRouteClient(visit(cookie), NextResponse.json(null)).auth.signOut();
    assert.equal(supabase.calls.length, 9);
  });
});

describe("updateSession, when the browser sends two sessions and Supabase refuses the one it reads", () => {
  for (const size of [0, 3000]) {
    it(`the page goes on with the other one if it is of the same person (${size ? "chunks" : "one cookie"})`, async (t) => {
      const supabase = await supabaseWithSessions(t);
      const both = [...(await supabase.session("a", "live", size)).cookies, ...(await supabase.session("b", "dead", size)).cookies];
      const cookie = both.map(({ name, value }) => `${name}=${value}`).join("; ");
      const request = forwarded(url, await updateSession(new NextRequest(url, { headers: { cookie } })));
      const { data } = await createRouteClient(request, NextResponse.json(null)).auth.getClaims();
      assert.equal(data?.claims.session_id, "a");
    });

    it(`the page has no session if it is of somebody else (${size ? "chunks" : "one cookie"})`, async (t) => {
      const supabase = await supabaseWithSessions(t);
      const sessions = [await supabase.issue("a", "live", { size, user: "somebody else" }), await supabase.issue("b", "dead", { size })];
      supabase.start(sessions);
      const both = sessions.flatMap(({ cookies }) => cookies);
      const cookie = both.map(({ name, value }) => `${name}=${value}`).join("; ");
      const request = forwarded(url, await updateSession(new NextRequest(url, { headers: { cookie } })));
      // What `cookies()` and the clients read: the last of each name.
      for (const { name } of both) assert.equal(request.cookies.get(name)?.value, "", name);
      const { data } = await createRouteClient(request, NextResponse.json(null)).auth.getSession();
      assert.equal(data.session, null);
    });
  }
});
