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
  fakeSupabase,
  forwarded,
  json,
  makeKey,
  nameOf,
  sessionCookie,
  sessionsAtSupabase,
  signToken,
  SUPABASE_URL,
  type HeldSession,
  type Kind,
} from "./helpers.ts";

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
          const live = [...supabase.valid].sort();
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

  it("calls Supabase once when the two cookies hold one session, as it was and renewed", async (t) => {
    const supabase = await supabaseWithSessions(t);
    const [before, after] = [await supabase.session("a", "expired"), await supabase.session("a", "live")];
    const cookies = [...before.cookies, ...after.cookies].map(({ name, value }) => `${name}=${value}`);
    await createRouteClient(visit(cookies.join("; ")), NextResponse.json(null)).auth.signOut();
    assert.deepEqual(supabase.calls.map(({ url }) => new URL(url).pathname), ["/auth/v1/logout"]);
  });

  for (const [what, others] of [["one session", 0], ["two", 1]] as const) {
    it(`says nothing failed when Supabase is busy for what a renewed session was before (${what}, in chunks)`, async (t) => {
      const supabase = await supabaseWithSessions(t);
      const sessions = [await supabase.issue("b", "live", { size: 6000 }), await supabase.issue("a", "expired", { size: 6000 })].slice(1 - others);
      supabase.start(sessions);
      const request = visit(sessions.flatMap(({ cookies }) => cookies).map(({ name, value }) => `${name}=${value}`).join("; "));
      const response = NextResponse.json(null);
      await createRouteClient(request, response).auth.getSession();
      let renewals = 0;
      t.mock.method(globalThis, "fetch", async (...args: Parameters<typeof fetch>) =>
        String(args[0]).includes("/token") ? (renewals++, json(429, {})) : supabase.fetch(...args));
      const { error } = await createRouteClient(request, response).auth.signOut();
      assert.deepEqual([...supabase.valid], []);
      assert.equal(error, null);
      // The renewed session takes the place of what it was before, which is not asked for.
      assert.equal(renewals, 0);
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
    assert.equal(supabase.calls.length, 1);
    assert.match(supabase.calls[0]?.url ?? "", /logout\?scope=others$/);
    assert.deepEqual(response.headers.getSetCookie(), []);
  });

  it("says so when Supabase did not revoke one of them, and removes the cookies", async (t) => {
    const key = await makeKey();
    const [a, b] = [await signToken(key, { session_id: "a" }), await signToken(key, { session_id: "b" })];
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
    await createRouteClient(request, NextResponse.json(null)).auth.signOut();
    assert.deepEqual([...supabase.revoked].sort(), ["a", "b"]);
  });

  // A chunk may end inside a group of base64, so a mix may have at the cut a character that neither
  // token had: here `_` and `P` make a backslash, which with the `n` after it is a line break.
  for (const [who, last] of [["another session", "b"], ["the session the client reads", "a"]] as const) {
    it(`says nothing failed when a mix of chunks, as ${who}, has a token that cannot be sent`, async (t) => {
      const payload = (id: string) => Buffer.from(JSON.stringify({ session_id: id })).toString("base64url");
      const revoked: string[] = [];
      const chunksOf = (id: string, letter: string) => {
        const token = `x.${payload(id)}.${"s".repeat(40)}${letter}n${"s".repeat(40)}`;
        // The JSON is padded so that the letter is the first of a group of three.
        const json = `{"access_token":"${token}","refresh_token":"${id}","expires_at":${now() + 3600},"user":{"id":"u"}}`;
        const at = json.indexOf(`${letter}n`);
        const padded = " ".repeat((3 - (at % 3)) % 3) + json;
        const value = Buffer.from(padded).toString("base64url");
        const cut = (padded.indexOf(`${letter}n`) / 3) * 4 + 1;
        return { token, head: `base64-${value.slice(0, cut)}`, tail: value.slice(cut) };
      };
      const [a, b] = [chunksOf("a", "_"), chunksOf("b", "P")];
      const supabase = fakeSupabase({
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

  it("tries a bounded number of chunks, whatever the header", (t) => {
    // Eight values of each of five chunks: 37,448 ways to put them together, and none is a session.
    const cookies = Array.from({ length: 40 }, (_, i) => ({ name: `${COOKIE_NAME}.${i % 5}`, value: `x${i}` }));
    const parse = t.mock.method(JSON, "parse");
    assert.deepEqual(storedSessions([cookies], SUPABASE_URL), []);
    assert.equal(parse.mock.callCount(), 128);
  });

  it("asks Supabase a bounded number of times, whatever the header", async (t) => {
    const supabase = await supabaseWithSessions(t);
    const value = (i: number) => sessionCookie(`not.a.token-${i}`, { refresh_token: `r${i}` }).value;
    const cookie = Array.from({ length: 200 }, (_, i) => `${COOKIE_NAME}=${value(i)}`).join("; ");
    // Not tokens: the fake would not read them.
    t.mock.method(globalThis, "fetch", async () => (supabase.calls.push({ method: "POST", url: "" }), json(403, {})));
    await createRouteClient(visit(cookie), NextResponse.json(null)).auth.signOut();
    assert.equal(supabase.calls.length, 9);
  });
});

describe("updateSession, when the browser sends two sessions and Supabase refuses the one it reads", () => {
  for (const size of [0, 3000]) {
    it(`leaves the page without a session, not with the other one (${size ? "chunks" : "one cookie"})`, async (t) => {
      const supabase = await supabaseWithSessions(t);
      const both = [...(await supabase.session("a", "live", size)).cookies, ...(await supabase.session("b", "dead", size)).cookies];
      const cookie = both.map(({ name, value }) => `${name}=${value}`).join("; ");
      const request = forwarded(url, await updateSession(new NextRequest(url, { headers: { cookie } })));
      // What `cookies()` and the clients read: the last of each name.
      for (const { name } of both) assert.equal(request.cookies.get(name)?.value, "", name);
      const { data } = await createRouteClient(request, NextResponse.json(null)).auth.getSession();
      assert.equal(data.session, null);
    });
  }
});
