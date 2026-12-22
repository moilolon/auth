// A sign-out from a browser that follows the rules of cookies, whatever it holds: no session cookie
// is left, and no session it held stays valid at Supabase.
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it, type TestContext } from "node:test";
import { NextRequest, NextResponse } from "next/server.js";
import { createRouteClient, updateSession } from "../src/next.ts";
import { browserJar, COOKIE_NAME, fakeSupabase, json, makeKey, nameOf, sessionCookie, signToken, SUPABASE_URL } from "./helpers.ts";

const saved = { ...process.env };
beforeEach(() => {
  process.env.SUPABASE_URL = SUPABASE_URL;
  process.env.SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
  process.env.AUTH_COOKIE_DOMAIN = ".moilolon.com";
});
afterEach(() => {
  process.env = { ...saved };
});

const CHUNK = 3180; // @supabase/ssr's
const HOST = "moilolon.com";
const DOMAIN = "; Domain=.moilolon.com";
const now = () => Math.floor(Date.now() / 1000);

type Kind = "live" | "expired" | "dead";
interface Session {
  id: string;
  kind: Kind;
  /** The cookies that hold it: one, or chunks. */
  cookies: { name: string; value: string }[];
}

// A Supabase that knows its sessions: `live` and `expired` ones are valid there (the second needs a
// renewal), a `dead` one is not. Each refresh token is good once.
async function supabaseWithSessions(t: TestContext) {
  const key = await makeKey();
  const valid = new Set<string>();
  const refreshTokens = new Map<string, string>();
  let count = 0;
  const idOf = (token: string) => JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()).session_id;
  const tokens = async (id: string, exp: number, size = 0) => {
    const refresh_token = `refresh-${++count}`;
    refreshTokens.set(refresh_token, id);
    const user = { id: "11111111-1111-4111-8111-111111111111", user_metadata: { text: id.padEnd(size, id) } };
    const access_token = await signToken(key, { session_id: id, exp, count });
    return { access_token, refresh_token, token_type: "bearer", expires_in: 3600, expires_at: exp, user };
  };
  const revoked: string[] = [];
  const supabase = fakeSupabase({
    keys: [key],
    token: async ({ body }) => {
      const { refresh_token } = body as { refresh_token: string };
      const id = refreshTokens.get(refresh_token);
      refreshTokens.delete(refresh_token);
      if (!id || !valid.has(id)) return json(400, { code: "refresh_token_not_found", message: "Not found" });
      return json(200, await tokens(id, now() + 3600));
    },
    logout: (token) => {
      const id = idOf(token);
      if (!valid.delete(id)) return json(403, { code: "session_not_found", message: "Not found" });
      revoked.push(id);
      return new Response(null, { status: 204 });
    },
  });
  t.mock.method(globalThis, "fetch", supabase.fetch);
  async function session(id: string, kind: Kind, size = 0): Promise<Session> {
    if (kind !== "dead") valid.add(id);
    const { access_token, ...rest } = await tokens(id, kind === "live" ? now() + 3600 : now() - 60, size);
    const { value } = sessionCookie(access_token, rest);
    const chunks = value.match(new RegExp(`.{1,${CHUNK}}`, "g")) ?? [];
    const cookies = chunks.length === 1 ? [{ name: COOKIE_NAME, value }] : chunks.map((chunk, i) => ({ name: `${COOKIE_NAME}.${i}`, value: chunk }));
    return { id, kind, cookies };
  }
  return { session, valid, revoked, calls: supabase.calls };
}

type Supabase = Awaited<ReturnType<typeof supabaseWithSessions>>;
const lines = (session: Session, domain = "") => session.cookies.map(({ name, value }) => `${name}=${value}; Path=/${domain}`);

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
];

// The request the route gets once `proxy.ts` has run, as Next.js builds it.
function forwarded(url: string, response: NextResponse): NextRequest {
  const headers = new Headers();
  for (const name of (response.headers.get("x-middleware-override-headers") ?? "").split(",")) {
    headers.set(name, response.headers.get(`x-middleware-request-${name}`) ?? "");
  }
  return new NextRequest(url, { headers });
}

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

  it("asks Supabase a bounded number of times, whatever the header", async (t) => {
    const supabase = await supabaseWithSessions(t);
    const value = (i: number) => sessionCookie(`token-${i}`, { refresh_token: `r${i}` }).value;
    const cookie = Array.from({ length: 200 }, (_, i) => `${COOKIE_NAME}=${value(i)}`).join("; ");
    // Not tokens: the fake would not read them.
    t.mock.method(globalThis, "fetch", async () => (supabase.calls.push({ method: "POST", url: "" }), json(403, {})));
    await createRouteClient(visit(cookie), NextResponse.json(null)).auth.signOut();
    assert.equal(supabase.calls.length, 9);
  });
});
