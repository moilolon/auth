// A sign-out whose route renews the token first: the renewed session may need other cookie names
// than the request brought (one cookie, or chunks), and none may be left behind.
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it, type TestContext } from "node:test";
import {
  appendMutableCookies,
  MutableRequestCookiesAdapter,
} from "next/dist/server/web/spec-extension/adapters/request-cookies.js";
import { NextRequest, NextResponse } from "next/server.js";
import { createSessionClient } from "../src/client.ts";
import { clearVerifiers, createRouteClient, updateSession } from "../src/next.ts";
import {
  browserJar,
  COOKIE_NAME,
  cookiesOf,
  decodeCookie,
  fakeSupabase,
  forgetKeys,
  giveKeys,
  json,
  makeKey,
  memoryStore,
  nameOf,
  sessionCookie,
  settled,
  signToken,
  standStill,
  SUPABASE_URL,
  testConfig,
  type TestKey,
} from "./helpers.ts";

standStill();

const saved = { ...process.env };
beforeEach(() => {
  process.env.SUPABASE_URL = SUPABASE_URL;
  process.env.SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
  delete process.env.AUTH_COOKIE_DOMAIN;
});
afterEach(() => {
  process.env = { ...saved };
});

const CHUNK = 3180; // @supabase/ssr's
const OTHER = ["sb-otherref-auth-token", `${COOKIE_NAME}-of-mine`, "moilolon-next"];
const user = (size: number) => ({ id: "11111111-1111-4111-8111-111111111111", user_metadata: { text: "x".repeat(size) } });

// Signs out with an expired session of `before` characters that is renewed into one of `after`,
// and a sign-out call that answers 500. Returns what the browser is told and what it had. The process has no
// signing keys, and the sign-out asks for none.
async function signOut(t: TestContext, before: number, after: number, scope: "global" | "local" | "others") {
  await forgetKeys();
  const key = await makeKey();
  const exp = Math.floor(Date.now() / 1000) - 60;
  const { value } = sessionCookie(await signToken(key, { exp }), { expires_at: exp, user: user(before) });
  const brought = value.length <= CHUNK
    ? [`${COOKIE_NAME}=${value}`]
    : (value.match(new RegExp(`.{1,${CHUNK}}`, "g")) ?? []).map((chunk, i) => `${COOKIE_NAME}.${i}=${chunk}`);
  const session = {
    access_token: await signToken(key),
    refresh_token: "refresh-token-2",
    token_type: "bearer",
    expires_in: 3600,
    expires_at: exp + 3660,
    user: user(after),
  };
  const supabase = fakeSupabase({ token: () => json(200, session), logout: () => json(500, {}) });
  t.mock.method(globalThis, "fetch", supabase.fetch);
  const cookie = [...brought, ...OTHER.map((name) => `${name}=x`)].join("; ");
  const response = NextResponse.json(null);
  const request = new NextRequest("https://moilolon.com/logout", { headers: { cookie } });
  assert.ok((await createRouteClient(request, response).auth.signOut({ scope })).error);
  // A sign-out that fails after its renewal is asked for once more. Not with `others`, whose tokens the cookie keeps.
  const again = scope === "others" ? [] : ["/auth/v1/logout"];
  assert.deepEqual(supabase.calls.map(({ url }) => new URL(url).pathname), ["/auth/v1/token", "/auth/v1/logout", ...again]);
  return { lines: response.headers.getSetCookie(), brought: brought.map(nameOf) };
}

const chunks = [`${COOKIE_NAME}.0`, `${COOKIE_NAME}.1`];
const sizes: [string, number, number, string[], string[]][] = [
  ["grows from one cookie to chunks", 0, CHUNK, [COOKIE_NAME], chunks],
  ["shrinks from chunks to one cookie", CHUNK, 0, chunks, [COOKIE_NAME]],
];

describe("a sign-out Supabase answers with a 500, after renewing the token", () => {
  for (const [name, before, after, had, has] of sizes) {
    for (const domain of [".moilolon.com", undefined]) {
      for (const scope of ["global", "local"] as const) {
        it(`leaves no session cookie when it ${name} (${scope}, ${domain ?? "no domain"})`, async (t) => {
          if (domain) process.env.AUTH_COOKIE_DOMAIN = domain;
          const { lines, brought } = await signOut(t, before, after, scope);
          assert.deepEqual(brought, had);
          // All removals, and none of a cookie that is not this session's.
          for (const line of lines) {
            assert.match(line, /^[^=]+=;.*Expires=Thu, 01 Jan 1970.*Max-Age=0/i);
            assert.match(line, /Path=\/(;|$)/i);
          }
          const withDomain = lines.filter((line) => /Domain=\.moilolon\.com/i.test(line));
          const hostOnly = lines.filter((line) => !/Domain=/i.test(line));
          assert.equal(withDomain.length + hostOnly.length, lines.length);
          assert.deepEqual((domain ? withDomain : hostOnly).map(nameOf).sort(), [COOKIE_NAME, ...chunks]);
          // The browser may have any of them as the host's own, from before the domain was set.
          if (domain) assert.deepEqual(hostOnly.map(nameOf).sort(), [COOKIE_NAME, ...chunks]);
        });
      }
    }

    it(`keeps the renewed session with scope others when it ${name}`, async (t) => {
      const { lines } = await signOut(t, before, after, "others");
      const kept = lines.filter((line) => !/^[^=]+=;/.test(line)).map(nameOf);
      assert.deepEqual(kept.sort(), has);
    });
  }
});

// What a browser on `host` keeps after applying the lines in order: cookies by name and domain.
function browser(host: string, lines: string[]) {
  const jar = browserJar(host);
  jar.receive(lines);
  return jar.names();
}

// Next.js writes every line again for each cookie, so with hundreds of chunks repeating the
// removals takes seconds. The session is over: supabase-js removes no other.
describe("the removals of a session with many chunks", () => {
  const refused = () => json(400, { code: "refresh_token_not_found" });
  const expired = async () => signToken(await makeKey(), { exp: Math.floor(Date.now() / 1000) - 60 });
  for (const call of ["getSession", "signOut"] as const) {
    it(`are written once by ${call}`, async () => {
      const config = testConfig({ AUTH_COOKIE_DOMAIN: ".moilolon.com" });
      const chunks = cookiesOf(await expired(), { expires_at: 1, user: { text: "a".repeat(120_000) } });
      assert.ok(chunks.length > 50);
      const { store, writes } = memoryStore(chunks);
      const { client } = createSessionClient(config, store, { fetch: fakeSupabase({ token: refused }).fetch });
      await client.auth[call]();
      await settled(); // What the client reads by itself.
      const lines = writes.map(({ name, options }) => `${name};${options.domain ?? ""}`);
      assert.deepEqual(lines.toSorted(), chunks.flatMap(({ name }) => [`${name} ;`, `${name};.moilolon.com`]).toSorted());
    });
  }

  it("are written for a session that is over after a sign-out of the same client", async () => {
    const accessToken = await expired();
    const { store, writes } = memoryStore([sessionCookie(accessToken, { expires_at: 1 })]);
    let good = false;
    let renewals = 0;
    const token = () => (good ? json(200, { ...decodeCookie(sessionCookie(accessToken).value), refresh_token: `renewed-${++renewals}` }) : refused());
    const { client } = createSessionClient(testConfig(), store, { fetch: fakeSupabase({ token }).fetch });
    // Whether it wrote a session or removed it, however many times.
    const written = () =>
      [...new Set(writes.splice(0).filter(({ name }) => name === COOKIE_NAME).map(({ value }) => value !== ""))];
    await client.auth.signOut();
    assert.deepEqual(written(), [false]);
    good = true;
    const { data } = await client.auth.refreshSession({ refresh_token: "r" });
    assert.deepEqual(written(), [true]);
    good = false;
    // The one of another session, which Supabase refuses: the visitor is who it was.
    await client.auth.refreshSession({ refresh_token: "s" });
    assert.deepEqual(written(), []);
    await client.auth.refreshSession({ refresh_token: data.session!.refresh_token });
    assert.deepEqual(written(), [false]);
  });
});

describe("two clients on one response", () => {
  // As in a real token: the renewed session has the id of the one the request brought.
  const session_id = "22222222-2222-4222-8222-222222222222";
  const renewed = async (size: number) => {
    const exp = Math.floor(Date.now() / 1000) + 3600;
    const session = {
      access_token: await signToken(await makeKey(), { session_id, exp }),
      refresh_token: "refresh-token-2",
      token_type: "bearer",
      expires_in: 3600,
      expires_at: exp,
      user: user(size),
    };
    return () => json(200, session);
  };
  const expired = async (size: number, key?: TestKey) => {
    const exp = Math.floor(Date.now() / 1000) - 60;
    return sessionCookie(await signToken(key ?? (await makeKey()), { exp, session_id }), { expires_at: exp, user: user(size) });
  };

  for (const domain of [".moilolon.com", undefined]) {
    for (const status of [204, 500]) {
      it(`a sign-out answered ${status} removes the chunks the first one wrote (${domain ?? "no domain"})`, async (t) => {
        if (domain) process.env.AUTH_COOKIE_DOMAIN = domain;
        const key = await makeKey();
        await giveKeys(key); // Or the first client asks for them too.
        const { name, value } = await expired(0, key);
        const logout = () => new Response(null, { status });
        const supabase = fakeSupabase({ token: await renewed(CHUNK), logout });
        t.mock.method(globalThis, "fetch", supabase.fetch);
        const request = new NextRequest("https://moilolon.com/logout", { headers: { cookie: `${name}=${value}` } });
        const response = NextResponse.json(null);
        await createRouteClient(request, response).auth.getSession();
        assert.ok(response.cookies.get(`${COOKIE_NAME}.0`)?.value);
        await createRouteClient(request, response).auth.signOut();
        assert.deepEqual(browser("moilolon.com", response.headers.getSetCookie()), []);
        // The second client goes on with the renewed session. What it was before is asked for too:
        // that it is the same one is only what its token says.
        const [renewal, end] = ["/auth/v1/token", "/auth/v1/logout"];
        assert.deepEqual(supabase.calls.map(({ url }) => new URL(url).pathname), [renewal, end, renewal, end, ...(status === 500 ? [end] : [])]);
      });
    }
  }
});

describe("a cookie of the host alone, with AUTH_COOKIE_DOMAIN", () => {
  const verifier = `${COOKIE_NAME}-code-verifier`;
  const valid = async () => sessionCookie(await signToken(await makeKey())).value;
  const visit = (cookie: string) => new NextRequest("https://moilolon.com/logout", { headers: { cookie } });
  function assertBoth(lines: string[], names: string[]) {
    for (const name of names) {
      const domains = lines.filter((line) => nameOf(line) === name).map((line) => /Domain=/i.test(line));
      assert.deepEqual(domains.sort(), [false, true], name);
    }
    assert.deepEqual(browser("moilolon.com", lines), []);
  }

  beforeEach(() => {
    process.env.AUTH_COOKIE_DOMAIN = ".moilolon.com";
  });

  it("a sign-out removes it as well as the one of the domain, and a later write keeps both", async (t) => {
    const supabase = fakeSupabase({ logout: () => new Response(null, { status: 204 }) });
    t.mock.method(globalThis, "fetch", supabase.fetch);
    const response = NextResponse.json(null);
    const cookie = `${COOKIE_NAME}=${await valid()}; ${verifier}=x; ${OTHER.map((name) => `${name}=x`).join("; ")}`;
    await createRouteClient(visit(cookie), response).auth.signOut();
    assert.equal(supabase.calls.length, 1);
    // As home does with its own cookie: `response.cookies` writes every line again.
    response.cookies.set("marker", "", { maxAge: 0 });
    const lines = response.headers.getSetCookie();
    assertBoth(lines, [COOKIE_NAME, verifier]);
    assert.deepEqual([...new Set(lines.map(nameOf))].sort(), [COOKIE_NAME, verifier, "marker"].sort());
  });

  // What the space after the name is for (`hostOnlyName`): without it, one of the two is lost here.
  it("both removals survive the merge Next.js does when the route writes through cookies()", async (t) => {
    const supabase = fakeSupabase({ logout: () => new Response(null, { status: 204 }) });
    t.mock.method(globalThis, "fetch", supabase.fetch);
    const response = NextResponse.json(null);
    const request = visit(`${COOKIE_NAME}=${await valid()}`);
    await createRouteClient(request, response).auth.signOut();
    // Next.js's own code: the `cookies()` of a route, and what it does with it at the end.
    const jar = MutableRequestCookiesAdapter.wrap(request.cookies);
    jar.set("other", "1");
    const merged = new Headers(response.headers);
    assert.equal(appendMutableCookies(merged, jar), true);
    const lines = merged.getSetCookie();
    assert.ok(lines.some((line) => line.startsWith("other=1")));
    const removals = lines.filter((line) => nameOf(line) === COOKIE_NAME);
    assert.equal(removals.length, 2);
    assertBoth(removals, [COOKIE_NAME]);
  });

  it("clearVerifiers removes it too", () => {
    const response = NextResponse.json(null);
    clearVerifiers(visit(`${COOKIE_NAME}=x; ${verifier}=x`), response);
    const lines = response.headers.getSetCookie();
    assert.equal(lines.length, 2);
    assertBoth(lines, [verifier]);
  });

  it("updateSession removes the session of both when Supabase rejects it, and no verifier", async () => {
    const exp = Math.floor(Date.now() / 1000) - 60;
    const { value } = sessionCookie(await signToken(await makeKey(), { exp }), { expires_at: exp });
    const supabase = fakeSupabase({ token: () => json(400, { code: "refresh_token_not_found" }) });
    const response = await updateSession(visit(`${COOKIE_NAME}=${value}; ${verifier}=x`), { fetch: supabase.fetch });
    assertBoth(response.headers.getSetCookie(), [COOKIE_NAME]);
    assert.deepEqual([...new Set(response.headers.getSetCookie().map(nameOf))], [COOKIE_NAME]);
  });

  it("both removals of a renewal Supabase refuses survive that merge, and a session renewed has no past expiry", async (t) => {
    const exp = Math.floor(Date.now() / 1000) - 60;
    const { value } = sessionCookie(await signToken(await makeKey(), { exp }));
    const renewed = decodeCookie(await valid());
    for (const [answer, over] of [[json(400, { code: "refresh_token_not_found" }), true], [json(200, renewed), false]] as const) {
      t.mock.method(globalThis, "fetch", fakeSupabase({ token: () => answer }).fetch);
      const response = NextResponse.json(null);
      const request = visit(`${COOKIE_NAME}=${value}`);
      await createRouteClient(request, response).auth.getSession();
      const jar = MutableRequestCookiesAdapter.wrap(request.cookies);
      jar.set("other", "1");
      const merged = new Headers(response.headers);
      appendMutableCookies(merged, jar);
      const lines = merged.getSetCookie().filter((line) => nameOf(line) === COOKIE_NAME);
      const [removals, written] = [lines.filter((line) => /^[^=]+=;/.test(line)), lines.filter((line) => !/^[^=]+=;/.test(line))];
      for (const line of removals) assert.match(line, /Expires=Thu, 01 Jan 1970/);
      for (const line of written) assert.doesNotMatch(line, /1970/);
      assert.equal(written.length, over ? 0 : 1);
      if (over) assertBoth(lines, [COOKIE_NAME]);
    }
  });

  it("reads the last when the browser sends the two, as `proxy.ts` and `cookies()` do", async (t) => {
    t.mock.method(globalThis, "fetch", fakeSupabase().fetch);
    const [first, second] = [await valid(), await valid()];
    const request = visit(`${COOKIE_NAME}=${first}; ${COOKIE_NAME}=${second}`);
    const { data } = await createRouteClient(request, NextResponse.json(null)).auth.getSession();
    assert.equal(data.session?.access_token, decodeCookie(second).access_token);
  });

  it("a session written after its removal stays", async (t) => {
    const tokens = { ...decodeCookie(await valid()), refresh_token: "refresh-token-3" };
    const supabase = fakeSupabase({ logout: () => new Response(null, { status: 204 }), token: () => json(200, tokens) });
    t.mock.method(globalThis, "fetch", supabase.fetch);
    const response = NextResponse.json(null);
    const request = visit(`${COOKIE_NAME}=${await valid()}`);
    await createRouteClient(request, response).auth.signOut();
    await createRouteClient(request, response).auth.refreshSession({ refresh_token: "refresh-token-2" });
    // Whoever is given a session signs in with it, and every sign-in keeps a copy.
    const [written, copy, ...rest] = browser("moilolon.com", response.headers.getSetCookie());
    assert.equal(written, `${COOKIE_NAME} .moilolon.com`);
    assert.match(copy ?? "", /-kept-\w+ \.moilolon\.com$/);
    assert.deepEqual(rest, []);
  });
});
