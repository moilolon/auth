import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { NextRequest, NextResponse } from "next/server.js";
import { AUTH_TIMEOUT_MS, createSessionClient } from "../src/client.ts";
import { signedOutCookieName } from "../src/cookies.ts";
import { clearVerifiers, createRouteClient, updateSession } from "../src/next.ts";
import { keptCookiesOf } from "../src/stored-session.ts";
import { browserJar, COOKIE_NAME, cookiesOf, fakeSupabase, forwarded, hang, json, makeKey, memoryStore, nameOf, sessionCookie, signToken, standStill, SUPABASE_URL, testConfig, timed } from "./helpers.ts";

standStill();

const VERIFIERS = [
  `${COOKIE_NAME}-code-verifier`,
  `${COOKIE_NAME}-code-verifier.0`,
  `${COOKIE_NAME}-flow-0123456789abcdef-code-verifier`,
  `${COOKIE_NAME}-flows-code-verifier`,
];
// Another project's, as on `localhost`, where ports share cookies.
const OTHER = ["sb-otherref-auth-token", "sb-otherref-auth-token.0", "sb-otherref-auth-token-code-verifier", `${COOKIE_NAME.replace("-auth", "x-auth")}-code-verifier`];
const KEPT = [COOKIE_NAME, `${COOKIE_NAME}.0`, "moilolon-next", ...OTHER];

const saved = { ...process.env };
beforeEach(() => {
  process.env.SUPABASE_URL = SUPABASE_URL;
  process.env.SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
  delete process.env.AUTH_COOKIE_DOMAIN;
});
afterEach(() => {
  process.env = { ...saved };
});

const request = () =>
  new NextRequest("https://moilolon.com/auth/callback", {
    headers: { cookie: [...VERIFIERS, ...KEPT].map((name) => `${name}=x`).join("; ") },
  });

for (const domain of [".moilolon.com", undefined]) {
  describe(`verifier cookies, ${domain ? `domain ${domain}` : "no cookie domain"}`, () => {
    it("clearVerifiers removes every verifier and nothing else", () => {
      if (domain) process.env.AUTH_COOKIE_DOMAIN = domain;
      const response = NextResponse.next();
      clearVerifiers(request(), response);
      const lines = response.headers.getSetCookie();
      // With a domain, one more removal for the cookie of the host alone.
      const hostOnly = domain ? lines.filter((line) => !/Domain=/i.test(line)) : [];
      if (domain) assert.deepEqual(hostOnly.map(nameOf).sort(), [...VERIFIERS].sort());
      const rest = lines.filter((line) => !hostOnly.includes(line));
      assert.deepEqual(rest.map(nameOf).sort(), [...VERIFIERS].sort());
      for (const line of rest) {
        assert.match(line, /Max-Age=0|Expires=Thu, 01 Jan 1970/i);
        assert.match(line, /Path=\/(;|$)/i);
        assert.match(line, /HttpOnly/i);
        assert.match(line, /Secure/i);
        assert.match(line, /SameSite=lax/i);
        if (domain) assert.match(line, /Domain=\.moilolon\.com/i);
        else assert.doesNotMatch(line, /Domain=/i);
      }
    });

    it("updateSession removes the session Supabase rejects, and no verifier", async () => {
      if (domain) process.env.AUTH_COOKIE_DOMAIN = domain;
      const encoded = (value: unknown) => `base64-${Buffer.from(JSON.stringify(value)).toString("base64url")}`;
      const flows = ["0123456789abcdef", "fedcba9876543210"];
      const index = `${COOKIE_NAME}-flows-code-verifier`;
      const verifiers = [index, `${COOKIE_NAME}-code-verifier`, ...flows.map((id) => `${COOKIE_NAME}-flow-${id}-code-verifier`)];
      const exp = Math.floor(Date.now() / 1000) - 60;
      const session = sessionCookie(await signToken(await makeKey(), { exp }), { expires_at: exp });
      const cookie = [
        `${COOKIE_NAME}=${session.value}`,
        ...verifiers.map((name) => `${name}=${encoded(name === index ? flows : "verifier")}`),
        ...OTHER.map((name) => `${name}=x`),
        "moilolon-next=x",
      ].join("; ");
      const rejected = fakeSupabase({ token: () => json(400, { code: "refresh_token_not_found" }) });
      const visit = new NextRequest("https://moilolon.com/logout", { headers: { cookie } });
      const response = await updateSession(visit, { fetch: rejected.fetch });
      const lines = response.headers.getSetCookie();
      const hostOnly = domain ? lines.filter((line) => !/Domain=/i.test(line)) : [];
      if (domain) assert.deepEqual(hostOnly.map(nameOf), [COOKIE_NAME]);
      const rest = lines.filter((line) => !hostOnly.includes(line));
      assert.deepEqual(rest.map(nameOf), [COOKIE_NAME]);
      for (const line of rest) {
        assert.match(line, /^[^=]+=;.*Max-Age=0/i);
        assert.match(line, /HttpOnly/i);
        assert.match(line, /Secure/i);
        if (domain) assert.match(line, /Domain=\.moilolon\.com/i);
        else assert.doesNotMatch(line, /Domain=/i);
      }
      assert.match(response.headers.get("cache-control") ?? "", /no-store/);

      // A renewal that got no verdict (a 429, no answer) leaves the session cookie alone.
      for (const token of [() => json(429, {}), hang]) {
        const again = new NextRequest("https://moilolon.com/logout", { headers: { cookie } });
        const { value: kept } = await timed(() => updateSession(again, { fetch: fakeSupabase({ token }).fetch }));
        assert.deepEqual(kept.headers.getSetCookie(), []);
      }
    });

    for (const scope of ["global", "local"] as const) {
      it(`a sign-out Supabase never answers (${scope}) ends, and removes the session and the verifiers`, async () => {
        const key = await makeKey();
        const session = sessionCookie(await signToken(key));
        const recorded = memoryStore([session, ...[...VERIFIERS, ...OTHER].map((name) => ({ name, value: "x" }))]);
        const supabase = fakeSupabase({ keys: [key], logout: hang });
        const config = testConfig(domain ? { AUTH_COOKIE_DOMAIN: domain } : {});
        const { client } = createSessionClient(config, recorded.store, { fetch: supabase.fetch });
        const { value, took } = await timed(() => client.auth.signOut({ scope }));
        assert.ok(value.error);
        assert.equal(took, AUTH_TIMEOUT_MS);
        assert.equal(supabase.calls.filter(({ url }) => url.includes("/logout")).length, 1);
        for (const name of [COOKIE_NAME, ...VERIFIERS]) {
          const last = recorded.writes.filter((write) => write.name === name).at(-1);
          assert.equal(last?.value, "", name);
          assert.equal(last?.options.maxAge, 0, name);
          assert.equal(last?.options.domain, domain, name);
        }
        for (const name of OTHER) assert.ok(!recorded.writes.some((write) => write.name === name), name);
      });
    }

    it("a sign-out removes them too, and with scope others it does not", async () => {
      for (const scope of ["global", "others"] as const) {
        const key = await makeKey();
        const session = sessionCookie(await signToken(key));
        const recorded = memoryStore([session, ...[...VERIFIERS, ...OTHER].map((name) => ({ name, value: "x" }))]);
        const supabase = fakeSupabase({ keys: [key], logout: () => new Response(null, { status: 204 }) });
        const config = testConfig(domain ? { AUTH_COOKIE_DOMAIN: domain } : {});
        await createSessionClient(config, recorded.store, { fetch: supabase.fetch }).client.auth.signOut({ scope });
        for (const name of OTHER) assert.ok(!recorded.writes.some((write) => write.name === name), name);
        // supabase-js itself may drop the current verifier; the others are only ours to remove.
        for (const name of VERIFIERS.slice(1)) {
          const last = recorded.writes.filter((write) => write.name === name).at(-1);
          if (scope === "others") assert.equal(last, undefined, name);
          else {
            assert.equal(last?.value, "", name);
            assert.equal(last?.options.maxAge, 0, name);
            assert.equal(last?.options.domain, domain, name);
          }
        }
      }
    });
  });
}

// A visitor starts a sign-in, which leaves its verifier in the browser, and on the way back `proxy.ts` finds that a
// session the browser still has is over. The callback after it has to be able to exchange the code.
const HOST = "moilolon.com";
const CALLBACK = `https://${HOST}/auth/callback?code=x`;
const FLOWS = ["0123456789abcdef", "fedcba9876543210"] as const;
const encoded = (value: unknown) => `base64-${Buffer.from(JSON.stringify(value)).toString("base64url")}`;
const halves = (name: string, value: string) => [
  { name: `${name}.0`, value: value.slice(0, 20) },
  { name: `${name}.1`, value: value.slice(20) },
];
// The current one and the one of the second flow in chunks, the one of the first whole, and their index.
const PENDING = [
  { name: `${COOKIE_NAME}-flow-${FLOWS[0]}-code-verifier`, value: encoded("verifier-of-the-first") },
  ...halves(`${COOKIE_NAME}-flow-${FLOWS[1]}-code-verifier`, encoded("verifier-of-the-second")),
  { name: `${COOKIE_NAME}-flows-code-verifier`, value: encoded(FLOWS) },
  ...halves(`${COOKIE_NAME}-code-verifier`, encoded("verifier-of-the-second")),
];

const verifiersIn = (jar: ReturnType<typeof browserJar>) =>
  jar.header().split("; ").filter((pair) => pair.includes("code-verifier")).sort();

for (const domain of [".moilolon.com", undefined]) {
  describe(`a sign-in under way when a visit ends a session, ${domain ? `domain ${domain}` : "no cookie domain"}`, () => {
    const set = (cookies: { name: string; value: string }[]) =>
      cookies.map(({ name, value }) => `${name}=${value}; Path=/${domain ? `; Domain=${domain}` : ""}`);

    async function browserWith(way: "named" | "run out" | "a copy") {
      if (domain) process.env.AUTH_COOKIE_DOMAIN = domain;
      const key = await makeKey();
      const now = Math.floor(Date.now() / 1000);
      const token = (exp: number, iat = now - 60) => signToken(key, { session_id: "old", exp, iat });
      const signedOut = { name: signedOutCookieName(SUPABASE_URL), value: "old" };
      let cookies: { name: string; value: string }[];
      if (way === "named") cookies = [sessionCookie(await token(now + 3600)), signedOut];
      else if (way === "run out") cookies = [sessionCookie(await token(now - 60))];
      else {
        const newest = { accessToken: await token(now + 3600, now - 30), refreshToken: "refresh-token-2", id: "old", user: "11111111-1111-4111-8111-111111111111" };
        cookies = [sessionCookie(await token(now - 60, now - 3600)), ...await keptCookiesOf(newest, SUPABASE_URL), signedOut];
      }
      const renewed = await signToken(key, { session_id: "new" });
      const exchanged: unknown[] = [];
      const supabase = fakeSupabase({
        keys: [key],
        user: () => json(403, { code: "session_not_found", message: "Not found" }),
        token: ({ grant, body }) => {
          if (grant !== "pkce") return json(400, { code: "refresh_token_not_found", message: "Not found" });
          exchanged.push((body as { code_verifier: string }).code_verifier);
          return json(200, JSON.parse(Buffer.from(sessionCookie(renewed).value.slice(7), "base64url").toString()));
        },
      });
      const jar = browserJar(HOST);
      jar.receive(set(cookies));
      return { jar, supabase, exchanged };
    }

    async function visit(jar: ReturnType<typeof browserJar>, fetch: typeof globalThis.fetch) {
      const response = await updateSession(new NextRequest(CALLBACK, { headers: { cookie: jar.header() } }), { fetch });
      jar.receive(response.headers.getSetCookie());
      return response;
    }

    for (const way of ["named", "run out", "a copy"] as const) {
      for (const [flowId, verifier] of [[FLOWS[0], "verifier-of-the-first"], [FLOWS[1], "verifier-of-the-second"], [undefined, "verifier-of-the-second"]] as const) {
        it(`ends signed in: the session is over (${way}), flow ${flowId ?? "not named"}`, async (t) => {
          const { jar, supabase, exchanged } = await browserWith(way);
          jar.receive(set(PENDING));
          const pending = verifiersIn(jar);
          t.mock.method(globalThis, "fetch", supabase.fetch);
          const response = await visit(jar, supabase.fetch);
          assert.ok(!jar.header().split("; ").some((pair) => pair.startsWith(`${COOKIE_NAME}=`) || pair.startsWith(`${COOKIE_NAME}-kept-`)), jar.header());
          assert.deepEqual(verifiersIn(jar), pending);
          assert.ok(!response.headers.getSetCookie().some((line) => nameOf(line).includes("code-verifier")));

          const callback = NextResponse.json(null);
          const client = createRouteClient(forwarded(CALLBACK, response), callback);
          const { error } = await client.auth.exchangeCodeForSession("x", flowId ? { flowId } : undefined);
          assert.equal(error, null);
          assert.deepEqual(exchanged, [verifier]);
          jar.receive(callback.headers.getSetCookie());
          const after = createRouteClient(new NextRequest(CALLBACK, { headers: { cookie: jar.header() } }), NextResponse.json(null));
          assert.equal((await after.auth.getClaims()).data?.claims.session_id, "new");
          // The client that exchanged the code still removes the verifier it used.
          assert.ok(!jar.header().includes(`${COOKIE_NAME}${flowId ? `-flow-${flowId}` : ""}-code-verifier`));

          clearVerifiers(new Request(CALLBACK, { headers: { cookie: jar.header() } }), callback);
          jar.receive(callback.headers.getSetCookie());
          assert.deepEqual(verifiersIn(jar), []);
        });
      }

      it(`a visit with no verifier writes the same, byte for byte, as one with them (${way})`, async () => {
        const without = await browserWith(way);
        const request = without.jar.header();
        const first = await updateSession(new NextRequest(CALLBACK, { headers: { cookie: request } }), { fetch: without.supabase.fetch });
        const verifiers = PENDING.map(({ name, value }) => `${name}=${value}`).join("; ");
        const second = await updateSession(new NextRequest(CALLBACK, { headers: { cookie: `${request}; ${verifiers}` } }), { fetch: without.supabase.fetch });
        assert.ok(first.headers.getSetCookie().length > 0);
        assert.deepEqual(second.headers.getSetCookie(), first.headers.getSetCookie());
        for (const name of ["cache-control", "expires", "pragma"]) {
          assert.ok(first.headers.get(name), name);
          assert.equal(second.headers.get(name), first.headers.get(name), name);
        }
      });

      for (const scope of ["global", "local"] as const) {
        it(`a sign-out (${scope}) from a session that is over (${way}) still removes them`, async () => {
          const { jar, supabase } = await browserWith(way);
          jar.receive(set(PENDING));
          const response = NextResponse.json(null);
          const request = new NextRequest(CALLBACK, { headers: { cookie: jar.header() } });
          const { client } = createSessionClient(testConfig(domain ? { AUTH_COOKIE_DOMAIN: domain } : {}), {
            getAll: () => request.cookies.getAll(),
            setAll: (list) => void list.forEach(({ name, value, options }) => response.cookies.set(name, value, options)),
          }, { fetch: supabase.fetch });
          await client.auth.signOut({ scope });
          jar.receive(response.headers.getSetCookie());
          assert.deepEqual(verifiersIn(jar), []);
        });
      }
    }

    it("a sixth sign-in still evicts the oldest verifier", async () => {
      if (domain) process.env.AUTH_COOKIE_DOMAIN = domain;
      const flows = ["aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb", "cccccccccccccccc", "dddddddddddddddd", "eeeeeeeeeeeeeeee"];
      const slot = (id: string) => `${COOKIE_NAME}-flow-${id}-code-verifier`;
      const jar = browserJar(HOST);
      jar.receive(set([...flows.map((id) => ({ name: slot(id), value: encoded("v") })), { name: `${COOKIE_NAME}-flows-code-verifier`, value: encoded(flows) }]));
      const response = NextResponse.json(null);
      await createRouteClient(new NextRequest(CALLBACK, { headers: { cookie: jar.header() } }), response)
        .auth.signInWithOAuth({ provider: "github", options: { skipBrowserRedirect: true } });
      jar.receive(response.headers.getSetCookie());
      assert.ok(!jar.header().includes(slot(flows[0]!)));
      assert.ok(jar.header().includes(slot(flows[1]!)));
    });
  });
}
