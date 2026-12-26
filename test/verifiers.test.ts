import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { NextRequest, NextResponse } from "next/server.js";
import { AUTH_TIMEOUT_MS, createSessionClient } from "../src/client.ts";
import { clearVerifiers, updateSession } from "../src/next.ts";
import { COOKIE_NAME, fakeSupabase, hang, json, makeKey, memoryStore, nameOf, sessionCookie, signToken, standStill, SUPABASE_URL, testConfig, timed } from "./helpers.ts";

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

    it("updateSession removes them all when Supabase rejects an expired session", async () => {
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
      if (domain) assert.deepEqual(hostOnly.map(nameOf).sort(), [COOKIE_NAME, ...verifiers].sort());
      const rest = lines.filter((line) => !hostOnly.includes(line));
      assert.deepEqual(rest.map(nameOf).sort(), [COOKIE_NAME, ...verifiers].sort());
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
