import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { NextRequest, NextResponse } from "next/server.js";
import { createSessionClient } from "../src/client.ts";
import { clearVerifiers } from "../src/next.ts";
import { COOKIE_NAME, fakeSupabase, makeKey, memoryStore, sessionCookie, signToken, SUPABASE_URL, testConfig } from "./helpers.ts";

const VERIFIERS = [
  `${COOKIE_NAME}-code-verifier`,
  `${COOKIE_NAME}-code-verifier.0`,
  `${COOKIE_NAME}-flow-0123456789abcdef-code-verifier`,
  `${COOKIE_NAME}-flows-code-verifier`,
];
// The last two are another project's, as on `localhost`, where ports share cookies.
const OTHER = ["sb-otherref-auth-token-code-verifier", `${COOKIE_NAME.replace("-auth", "x-auth")}-code-verifier`];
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
      assert.deepEqual(lines.map((line) => line.split("=")[0]).sort(), [...VERIFIERS].sort());
      for (const line of lines) {
        assert.match(line, /Max-Age=0|Expires=Thu, 01 Jan 1970/i);
        assert.match(line, /Path=\/(;|$)/i);
        assert.match(line, /HttpOnly/i);
        assert.match(line, /Secure/i);
        assert.match(line, /SameSite=lax/i);
        if (domain) assert.match(line, /Domain=\.moilolon\.com/i);
        else assert.doesNotMatch(line, /Domain=/i);
      }
    });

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
