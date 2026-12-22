// A sign-out whose route renews the token first: the renewed session may need other cookie names
// than the request brought (one cookie, or chunks), and none may be left behind.
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it, type TestContext } from "node:test";
import { NextRequest, NextResponse } from "next/server.js";
import { createRouteClient } from "../src/next.ts";
import { COOKIE_NAME, fakeSupabase, json, makeKey, sessionCookie, signToken, SUPABASE_URL } from "./helpers.ts";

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
const nameOf = (line: string) => line.slice(0, line.indexOf("="));

// Signs out with an expired session of `before` characters that is renewed into one of `after`,
// and a sign-out call that answers 500. Returns what the browser is told and what it had.
async function signOut(t: TestContext, before: number, after: number, scope: "global" | "local" | "others") {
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
  assert.deepEqual(supabase.calls.map(({ url }) => new URL(url).pathname), ["/auth/v1/token", "/auth/v1/logout"]);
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
          // One line per cookie, all removals, and none of a cookie that is not this session's.
          assert.deepEqual(lines.map(nameOf).sort(), [COOKIE_NAME, ...chunks]);
          for (const line of lines) {
            assert.match(line, /^[^=]+=;.*Max-Age=0/i);
            assert.match(line, /Path=\/(;|$)/i);
            if (domain) assert.match(line, /Domain=\.moilolon\.com/i);
            else assert.doesNotMatch(line, /Domain=/i);
          }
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
