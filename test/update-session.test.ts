import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it } from "node:test";
import { NextRequest } from "next/server.js";
import { NEXT_HEADER, updateSession } from "../src/next.ts";
import { COOKIE_NAME, decodeCookie, fakeSupabase, json, makeKey, sessionCookie, signToken, standStill, SUPABASE_URL } from "./helpers.ts";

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

const expiredAt = () => Math.floor(Date.now() / 1000) - 60;

async function expiredRequest(path = "/messages", headers: Record<string, string> = {}) {
  const key = await makeKey();
  const cookie = sessionCookie(await signToken(key, { user_role: "owner", exp: expiredAt() }), { expires_at: expiredAt() });
  const request = new NextRequest(`https://dashboard.moilolon.com${path}`, {
    headers: { cookie: `${cookie.name}=${cookie.value}`, ...headers },
  });
  return { key, cookie, request };
}

const setCookies = (response: Response) => response.headers.getSetCookie();

describe("the cookies updateSession forwards after a renewal", () => {
  // Another cookie that comes twice is not of a session: the last stays, as it was encoded.
  const others = "theme=light; theme=a%3Bb";
  const cases: [string, "session" | "junk" | undefined][] = [
    ["the renewed one, when it was the only session", undefined],
    ["the renewed one, when the other cookie of its name held no session", "junk"],
    ["the renewed one, and the other one in a cookie of its own, when it sent two", "session"],
  ];
  for (const [what, first] of cases) {
    it(what, async () => {
      const key = await makeKey();
      const exp = expiredAt();
      const read = sessionCookie(await signToken(key, { exp, session_id: "read" }), { of_domain: true }).value;
      const token = await signToken(key, { session_id: "other" });
      const other = first === "session" ? sessionCookie(token).value : first;
      const access_token = await signToken(key, { session_id: "read" });
      const supabase = fakeSupabase({
        keys: [key],
        token: () => json(200, { ...decodeCookie(sessionCookie(access_token).value), refresh_token: "refresh-token-2" }),
      });
      const cookie = [others, ...(other ? [`${COOKIE_NAME}=${other}`] : []), `${COOKIE_NAME}=${read}`].join("; ");
      const request = new NextRequest("https://dashboard.moilolon.com/messages", { headers: { cookie } });
      const response = await updateSession(request, { fetch: supabase.fetch });
      const pairs = response.headers.get("x-middleware-request-cookie")?.split("; ") ?? [];
      const values = pairs.filter((pair) => pair.startsWith(`${COOKIE_NAME}=`)).map((pair) => pair.slice(COOKIE_NAME.length + 1));
      assert.deepEqual(values.map((value) => decodeCookie(value).refresh_token), ["refresh-token-2"]);
      const kept = pairs.filter((pair) => pair.startsWith(`${COOKIE_NAME}-kept-`)).map((pair) => pair.split("=")[1]);
      const pairOf = (value: string) => [decodeCookie(value).access_token, decodeCookie(value).refresh_token].join(".");
      const both = first === "session" ? [pairOf(other ?? ""), `${access_token}.refresh-token-2`] : [];
      assert.deepEqual(kept, both);
      // The browser gets the one it would lose, and what a visit to another host may write over.
      const set = setCookies(response).filter((line) => line.startsWith(`${COOKIE_NAME}-kept-`));
      assert.deepEqual(set.map((line) => line.split(/[=;]/)[1]), both);
      assert.deepEqual(pairs.filter((pair) => pair.startsWith("theme=")), ["theme=a%3Bb"]);
    });
  }
});

describe("updateSession", () => {
  it("renews an expired token: the cookie on the response, the same one on the request, and the cache headers", async () => {
    const { key, request } = await expiredRequest();
    const fresh = await signToken(key, { user_role: "owner" });
    const supabase = fakeSupabase({
      keys: [key],
      token: () =>
        json(200, {
          access_token: fresh,
          refresh_token: "refresh-token-2",
          token_type: "bearer",
          expires_in: 3600,
          expires_at: Math.floor(Date.now() / 1000) + 3600,
          user: { id: "11111111-1111-4111-8111-111111111111" },
        }),
    });
    const response = await updateSession(request, { fetch: supabase.fetch });

    const header = setCookies(response).find((line) => line.startsWith(`${COOKIE_NAME}=`));
    assert.ok(header, "the response sets the session cookie");
    assert.match(header, /HttpOnly/i);
    assert.match(header, /Secure/i);
    assert.match(header, /SameSite=lax/i);
    assert.match(header, /Domain=\.moilolon\.com/i);
    assert.match(response.headers.get("cache-control") ?? "", /no-store/);

    // The page of this same request reads the renewed cookie, not the expired one.
    const forwarded = response.headers.get("x-middleware-request-cookie") ?? "";
    assert.ok(forwarded.includes(COOKIE_NAME), "the request carries the renewed cookie");
    const value = decodeURIComponent(forwarded.split(`${COOKIE_NAME}=`)[1] ?? "").split(";")[0] ?? "";
    assert.equal(decodeCookie(value).refresh_token, "refresh-token-2");
  });

  it("a 429 on the refresh sets no cookie at all: the session stays as it was", async () => {
    const { key, request } = await expiredRequest();
    const supabase = fakeSupabase({ keys: [key], token: () => json(429, { code: "over_request_rate_limit", message: "slow down" }) });
    const response = await updateSession(request, { fetch: supabase.fetch });
    assert.deepEqual(setCookies(response), []);
    assert.equal(response.headers.get("x-middleware-request-cookie")?.includes("refresh") ?? false, false);
  });

  it("a network error on the refresh sets no cookie either", async () => {
    const { key, request } = await expiredRequest();
    const supabase = fakeSupabase({
      keys: [key],
      token: () => {
        throw new TypeError("fetch failed");
      },
    });
    const response = await updateSession(request, { fetch: supabase.fetch });
    assert.deepEqual(setCookies(response), []);
  });

  it("a cookie that names a real kid with another alg is no session, not an error", async () => {
    const key = await makeKey();
    // Not expired: the key is only imported once the expiry has passed its check.
    const [, payload, signature] = (await signToken(key, { user_role: "owner" })).split(".");
    const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT", kid: key.kid })).toString("base64url");
    const unknown = Buffer.from(JSON.stringify({ alg: "XX999", typ: "JWT", kid: key.kid })).toString("base64url");
    for (const h of [header, unknown]) {
      const crafted = sessionCookie(`${h}.${payload}.${signature}`);
      const request = new NextRequest("https://dashboard.moilolon.com/messages", { headers: { cookie: `${crafted.name}=${crafted.value}` } });
      const supabase = fakeSupabase({ keys: [key] });
      const response = await updateSession(request, { fetch: supabase.fetch });
      assert.equal(response.status, 200);
      assert.deepEqual(setCookies(response), []);
    }
  });

  it("an invalid token clears the cookie on the response", async () => {
    const { key, request } = await expiredRequest();
    const supabase = fakeSupabase({ keys: [key], token: () => json(400, { code: "refresh_token_not_found", message: "Invalid Refresh Token" }) });
    const response = await updateSession(request, { fetch: supabase.fetch });
    const header = setCookies(response).find((line) => line.startsWith(`${COOKIE_NAME}=`));
    assert.ok(header);
    assert.match(header, /Max-Age=0|Expires=Thu, 01 Jan 1970/i);
  });

  it("tells the page which URL was asked for, whatever the visitor sent in that header", async () => {
    const { request } = await expiredRequest("/messages?id=3", { [NEXT_HEADER]: "https://evil.com/" });
    const supabase = fakeSupabase({ token: () => json(429, {}) });
    const response = await updateSession(request, { fetch: supabase.fetch });
    assert.equal(response.headers.get(`x-middleware-request-${NEXT_HEADER}`), "https://dashboard.moilolon.com/messages?id=3");
  });

  it("does nothing for a file", async () => {
    const { request } = await expiredRequest("/nav.js");
    const supabase = fakeSupabase();
    const response = await updateSession(request, { fetch: supabase.fetch });
    assert.deepEqual(supabase.calls, []);
    assert.deepEqual(setCookies(response), []);
  });
});
