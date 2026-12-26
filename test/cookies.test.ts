import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createSessionClient } from "../src/client.ts";
import { readConfig } from "../src/config.ts";
import { cookieOptions } from "../src/cookies.ts";
import { COOKIE_NAME, decodeCookie, fakeSupabase, json, makeKey, memoryStore, signToken, standStill, testConfig } from "./helpers.ts";

standStill();

describe("cookieOptions", () => {
  it("without AUTH_COOKIE_DOMAIN: the host's own, no domain", () => {
    const options = cookieOptions(testConfig());
    assert.equal("domain" in options, false);
    assert.equal(options.httpOnly, true);
    assert.equal(options.secure, true);
    assert.equal(options.sameSite, "lax");
    assert.equal(options.path, "/");
  });

  it("with AUTH_COOKIE_DOMAIN: that domain", () => {
    const options = cookieOptions(testConfig({ AUTH_COOKIE_DOMAIN: ".moilolon.com" }));
    assert.equal(options.domain, ".moilolon.com");
    assert.equal(options.httpOnly, true);
    assert.equal(options.secure, true);
    assert.equal(options.sameSite, "lax");
  });

  it("is not secure in `next dev` on the site's own host, so http://localhost works", () => {
    assert.equal(cookieOptions(readConfig({ ...base(), NODE_ENV: "development" })).secure, false);
  });

  it("stays secure in `next dev` when a domain is set, and in production or preview", () => {
    assert.equal(cookieOptions(readConfig({ ...base(), NODE_ENV: "development", AUTH_COOKIE_DOMAIN: ".moilolon.com" })).secure, true);
    assert.equal(cookieOptions(readConfig({ ...base(), NODE_ENV: "production" })).secure, true);
  });

  it("ignores an empty AUTH_COOKIE_DOMAIN", () => {
    assert.equal("domain" in cookieOptions(testConfig({ AUTH_COOKIE_DOMAIN: "  " })), false);
  });
});

function base() {
  return { SUPABASE_URL: "https://abcdefgh.supabase.co", SUPABASE_PUBLISHABLE_KEY: "k" };
}

describe("the session cookie as the client writes it", () => {
  async function signIn(extraEnv: Record<string, string>, provider = false) {
    const key = await makeKey();
    const accessToken = await signToken(key, { user_role: "owner" });
    const supabase = fakeSupabase({
      keys: [key],
      token: () =>
        json(200, {
          access_token: accessToken,
          refresh_token: "r1",
          token_type: "bearer",
          expires_in: 3600,
          expires_at: Math.floor(Date.now() / 1000) + 3600,
          user: { id: "11111111-1111-4111-8111-111111111111", aud: "authenticated" },
          ...(provider ? { provider_token: "gho_SECRET_GITHUB_TOKEN", provider_refresh_token: "ghr_SECRET" } : {}),
        }),
    });
    const recorded = memoryStore();
    const { client } = createSessionClient(testConfig(extraEnv), recorded.store, { fetch: supabase.fetch });
    const { error } = await client.auth.signInWithPassword({ email: "a@example.com", password: "x" });
    assert.equal(error, null);
    return recorded;
  }

  it("is httpOnly, secure and sameSite=lax, on the host's own when there is no domain", async () => {
    const { writes } = await signIn({});
    const cookie = writes.find((write) => write.name === COOKIE_NAME);
    assert.ok(cookie, "the session cookie was written");
    assert.equal(cookie.options.httpOnly, true);
    assert.equal(cookie.options.secure, true);
    assert.equal(cookie.options.sameSite, "lax");
    assert.equal(cookie.options.path, "/");
    assert.equal("domain" in cookie.options, false);
  });

  it("is set on AUTH_COOKIE_DOMAIN when it is set", async () => {
    const { writes } = await signIn({ AUTH_COOKIE_DOMAIN: ".moilolon.com" });
    const cookie = writes.find((write) => write.name === COOKIE_NAME);
    assert.ok(cookie);
    assert.equal(cookie.options.domain, ".moilolon.com");
    assert.equal(cookie.options.httpOnly, true);
  });

  it("comes with the cache headers @supabase/ssr asks for", async () => {
    const { headers } = await signIn({});
    assert.match(headers[0]?.["Cache-Control"] ?? "", /no-store/);
  });

  it("never stores the GitHub provider token", async () => {
    const { writes } = await signIn({}, true);
    const all = writes.map((write) => write.value).join("");
    const session = decodeCookie(writes.find((write) => write.name === COOKIE_NAME)!.value);
    assert.equal("provider_token" in session, false);
    assert.equal("provider_refresh_token" in session, false);
    assert.equal(Buffer.from(all.replaceAll("base64-", ""), "base64url").toString().includes("SECRET"), false);
    assert.ok(typeof session.access_token === "string");
  });
});
