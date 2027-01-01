import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createSessionClient } from "../src/client.ts";
import { readConfig } from "../src/config.ts";
import { NextResponse } from "next/server.js";
import { cookieOptions, sharedCookieOptions, sharedCookieRemovals } from "../src/cookies.ts";
import { removeCookie } from "../src/next.ts";
import { browserJar, COOKIE_NAME, decodeCookie, fakeSupabase, json, makeKey, memoryStore, signToken, standStill, testConfig } from "./helpers.ts";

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

// What home wrote by itself for its marker and its `next` cookie (`cookieScope`, `removal`, `removeHostOnly`,
// `removeCookie` in its `src/lib/auth.ts`), line by line as its own tests had them.
describe("a cookie of the site's own, shared as the session is", () => {
  const MAX_AGE = 400 * 24 * 60 * 60;
  const withEnv = <T>(env: Record<string, string>, run: () => T): T => {
    const saved = { ...process.env };
    delete process.env.AUTH_COOKIE_DOMAIN;
    delete process.env.NODE_ENV;
    Object.assign(process.env, env);
    try {
      return run();
    } finally {
      process.env = saved;
    }
  };
  const SCOPED = { AUTH_COOKIE_DOMAIN: ".moilolon.com" };
  const lines = (response: Response) => response.headers.getSetCookie();
  // The date a written cookie expires on changes with the clock.
  const undated = (all: string[]) => all.map((line) => (line.includes("Max-Age=0") ? line : line.replace(/Expires=[^;]+; /, "")));
  const removal = (name: string, domain: string, { path = "/", httpOnly = false } = {}) =>
    `${name}=; Path=${path}; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; ${domain}Secure; ${httpOnly ? "HttpOnly; " : ""}SameSite=lax`;

  it("has the options of the session cookie, but httpOnly, which the site says", () => {
    assert.deepEqual(sharedCookieOptions(testConfig()), { path: "/", secure: true, sameSite: "lax", maxAge: MAX_AGE });
    assert.deepEqual(sharedCookieOptions(testConfig(SCOPED)), { domain: ".moilolon.com", path: "/", secure: true, sameSite: "lax", maxAge: MAX_AGE });
    for (const env of [{}, SCOPED, { NODE_ENV: "development" }, { NODE_ENV: "development", ...SCOPED }]) {
      const { httpOnly, ...rest } = cookieOptions(readConfig({ ...base(), ...env }));
      assert.equal(httpOnly, true);
      assert.deepEqual(sharedCookieOptions(readConfig({ ...base(), ...env })), rest);
    }
  });

  it("reads AUTH_COOKIE_DOMAIN and NODE_ENV by itself, and needs nothing of Supabase", () => {
    const own = { SUPABASE_URL: "", SUPABASE_PUBLISHABLE_KEY: "" };
    withEnv(own, () => assert.deepEqual(sharedCookieOptions(), { path: "/", secure: true, sameSite: "lax", maxAge: MAX_AGE }));
    withEnv({ ...own, ...SCOPED }, () => assert.equal(sharedCookieOptions().domain, ".moilolon.com"));
    withEnv({ ...own, AUTH_COOKIE_DOMAIN: "  " }, () => assert.equal("domain" in sharedCookieOptions(), false));
    // Plain `http://localhost` in `next dev`, and only there.
    withEnv({ ...own, NODE_ENV: "development" }, () => assert.equal(sharedCookieOptions().secure, false));
    withEnv({ ...own, NODE_ENV: "development", ...SCOPED }, () => assert.equal(sharedCookieOptions().secure, true));
    withEnv({ ...own, NODE_ENV: "production" }, () => assert.equal(sharedCookieOptions().secure, true));
  });

  it("is written as home wrote its marker and its next", () => {
    for (const [env, domain] of [[SCOPED, "Domain=.moilolon.com; "], [{}, ""]] as const) {
      withEnv(env, () => {
        const response = NextResponse.json(null);
        response.cookies.set("moilolon-session", "mark", sharedCookieOptions());
        response.cookies.set("moilolon-next", "/x", { ...sharedCookieOptions(), httpOnly: true, path: "/auth", maxAge: 600 });
        assert.deepEqual(undated(lines(response)), [
          `moilolon-session=mark; Path=/; Max-Age=${MAX_AGE}; ${domain}Secure; SameSite=lax`,
          `moilolon-next=%2Fx; Path=/auth; Max-Age=600; ${domain}Secure; HttpOnly; SameSite=lax`,
        ]);
      });
    }
  });

  it("is removed with one line without AUTH_COOKIE_DOMAIN: the only cookie there is", () => {
    withEnv({}, () => {
      const response = NextResponse.json(null);
      removeCookie(response, "moilolon-session");
      removeCookie(response, "moilolon-next", { path: "/auth", httpOnly: true });
      assert.deepEqual(lines(response), [removal("moilolon-session", ""), removal("moilolon-next", "", { path: "/auth", httpOnly: true })]);
    });
  });

  it("is removed with two lines with AUTH_COOKIE_DOMAIN: of the host alone, then of the domain", () => {
    withEnv(SCOPED, () => {
      const response = NextResponse.json(null);
      removeCookie(response, "moilolon-session", { path: "/" });
      removeCookie(response, "moilolon-next", { path: "/auth", httpOnly: true });
      // The one of the host alone has a space after its name, as those of the session: a browser trims it.
      assert.deepEqual(lines(response), [
        removal("moilolon-session ", ""),
        removal("moilolon-session", "Domain=.moilolon.com; "),
        removal("moilolon-next ", "", { path: "/auth", httpOnly: true }),
        removal("moilolon-next", "Domain=.moilolon.com; ", { path: "/auth", httpOnly: true }),
      ]);
      // The same two cookies home removed, with the same attributes: only the space is new.
      assert.deepEqual(lines(response).map((line) => line.replace(" =", "=")).slice(0, 2), [removal("moilolon-session", ""), removal("moilolon-session", "Domain=.moilolon.com; ")]);
    });
  });

  it("leaves a browser with neither the cookie of the host nor the one of the domain, and with its others", () => {
    for (const [env, left] of [[SCOPED, ["other moilolon.com"]], [{}, ["moilolon-session .moilolon.com", "other moilolon.com"]]] as const) {
      withEnv(env, () => {
        const jar = browserJar("moilolon.com");
        jar.receive(["moilolon-session=old; Path=/", "moilolon-session=mark; Path=/; Domain=.moilolon.com", "other=1; Path=/"]);
        const response = NextResponse.json(null);
        removeCookie(response, "moilolon-session");
        jar.receive(lines(response));
        assert.deepEqual(jar.names().sort(), [...left]);
      });
    }
  });

  it("a value written after it stays, beside the removal of the host alone: a new sign-in", () => {
    withEnv(SCOPED, () => {
      const response = NextResponse.json(null);
      removeCookie(response, "moilolon-session");
      response.cookies.set("moilolon-session", "mark", sharedCookieOptions());
      assert.deepEqual(undated(lines(response)), [removal("moilolon-session ", ""), `moilolon-session=mark; Path=/; Max-Age=${MAX_AGE}; Domain=.moilolon.com; Secure; SameSite=lax`]);
      const jar = browserJar("moilolon.com");
      jar.receive(["moilolon-session=old; Path=/", "moilolon-session=before; Path=/; Domain=.moilolon.com"]);
      jar.receive(lines(response));
      assert.deepEqual(jar.entries(), [["moilolon-session .moilolon.com /", "mark"]]);
    });
    withEnv({}, () => {
      const response = NextResponse.json(null);
      removeCookie(response, "moilolon-session");
      response.cookies.set("moilolon-session", "mark", sharedCookieOptions());
      assert.deepEqual(undated(lines(response)), [`moilolon-session=mark; Path=/; Max-Age=${MAX_AGE}; Secure; SameSite=lax`]);
    });
  });

  // Home left the one of the host alone there in this case; it is removed too, as the package does with its own.
  it("writes over a value the response already held, and removes the one of the host alone too", () => {
    withEnv(SCOPED, () => {
      const response = NextResponse.json(null);
      response.cookies.set("moilolon-session", "mark", sharedCookieOptions());
      removeCookie(response, "moilolon-session");
      assert.deepEqual(lines(response), [removal("moilolon-session", "Domain=.moilolon.com; "), removal("moilolon-session ", "")]);
      const jar = browserJar("moilolon.com");
      jar.receive(["moilolon-session=old; Path=/", "moilolon-session=mark; Path=/; Domain=.moilolon.com"]);
      jar.receive(lines(response));
      assert.deepEqual(jar.names(), []);
    });
  });

  it("gives the removals to write elsewhere, with the path of the session cookie when none is said", () => {
    const removals = sharedCookieRemovals("mark", {}, testConfig(SCOPED));
    assert.deepEqual(removals.map(({ name, value, options }) => [name, value, options.domain, options.path, options.maxAge, options.expires.getTime(), "httpOnly" in options]), [
      ["mark ", "", undefined, "/", 0, 0, false],
      ["mark", "", ".moilolon.com", "/", 0, 0, false],
    ]);
    assert.deepEqual(sharedCookieRemovals("mark", { httpOnly: true, path: "/auth" }, testConfig()).map(({ name, options }) => [name, options.path, options.httpOnly]), [["mark", "/auth", true]]);
  });
});
