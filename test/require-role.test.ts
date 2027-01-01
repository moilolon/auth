import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { inRoute } from "./sign-out-harness.ts"; // First: it sets Next.js up, and stops the clocks.
import { NextRequest, NextResponse } from "next/server.js";
import { createSessionClient, saysNobody } from "../src/client.ts";
import { readAddresses } from "../src/config.ts";
import { getSession, getVisitor, requireRole, sessionOf, updateSession } from "../src/next.ts";
import { assertAbsoluteNext, loginUrl, noAccessUrl, readSession, readVisitor, requireRoleWith, UNKNOWN } from "../src/session.ts";
import { COOKIE_NAME, fakeSupabase, forgetKeys, json, makeKey, memoryStore, sessionCookie, settled, signToken, SOMEONE, testConfig, type FakeSupabaseOptions, type TestKey } from "./helpers.ts";

class Redirected extends Error {
  url: string;
  constructor(url: string) {
    super(`redirect to ${url}`);
    this.url = url;
  }
}
const redirect = (url: string): never => {
  throw new Redirected(url);
};

const config = testConfig();

let lastCalls: { method: string; url: string }[] = [];
const askedSupabaseToCheck = () => lastCalls.some((call) => call.url.includes("/auth/v1/user"));

async function setup(cookiesFor: (key: Awaited<ReturnType<typeof makeKey>>) => Promise<{ name: string; value: string }[]>) {
  const key = await makeKey();
  const supabase = fakeSupabase({ keys: [key] });
  lastCalls = supabase.calls;
  const { client } = createSessionClient(config, memoryStore(await cookiesFor(key)).store, { fetch: supabase.fetch });
  return client;
}

const withToken = (claims: Record<string, unknown>) => async (key: Awaited<ReturnType<typeof makeKey>>) => [
  sessionCookie(await signToken(key, claims)),
];

async function outcome(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
    return "allowed";
  } catch (error) {
    if (error instanceof Redirected) return error.url;
    throw error;
  }
}

const next = "https://dashboard.moilolon.com/p/panel?x=1";
const ask = (client: Awaited<ReturnType<typeof setup>>, role: string | readonly string[] = "owner") =>
  requireRoleWith(client, role, { config, next, redirect });

describe("requireRole", () => {
  it("no session: redirects to the sign-in with ?next=", async () => {
    const client = await setup(async () => []);
    const url = new URL(await outcome(ask(client)));
    assert.equal(url.origin + url.pathname, "https://moilolon.com/login");
    assert.equal(url.searchParams.get("next"), next);
  });

  it("no session and no next: redirects to the bare sign-in", async () => {
    const client = await setup(async () => []);
    const out = await outcome(requireRoleWith(client, "owner", { config, redirect }));
    assert.equal(out, "https://moilolon.com/login");
  });

  it("does not forward a next that is not on the list", async () => {
    const client = await setup(async () => []);
    const out = await outcome(requireRoleWith(client, "owner", { config, next: "https://evil.com/x", redirect }));
    assert.equal(out, "https://moilolon.com/login");
  });

  it("a session without the role: redirects to «no access»", async () => {
    const client = await setup(withToken({}));
    assert.equal(await outcome(ask(client)), "https://moilolon.com/no-access");
  });

  it("a session with another role: redirects to «no access»", async () => {
    const client = await setup(withToken({ user_role: "viewer" }));
    assert.equal(await outcome(ask(client)), "https://moilolon.com/no-access");
  });

  it("the role: lets through and returns the session", async () => {
    const client = await setup(withToken({ user_role: "owner" }));
    const session = await requireRoleWith(client, "owner", { config, next, redirect });
    assert.equal(session.role, "owner");
    assert.equal(session.userId, "11111111-1111-4111-8111-111111111111");
    assert.equal(session.email, "someone@example.com");
  });

  it("one of several roles: lets each of them through, and returns its session", async () => {
    for (const user_role of ["owner", "editor"]) {
      const client = await setup(withToken({ user_role }));
      const session = await requireRoleWith(client, ["owner", "editor"], { config, next, redirect });
      assert.deepEqual([session.role, session.userId, session.email, session.claims.user_role], [user_role, SOMEONE, "someone@example.com", user_role]);
    }
  });

  it("none of several roles: redirects to «no access»", async () => {
    const client = await setup(withToken({ user_role: "viewer" }));
    assert.equal(await outcome(ask(client, ["owner", "editor"])), "https://moilolon.com/no-access");
  });

  // "owner".includes("own") is true.
  it("a role that is a part of the one asked for, or has it inside, does not get in", async () => {
    for (const user_role of ["own", "co-owner", "owners", "Owner"]) for (const role of ["owner", ["owner"], ["editor", "owner"]]) {
      const client = await setup(withToken({ user_role }));
      assert.equal(await outcome(ask(client, role)), "https://moilolon.com/no-access", `${user_role}, ${JSON.stringify(role)}`);
    }
  });

  // From JavaScript, which has no types: a String and a Buffer have an `includes` that finds a part.
  it("what is neither a text nor a list lets nobody in", async () => {
    for (const user_role of ["owner", "own"]) for (const role of [null, new Set(["owner"]), new String("owner"), Buffer.from("owner")]) {
      const client = await setup(withToken({ user_role }));
      assert.equal(await outcome(ask(client, role as never)), "https://moilolon.com/no-access");
    }
  });

  it("an empty list lets nobody in", async () => {
    for (const claims of [{ user_role: "owner" }, {}]) {
      assert.equal(await outcome(ask(await setup(withToken(claims)), [])), "https://moilolon.com/no-access", JSON.stringify(claims));
    }
  });

  it("a session whose role is null does not get in, whatever is asked for", async () => {
    for (const claims of [{}, { user_role: null }, { user_role: "" }, { user_role: ["owner"] }]) for (const role of ["owner", "null", "", ["owner", "editor"], ["null", ""]]) {
      const client = await setup(withToken(claims));
      assert.equal((await readSession(client))?.role, null);
      assert.equal(await outcome(ask(client, role)), "https://moilolon.com/no-access", JSON.stringify([claims, role]));
    }
  });

  it("no session: redirects to the sign-in with ?next=, also with a list or an empty one", async () => {
    for (const role of [["owner", "editor"], []]) {
      const url = new URL(await outcome(ask(await setup(async () => []), role)));
      assert.deepEqual([url.origin + url.pathname, url.searchParams.get("next")], ["https://moilolon.com/login", next]);
    }
  });

  it("the role, but the signature is another key's: treated as no session", async () => {
    // Claims say owner, the kid is the real key's, the signature is not.
    const client = await setup(async (key) => {
      const forger = await makeKey();
      return [sessionCookie(await signToken(forger, { user_role: "owner" }, key.kid))];
    });
    const url = new URL(await outcome(ask(client)));
    assert.equal(url.pathname, "/login");
  });

  it("the role, but the key is not one of the project's: treated as no session", async () => {
    const client = await setup(async () => {
      const forger = await makeKey();
      return [sessionCookie(await signToken(forger, { user_role: "owner" }))];
    });
    const out = await outcome(ask(client));
    assert.notEqual(out, "allowed");
    assert.ok(askedSupabaseToCheck(), "Supabase was asked, and answered 401: that is the rejection");
  });

  it("the role, but the payload was edited after signing: treated as no session", async () => {
    const client = await setup(async (key) => {
      const token = await signToken(key, { user_role: "viewer" });
      const [header, , signature] = token.split(".");
      const edited = Buffer.from(
        JSON.stringify({ sub: "11111111-1111-4111-8111-111111111111", exp: Math.floor(Date.now() / 1000) + 3600, user_role: "owner" }),
      ).toString("base64url");
      return [sessionCookie(`${header}.${edited}.${signature}`)];
    });
    const url = new URL(await outcome(ask(client)));
    assert.equal(url.pathname, "/login");
  });

  it("an unsigned token (alg none) is no session", async () => {
    const client = await setup(async () => {
      const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
      const token = `${part({ alg: "none", typ: "JWT" })}.${part({ sub: "x", exp: Math.floor(Date.now() / 1000) + 3600, user_role: "owner" })}.`;
      return [sessionCookie(token)];
    });
    assert.notEqual(await outcome(ask(client)), "allowed");
    assert.ok(askedSupabaseToCheck(), "Supabase was asked, and answered 401: that is the rejection");
  });
});

// The one a site calls, with Next.js's own `cookies()`, `headers()` and `redirect`.
describe("requireRole of a page", () => {
  async function page(user_role: string | undefined, role: string | readonly string[]): Promise<string | null> {
    const key = await makeKey();
    globalThis.fetch = fakeSupabase({ keys: [key] }).fetch;
    const { name, value } = sessionCookie(await signToken(key, { user_role }));
    const request = new NextRequest(next, { headers: user_role === undefined ? {} : { cookie: `${name}=${value}` } });
    let entered: string | null = null;
    try {
      await inRoute(request, async () => void (entered = (await requireRole(role, { next })).role));
    } catch (error) {
      return String((error as { digest?: string }).digest).split(";")[2]!;
    }
    return entered;
  }
  const login = `https://moilolon.com/login?next=${encodeURIComponent(next)}`;
  const noAccess = "https://moilolon.com/no-access";
  const asked: [string | readonly string[], Record<string, string>][] = [
    ["owner", { owner: "owner", editor: noAccess, own: noAccess }],
    [["owner", "editor"], { owner: "owner", editor: "editor", own: noAccess }],
    [[], { owner: noAccess }],
  ];
  for (const [role, expected] of asked) {
    it(`asked for ${JSON.stringify(role)}`, async () => {
      for (const [user_role, where] of Object.entries(expected)) assert.equal(await page(user_role, role), where, user_role);
      assert.equal(await page(undefined, role), login);
    });
  }
});

describe("getSession", () => {
  it("is null with no cookie", async () => {
    assert.equal(await readSession(await setup(async () => [])), null);
  });

  it("is the session for a verified token, with no role when the claim is missing", async () => {
    const session = await readSession(await setup(withToken({})));
    assert.equal(session?.role, null);
    assert.equal(session?.userId, "11111111-1111-4111-8111-111111111111");
  });
});

describe("assertAbsoluteNext", () => {
  it("lets an absolute URL through", () => {
    assert.equal(assertAbsoluteNext("https://dashboard.moilolon.com/p/panel"), "https://dashboard.moilolon.com/p/panel");
  });
  for (const value of ["/p/panel", "p/panel", "//dashboard.moilolon.com/x", ""]) {
    it(`refuses ${JSON.stringify(value)} with a clear message`, () => {
      assert.throws(() => assertAbsoluteNext(value), /must be an absolute URL/);
    });
  }
});

// What home's `read-session.ts` told apart before the package did, case by case (its `session-route.test.ts`), and
// `validation_failed`, which a visit drops the session for since 0.2.5.
describe("readVisitor tells nobody from unknown", () => {
  const unreachable = (): never => {
    throw new TypeError("fetch failed");
  };
  const refuses = (status: number, code?: string) => () => json(status, { code, message: "no" });
  const past = () => Math.floor(Date.now() / 1000) - 60;
  const good = (key: TestKey) => signToken(key, { user_role: "owner" });
  const expired = (key: TestKey) => signToken(key, { user_role: "owner", exp: past() });
  // Verified by asking Supabase for its user, not with the keys.
  const symmetric = (key: TestKey) => signToken(key, { user_role: "owner" }, { header: { alg: "HS256", typ: "JWT" } });
  const saidAlg = (alg: string) => (key: TestKey) => signToken(key, { user_role: "owner" }, { header: { alg, typ: "JWT", kid: key.kid } });

  // [name, the access token (or a whole cookie value, or no cookie), what Supabase answers]
  type Case = [string, (key: TestKey) => Promise<string | null>, (key: TestKey) => FakeSupabaseOptions];
  const withKeys = (key: TestKey): FakeSupabaseOptions => ({ keys: [key] });

  // Each case from a process with no signing keys, as the ones before it may have left broken ones.
  async function visit([, token, answers]: Case, project = "abcdefgh") {
    await forgetKeys();
    const key = await makeKey();
    const supabase = fakeSupabase(answers(key));
    const value = await token(key);
    const name = COOKIE_NAME.replace("abcdefgh", project);
    const cookies = value === null ? [] : [{ name, value: value === "junk" ? value : sessionCookie(value).value }];
    const config = testConfig({ SUPABASE_URL: `https://${project}.supabase.co` });
    const client = () => {
      const recorded = memoryStore(cookies);
      return { recorded, client: createSessionClient(config, recorded.store, { fetch: supabase.fetch }).client };
    };
    const first = client();
    const visitor = await readVisitor(first.client);
    // `readSession`, and so `getSession` and `requireRole`, answer no session to both, as before.
    const session = await readSession(client().client);
    return { visitor, session, writes: first.recorded.writes, calls: supabase.calls };
  }

  const nobody: Case[] = [
    ["without a session cookie", async () => null, withKeys],
    ["for a forged signature", async (key) => signToken(await makeKey(), { user_role: "owner" }, key.kid), withKeys],
    ["for an alg that is not the one of the key", saidAlg("RS256"), withKeys],
    ["for an alg that nobody knows", saidAlg("none"), withKeys],
    ["for a cookie that is no session", async () => "junk", withKeys],
    ...["refresh_token_already_used", "refresh_token_not_found", "session_expired", "session_not_found", "user_not_found", "validation_failed"].map(
      (code): Case => [`when the renewal says ${code}`, expired, (key) => ({ keys: [key], token: refuses(400, code) })],
    ),
    ["when Supabase says the token is not good", symmetric, () => ({ user: refuses(403, "bad_jwt") })],
    ["when Supabase says the session is over", symmetric, () => ({ user: refuses(403, "session_not_found") })],
    ["when Supabase says the user is gone", symmetric, () => ({ user: refuses(403, "user_not_found") })],
  ];
  for (const one of nobody) {
    it(`is nobody ${one[0]}`, async () => {
      const { visitor, session } = await visit(one);
      assert.equal(visitor, null);
      assert.equal(session, null);
    });
  }

  const unknown: Case[] = [
    ["the renewal is unreachable", expired, (key) => ({ keys: [key], token: unreachable })],
    ["the renewal answers 429", expired, (key) => ({ keys: [key], token: refuses(429, "over_request_rate_limit") })],
    ["the renewal answers 503", expired, (key) => ({ keys: [key], token: refuses(503) })],
    ["the hook refuses the renewal", expired, (key) => ({ keys: [key], token: refuses(403) })],
    ["the user is banned", expired, (key) => ({ keys: [key], token: refuses(400, "user_banned") })],
    ["the renewal says a code that is of no session", expired, (key) => ({ keys: [key], token: refuses(400, "invalid_credentials") })],
    ["the keys are unreachable", good, () => ({ jwks: unreachable })],
    ["the keys answer 429", good, () => ({ jwks: refuses(429) })],
    ["the keys answer 500", good, () => ({ jwks: refuses(500) })],
    ["the publishable key is refused", good, () => ({ jwks: refuses(401) })],
    ["the key is broken", good, (key) => ({ jwks: () => json(200, { keys: [{ kid: key.kid, kty: "EC" }] }) })],
    ["the user is unreachable", symmetric, () => ({ user: unreachable })],
    ["the user answers 500", symmetric, () => ({ user: refuses(500) })],
  ];
  for (const one of unknown) {
    it(`is unknown, and changes no cookie, when ${one[0]}`, async () => {
      const { visitor, session, writes } = await visit(one);
      assert.equal(visitor, UNKNOWN);
      assert.equal(session, null);
      assert.deepEqual(writes, []);
    });
  }

  // supabase-js keeps these keys in memory, and could read no others of their project after them: this case has
  // a project of its own.
  it("is unknown, and changes no cookie, when the keys are not a list", async () => {
    const { visitor, session, writes } = await visit(["", good, () => ({ jwks: () => json(200, { keys: {} }) })], "nolist");
    assert.equal(visitor, UNKNOWN);
    assert.equal(session, null);
    assert.deepEqual(writes, []);
  });

  // supabase-js holds no session after a renewal that failed, and answers the next call as if there were none.
  it("is unknown too when the client has asked before, or has begun by itself", async () => {
    for (const before of ["getUser", "getSession", "getClaims", "nothing"] as const) {
      await forgetKeys();
      const key = await makeKey();
      const supabase = fakeSupabase({ keys: [key], token: refuses(429, "over_request_rate_limit") });
      const recorded = memoryStore([{ name: COOKIE_NAME, value: sessionCookie(await expired(key)).value }]);
      const { client } = createSessionClient(testConfig(), recorded.store, { fetch: supabase.fetch });
      if (before === "nothing") await settled();
      else await client.auth[before]();
      assert.equal(await readVisitor(client), UNKNOWN, before);
      assert.equal(await readSession(client), null, before);
      assert.deepEqual(recorded.writes, []);
    }
  });

  it("is the session for a verified token, as readSession gives it", async () => {
    for (const token of [good, symmetric]) {
      const { visitor, session } = await visit(["", token, (key) => ({ keys: [key], user: () => json(200, { id: SOMEONE }) })]);
      assert.notEqual(visitor, UNKNOWN);
      assert.deepEqual(visitor, session);
      assert.deepEqual([session?.userId, session?.role, session?.email], [SOMEONE, "owner", "someone@example.com"]);
    }
  });

  it("is nobody for verified claims with no person in them", async () => {
    for (const sub of ["", 7, null]) {
      const { visitor } = await visit(["", (key) => signToken(key, { sub }), withKeys]);
      assert.equal(visitor, null, JSON.stringify(sub));
    }
  });
});

describe("saysNobody", () => {
  it("is so by the codes that say a session is over or never was, and by the names supabase-js gives them", () => {
    const codes = ["bad_jwt", "refresh_token_already_used", "refresh_token_not_found", "session_expired", "session_not_found", "user_not_found", "validation_failed"];
    for (const code of codes) assert.equal(saysNobody({ name: "AuthApiError", status: 400, code }), true, code);
    for (const name of ["AuthInvalidJwtError", "AuthSessionMissingError"]) assert.equal(saysNobody({ name, status: 400 }), true, name);
    const error = Object.assign(new Error("Auth session missing!"), { name: "AuthSessionMissingError" });
    assert.equal(saysNobody(error), true);
  });

  it("is not so by the status, by another code, or with no error", () => {
    const others = [
      { name: "AuthApiError", status: 429, code: "over_request_rate_limit" },
      { name: "AuthApiError", status: 400, code: "user_banned" },
      { name: "AuthApiError", status: 403, code: "hook_timeout" },
      { name: "AuthApiError", status: 400, code: "invalid_credentials" },
      { name: "AuthApiError", status: 401 },
      { name: "AuthApiError", status: 403 },
      { name: "AuthApiError", status: 404 },
      { name: "AuthRetryableFetchError", status: 0 },
      { name: "AuthUnknownError" },
      { code: ["bad_jwt"] },
      { name: ["AuthSessionMissingError"] },
      new TypeError("fetch failed"),
      new Error("bad_jwt"),
      "bad_jwt",
      "AuthSessionMissingError",
      null,
      undefined,
      {},
    ];
    for (const one of others) assert.equal(saysNobody(one), false, JSON.stringify(one));
  });
});

// The one a site calls, with Next.js's own `cookies()` and `headers()`.
describe("getVisitor of a route", () => {
  const url = "https://moilolon.com/api/session";
  async function route(options: (key: TestKey) => FakeSupabaseOptions, lifetime: number | null, headers: Record<string, string> = {}) {
    await forgetKeys();
    const key = await makeKey();
    const supabase = fakeSupabase(options(key));
    globalThis.fetch = supabase.fetch;
    const exp = Math.floor(Date.now() / 1000) + (lifetime ?? 0);
    const { name, value } = sessionCookie(await signToken(key, { user_role: "owner", exp }));
    const request = () => new NextRequest(url, { headers: { ...(lifetime === null ? {} : { cookie: `${name}=${value}` }), ...headers } });
    let visitor: Awaited<ReturnType<typeof getVisitor>> | undefined;
    const written = await inRoute(request(), async () => void (visitor = await getVisitor()));
    let session: Awaited<ReturnType<typeof getSession>> | undefined;
    await inRoute(request(), async () => void (session = await getSession()));
    return { visitor, session, written, calls: supabase.calls };
  }

  it("is the session getSession gives", async () => {
    const { visitor, session, written } = await route((key) => ({ keys: [key] }), 3600);
    assert.deepEqual(visitor, session);
    assert.deepEqual([session?.userId, session?.role], [SOMEONE, "owner"]);
    assert.deepEqual(written, []);
  });

  it("is nobody with no cookie, and when Supabase says that the session is over", async () => {
    assert.equal((await route((key) => ({ keys: [key] }), null)).visitor, null);
    const over = await route((key) => ({ keys: [key], token: () => json(400, { code: "refresh_token_not_found", message: "no" }) }), -60);
    assert.deepEqual([over.visitor, over.session], [null, null]);
  });

  it("is unknown, where getSession is null, when Supabase does not say", async () => {
    const { visitor, session, written } = await route((key) => ({ keys: [key], token: () => json(429, { code: "over_request_rate_limit", message: "no" }) }), -60);
    assert.deepEqual([visitor, session], [UNKNOWN, null]);
    assert.deepEqual(written, []);
  });

  it("is unknown, and asks nothing, when proxy.ts said that Supabase did not answer in time", async () => {
    const { visitor, session, calls, written } = await route((key) => ({ keys: [key] }), 3600, { "x-moilolon-auth-unreachable": "1" });
    assert.deepEqual([visitor, session], [UNKNOWN, null]);
    assert.deepEqual(calls, []);
    assert.deepEqual(written, []);
  });
});

// What dashboard's `proxy.ts` did by itself (`verifiedRole`): the session of the request as the page will get it.
describe("sessionOf, for a proxy.ts after updateSession", () => {
  const url = "https://dashboard.moilolon.com/p/panel?x=1";
  const tokenCalls = (calls: { url: string }[]) => calls.filter((call) => call.url.includes("/auth/v1/token")).length;
  async function proxy(options: (key: TestKey) => FakeSupabaseOptions, claims: Record<string, unknown> | null, headers: Record<string, string> = {}) {
    await forgetKeys();
    const key = await makeKey();
    const supabase = fakeSupabase(options(key));
    globalThis.fetch = supabase.fetch;
    const { name, value } = sessionCookie(await signToken(key, claims ?? {}));
    const request = new NextRequest(url, { headers: { ...(claims ? { cookie: `${name}=${value}` } : {}), ...headers } });
    const response = await updateSession(request);
    const session = await sessionOf(request, response);
    return { key, session, response, calls: supabase.calls };
  }
  const past = () => Math.floor(Date.now() / 1000) - 60;
  const renewal = (key: TestKey, claims: Record<string, unknown>) => async () => {
    const expires_at = Math.floor(Date.now() / 1000) + 3600;
    return json(200, { access_token: await signToken(key, claims), refresh_token: "next", token_type: "bearer", expires_in: 3600, expires_at, user: { id: SOMEONE } });
  };

  it("is the session of a verified token, with its role or with none", async () => {
    for (const [user_role, role] of [["owner", "owner"], ["family", "family"], [undefined, null], ["", null], [["owner"], null]] as const) {
      const { session, response } = await proxy((key) => ({ keys: [key] }), { user_role });
      assert.deepEqual([session?.userId, session?.role], [SOMEONE, role], JSON.stringify(user_role));
      assert.deepEqual(response.headers.getSetCookie(), []);
    }
  });

  it("is null with no session, for a forged token, and for one that is over", async () => {
    assert.equal((await proxy((key) => ({ keys: [key] }), null)).session, null);
    const forged = await proxy(() => ({ keys: [] }), { user_role: "owner" });
    assert.equal(forged.session, null);
    const over = await proxy((key) => ({ keys: [key], token: () => json(400, { code: "refresh_token_not_found", message: "no" }) }), { user_role: "owner", exp: past() });
    assert.equal(over.session, null);
    assert.equal(tokenCalls(over.calls), 1);
  });

  it("reads the session updateSession renewed, and renews nothing again", async () => {
    const { session, response, calls } = await proxy((key) => ({ keys: [key], token: renewal(key, { user_role: "owner", renewed: true }) }), { user_role: "viewer", exp: past() });
    assert.deepEqual([session?.role, session?.claims.renewed], ["owner", true]);
    assert.equal(tokenCalls(calls), 1);
    assert.ok(response.headers.getSetCookie().some((line) => line.startsWith(`${COOKIE_NAME}=base64-`)), "the renewed session goes on the response");
  });

  // `updateSession` tells it of a session whose token says which one it is, as those of Supabase do.
  // But for one of a token that has run out: Supabase may take it a moment later.
  it("asks for no renewal that Supabase refused to updateSession, while the token serves", async () => {
    for (const [left, role] of [[-60, undefined], [60, "owner"]] as const) {
      const exp = Math.floor(Date.now() / 1000) + left;
      const { session, calls, response } = await proxy((key) => ({ keys: [key], token: () => json(429, { code: "over_request_rate_limit", message: "no" }) }), { user_role: "owner", exp, session_id: "11111111-2222-4333-8444-555555555555" });
      assert.equal(session?.role, role);
      assert.equal(tokenCalls(calls), left < 0 ? 2 : 1);
      assert.deepEqual(response.headers.getSetCookie(), []);
    }
  });

  // After an error of the network `updateSession` leaves the session as it was, and this asks again, as the page would.
  it("writes on that response the session it renews by itself", async () => {
    let asked = 0;
    const { session, response, calls } = await proxy((key) => {
      const renews = renewal(key, { user_role: "owner", renewed: true });
      return {
        keys: [key],
        token: () => {
          if (++asked === 1) throw new TypeError("fetch failed");
          return renews();
        },
      };
    }, { user_role: "viewer", exp: past() });
    assert.deepEqual([session?.role, session?.claims.renewed], ["owner", true]);
    assert.equal(tokenCalls(calls), 2);
    assert.ok(response.headers.getSetCookie().some((line) => line.startsWith(`${COOKIE_NAME}=base64-`)), "the session renewed goes on the response");
  });

  it("is null, and asks nothing, when updateSession said that Supabase did not answer in time", async () => {
    await forgetKeys();
    const key = await makeKey();
    const supabase = fakeSupabase({ keys: [key] });
    globalThis.fetch = supabase.fetch;
    const { name, value } = sessionCookie(await signToken(key, { user_role: "owner" }));
    const request = new NextRequest(url, { headers: { cookie: `${name}=${value}` } });
    // As `updateSession` leaves it: the headers the page will run with, on the response.
    const said = (extra: Record<string, string>) => NextResponse.next({ request: { headers: new Headers({ cookie: `${name}=${value}`, ...extra }) } });
    assert.equal(await sessionOf(request, said({ "x-moilolon-auth-unreachable": "1" })), null);
    assert.deepEqual(supabase.calls, []);
    assert.equal((await sessionOf(request, said({})))?.role, "owner");
  });

  it("goes by what updateSession left, not by a header the visitor sent", async () => {
    const { session } = await proxy((key) => ({ keys: [key] }), { user_role: "owner" }, { "x-moilolon-auth-unreachable": "1", "x-moilolon-auth-skip-renewal": "1" });
    assert.equal(session?.role, "owner");
  });

  it("is null, and does not throw, in a site with no SUPABASE_URL", async () => {
    const saved = process.env.SUPABASE_URL;
    const request = new NextRequest(url);
    const response = NextResponse.next({ request: { headers: new Headers(request.headers) } });
    delete process.env.SUPABASE_URL;
    try {
      assert.equal(await sessionOf(request, response), null);
    } finally {
      process.env.SUPABASE_URL = saved;
    }
  });
});

describe("loginUrl and noAccessUrl", () => {
  const withEnv = <T>(env: Record<string, string>, run: () => T): T => {
    const saved = { ...process.env };
    delete process.env.AUTH_LOGIN_URL;
    delete process.env.AUTH_ALLOWED_HOSTS;
    Object.assign(process.env, env);
    try {
      return run();
    } finally {
      process.env = saved;
    }
  };

  it("are the ones of production with nothing set", () => {
    withEnv({}, () => {
      assert.equal(loginUrl(), "https://moilolon.com/login");
      assert.equal(loginUrl(null), "https://moilolon.com/login");
      assert.equal(noAccessUrl(), "https://moilolon.com/no-access");
      // The one return URL home gives Supabase.
      assert.equal(new URL("/auth/callback", loginUrl()).href, "https://moilolon.com/auth/callback");
    });
    withEnv({ AUTH_LOGIN_URL: "  " }, () => assert.equal(loginUrl(), "https://moilolon.com/login"));
  });

  it("follow AUTH_LOGIN_URL, and «no access» is beside the sign-in", () => {
    withEnv({ AUTH_LOGIN_URL: " http://localhost:3000/login ", AUTH_ALLOWED_HOSTS: "localhost:3001" }, () => {
      assert.equal(loginUrl(), "http://localhost:3000/login");
      assert.equal(noAccessUrl(), "http://localhost:3000/no-access");
      assert.equal(new URL("/auth/callback", loginUrl()).href, "http://localhost:3000/auth/callback");
      assert.equal(loginUrl("http://localhost:3001/p/panel"), `http://localhost:3000/login?next=${encodeURIComponent("http://localhost:3001/p/panel")}`);
      assert.equal(loginUrl("https://dashboard.moilolon.com/p/panel"), "http://localhost:3000/login");
    });
  });

  it("the sign-in takes a next of a listed host, and drops any other", () => {
    withEnv({}, () => {
      // As `requireRole` sends it.
      assert.equal(loginUrl(next), `https://moilolon.com/login?next=${encodeURIComponent(next)}`);
      for (const bad of ["https://evil.com/x", "//evil.com", "javascript:alert(1)", "https://dashboard.moilolon.com.evil.com/", ""]) {
        assert.equal(loginUrl(bad), "https://moilolon.com/login", bad);
      }
    });
  });

  it("take a configuration instead of the environment", () => {
    const config = readAddresses({ AUTH_LOGIN_URL: "https://example.com/in", AUTH_ALLOWED_HOSTS: "a.example.com" });
    assert.equal(loginUrl("https://a.example.com/x", config), `https://example.com/in?next=${encodeURIComponent("https://a.example.com/x")}`);
    assert.equal(loginUrl(next, config), "https://example.com/in");
    assert.equal(noAccessUrl(config), "https://example.com/no-access");
    assert.equal(noAccessUrl(testConfig()), "https://moilolon.com/no-access");
  });
});
