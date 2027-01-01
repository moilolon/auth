// A renewal that Supabase refuses in `proxy.ts` for no reason of the session: the clients after it in the same request go
// by that answer (`REFUSED_HEADER`) and do not ask again, and what the site gets is what it would have got asking. So
// most tests run a request twice, the second time with the header taken off (`isTold: false`). How long each takes is
// by a clock of the test (`timed`).
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { before, describe, it, mock } from "node:test";
import { inRoute, linesOf, supabase } from "./sign-out-harness.ts"; // First: it readies Next.js for the rest.
import { NextRequest, NextResponse } from "next/server.js";
import { guardFetch, newRefreshState } from "../src/client.ts";
import { createClient, createRouteClient, getSession, REFUSED_HEADER, requireRole, SKIP_RENEWAL_HEADER, UNREACHABLE_HEADER, updateSession } from "../src/next.ts";
import { keptCookiesOf, keptSessions, storedSessions } from "../src/stored-session.ts";
import { bodyOf, browserJar, COOKIE_NAME, cookiesOf, forge, forgetKeys, forwarded, giveKeys, hang, HOUR, json, makeKey, SUPABASE_URL, timed, waiting, type HeldSession, type TestKey } from "./helpers.ts";

const PAGE = "https://moilolon.com/p/panel";
const SLOW = 3000;
const issue = supabase.issue;
// The keys of the fake: the process has them unless a test says otherwise.
let keys: TestKey[];
before(async () => {
  const { keys: jwks } = await (await supabase.fetch(`${SUPABASE_URL}/auth/v1/.well-known/jwks.json`)).json();
  keys = jwks.map((jwk: TestKey["jwk"]) => ({ jwk })) as TestKey[];
});

/** What Supabase may answer to a renewal without saying anything of the session. */
const refusals: Record<string, () => Response> = {
  "the 403 of a hook": () => json(403, { code: "unknown", message: "This account may not sign in" }),
  "a 422 hook_timeout": () => json(422, { code: "hook_timeout", message: "Failed to reach hook within maximum time" }),
  "a 429": () => json(429, { code: "over_request_rate_limit", message: "Request rate limit reached" }),
  "a 500": () => json(500, { code: "unexpected_failure", message: "Unexpected failure" }),
  "a 200 with no session": () => json(200, {}),
};
const hook = refusals["the 403 of a hook"]!;

type Cookies = { name: string; value: string }[];
type Page = (request: NextRequest, response: NextResponse) => Promise<unknown>;
interface Options {
  /** The sessions Supabase knows. By default, the ones of the cookies. */
  known?: HeldSession[];
  cookies?: Cookies;
  /** What a renewal gets: nothing for the answer of Supabase. */
  renewal?: (session: string | undefined, isPage: boolean) => Response | undefined | Promise<Response | undefined>;
  /** How long a renewal takes. */
  ms?: number;
  /** How long the keys take, in a process that has none; `Infinity` when they never come. By default it has them. */
  keysIn?: (isPage: boolean) => number;
  /** What the visitor sends. */
  headers?: Record<string, string>;
  hasProxy?: boolean;
  /** Without it the page gets the request with no `REFUSED_HEADER`. */
  isTold?: boolean;
  /** Changes the request the page gets. */
  meanwhile?: (request: NextRequest) => NextRequest | Promise<NextRequest>;
}

const cookieHeader = (cookies: Cookies) => cookies.map(({ name, value }) => `${name}=${value}`).join("; ");

/** One request, as Next.js runs it: `proxy.ts` and then the page. Not its renewals before `proxy.ts` and after it. */
async function request(sent: HeldSession[], page: Page, options: Options = {}) {
  const { known = sent, cookies = sent.flatMap((one) => one.cookies), renewal = () => hook(), ms = 0, keysIn, headers = {}, hasProxy = true, isTold = true, meanwhile = (one) => one } = options;
  supabase.start(known, "families");
  const renewals: Record<"proxy" | "page", (string | undefined)[]> = { proxy: [], page: [] };
  const signOuts: string[] = [];
  let isPage = !hasProxy;
  globalThis.fetch = async (input, init) => {
    const { pathname, searchParams } = new URL(String(input));
    if (pathname === "/rest/v1/messages") return json(200, [new Headers(init?.headers).get("authorization")]);
    if (pathname.endsWith("/jwks.json") && keysIn) await (keysIn(isPage) === Infinity ? hang() : waiting(keysIn(isPage)));
    if (pathname.endsWith("/logout")) signOuts.push(`${searchParams.get("scope")} ${supabase.sessionOf(init)}`);
    if (searchParams.get("grant_type") === "password") {
      const session = await issue("new", "live", { user: "another" });
      supabase.add(session);
      return json(200, bodyOf(session));
    }
    if (searchParams.get("grant_type") === "refresh_token") {
      const session = supabase.sessionOf(init);
      const at = isPage;
      renewals[at ? "page" : "proxy"].push(session);
      if (ms) await waiting(ms);
      const answer = await renewal(session, at);
      init?.signal?.throwIfAborted();
      if (answer) return answer;
    }
    return supabase.fetch(input, init);
  };
  const { value } = await timed(async () => {
    await (keysIn ? forgetKeys() : giveKeys(...keys));
    const began = Date.now();
    let incoming = new NextRequest(PAGE, { headers: { cookie: cookieHeader(cookies), ...headers } });
    let written: string[] = [];
    if (hasProxy) {
      const answer = await updateSession(incoming);
      written = answer.headers.getSetCookie();
      incoming = forwarded(PAGE, answer);
    }
    const told = incoming.headers.get(REFUSED_HEADER);
    if (!isTold) incoming.headers.delete(REFUSED_HEADER);
    isPage = true;
    incoming = await meanwhile(incoming);
    let out: unknown;
    const lines = await inRoute(incoming, async (response) => void (out = await page(incoming, response)));
    const result = { out, told, written, lines, headers: incoming.headers, took: Date.now() - began, renewals: structuredClone(renewals), signOuts: [...signOuts], valid: [...supabase.valid.keys()] };
    // What a client leaves on its way ends here, or it would take a timer of the next run with it.
    await waiting(6000);
    return result;
  });
  return value;
}

const said = (error: unknown) => {
  const { name, status, code, message, digest } = (error ?? {}) as Record<string, unknown>;
  return error ? { name, status, code, message, digest } : null;
};
const who = async (client: ReturnType<typeof createRouteClient>) => {
  const { data, error } = await client.auth.getClaims();
  return { id: data?.claims.session_id ?? null, error: said(error) };
};

/** What a page does with who is visiting. */
const pages: Record<string, Page> = {
  "getClaims": (incoming, response) => who(createRouteClient(incoming, response)),
  "getUser": async (incoming, response) => {
    const { data, error } = await createRouteClient(incoming, response).auth.getUser();
    return { id: data.user?.id ?? null, error: said(error) };
  },
  "getSession of the client": async (incoming, response) => {
    const { data, error } = await createRouteClient(incoming, response).auth.getSession();
    return { token: data.session?.access_token ?? null, error: said(error) };
  },
  "refreshSession": async (incoming, response) => {
    const { data, error } = await createRouteClient(incoming, response).auth.refreshSession();
    return { token: data.session?.access_token ?? null, error: said(error) };
  },
  "getSession": () => getSession(),
  "requireRole": () => requireRole("owner").catch((error) => said(error)),
};
const visit = pages.getClaims!;

const TOKENS: [string, () => Promise<HeldSession>][] = [
  ["an expired token", () => issue("a", "expired")],
  ["a token with a minute left", () => issue("a", "live", { life: 60 })],
];

describe("a renewal refused in proxy.ts is not asked for again, and the page gets the same", () => {
  for (const [refusal, answer] of Object.entries(refusals)) for (const [token, make] of TOKENS) for (const [name, page] of Object.entries(pages)) {
    it(`${refusal}, ${token}, ${name}`, async () => {
      const session = await make();
      const options = { renewal: answer, ms: SLOW };
      const now = await request([session], page, options);
      const asking = await request([session], page, { ...options, isTold: false });
      assert.deepEqual(asking.renewals, { proxy: ["a"], page: ["a"] });
      assert.equal(asking.took, 2 * SLOW);
      assert.deepEqual(now.renewals, { proxy: ["a"], page: [] });
      assert.equal(now.took, SLOW);
      assert.deepEqual(now.out, asking.out);
      // The cookies stay: nobody said that the session is over.
      assert.deepEqual([now.written, now.lines], [[], []]);
      assert.deepEqual([asking.written, asking.lines], [[], []]);
    });
  }

  it("the error is the one Supabase gave, with its code", async () => {
    const { out } = await request([await issue("a", "expired")], visit);
    assert.deepEqual(out, { id: null, error: { name: "AuthApiError", status: 403, code: "unknown", message: "This account may not sign in", digest: undefined } });
  });

  it("an answer with letters no header takes as they are", async () => {
    const renewal = () => json(403, { code: "unknown", message: "Tu sesión no se renovó… al 100 % «no»" });
    const now = await request([await issue("a", "expired")], visit, { renewal });
    const asking = await request([await issue("a", "expired")], visit, { renewal, isTold: false });
    assert.ok(now.told);
    assert.deepEqual(now.renewals, { proxy: ["a"], page: [] });
    assert.deepEqual(now.out, asking.out);
  });

  // As in another process than the one of proxy.ts, or one that has just begun.
  it("a page with no signing keys, when the browser has no newer copy of the session", async () => {
    for (const [, make] of TOKENS) {
      const session = await make();
      const options: Options = { ms: SLOW, keysIn: (isPage) => (isPage ? 1000 : 0), meanwhile: async (incoming) => (await forgetKeys(), incoming) };
      const now = await request([session], visit, options);
      const asking = await request([session], visit, { ...options, isTold: false });
      assert.deepEqual([now.renewals.page, asking.renewals.page], [[], ["a"]]);
      assert.deepEqual(now.out, asking.out);
      assert.ok(now.took < asking.took);
    }
  });

  it("with a token still good the visitor is known, and the data is asked for with it", async () => {
    const session = await issue("a", "live", { life: 60 });
    const { out, renewals } = await request([session], async () => {
      const { data } = await (await createClient()).from("messages").select();
      return { data, who: (await getSession())?.userId };
    });
    assert.deepEqual(out, { data: [`Bearer ${session.token}`], who: session.user });
    assert.deepEqual(renewals, { proxy: ["a"], page: [] });
  });

  it("however many clients the page makes, also at once", async () => {
    const page: Page = async (incoming, response) => [
      ...(await Promise.all([getSession(), who(createRouteClient(incoming, response)), who(await createClient())])),
      await getSession(),
    ];
    const session = await issue("a", "expired");
    const now = await request([session], page, { ms: SLOW });
    const asking = await request([session], page, { ms: SLOW, isTold: false });
    assert.deepEqual(asking.renewals.page, ["a", "a", "a", "a"]);
    assert.deepEqual(now.renewals, { proxy: ["a"], page: [] });
    assert.equal(now.took, SLOW);
    assert.deepEqual(now.out, asking.out);
  });
});

describe("when nothing is told, the page does as it did", () => {
  it("a renewal that went well: the page has the new token", async () => {
    const { out, told, renewals } = await request([await issue("a", "expired")], visit, { renewal: () => undefined });
    assert.deepEqual(out, { id: "a", error: null });
    assert.equal(told, null);
    assert.deepEqual(renewals, { proxy: ["a"], page: [] });
  });

  it("a session that is over: its cookie is removed", async () => {
    const { out, told, written } = await request([await issue("a", "dead")], visit, { renewal: () => undefined });
    assert.equal((out as { id: null }).id, null);
    assert.equal(told, null);
    assert.ok(written.some((line) => line.startsWith(`${COOKIE_NAME}=;`)));
  });

  // `validation_failed`: the session is over for a visit, as that refresh token will never be taken.
  const never = (session: string | undefined) => (session === "a" ? json(400, { code: "validation_failed", message: "Refresh token is not valid" }) : undefined);
  it("a refresh token Supabase will never take: its cookie is removed, and the page asks nothing", async () => {
    const { out, told, written, renewals } = await request([await issue("a", "expired")], visit, { renewal: never });
    assert.equal((out as { id: null }).id, null);
    assert.equal(told, null);
    assert.ok(written.some((line) => line.startsWith(`${COOKIE_NAME}=;`)));
    assert.deepEqual(renewals, { proxy: ["a"], page: [] });
  });

  it("a refresh token Supabase will never take, beside another session of the same person: the page has that one", async () => {
    const { out, told, renewals, valid } = await request([await issue("b", "expired"), await issue("a", "expired")], visit, { renewal: never });
    assert.deepEqual(out, { id: "b", error: null });
    assert.equal(told, null);
    assert.deepEqual([renewals, valid], [{ proxy: ["a", "b"], page: [] }, ["b", "a"]]);
  });

  it("a token that needs no renewal", async () => {
    const { out, told, renewals } = await request([await issue("a", "live")], visit);
    assert.deepEqual(out, { id: "a", error: null });
    assert.equal(told, null);
    assert.deepEqual(renewals, { proxy: [], page: [] });
  });

  it("a renewal that hangs has the header of its own", async () => {
    const { headers, took } = await request([await issue("a", "expired")], getSession, { renewal: hang });
    assert.deepEqual([UNREACHABLE_HEADER, SKIP_RENEWAL_HEADER, REFUSED_HEADER].map((name) => headers.has(name)), [true, false, false]);
    assert.equal(took, 5000);
  });

  // Nobody answered, or a gateway did, with a page that has no room in a header.
  const others: Record<string, () => Response> = {
    "an error of the network": () => { throw new TypeError("fetch failed"); },
    "a page of a gateway": () => new Response("<p>Forbidden</p>".padEnd(3000, "."), { status: 403 }),
  };
  for (const [name, answer] of Object.entries(others)) {
    it(`${name}: the page asks again`, async () => {
      const { out, told, renewals } = await request([await issue("a", "expired")], visit, { renewal: (_, isPage) => (isPage ? undefined : answer()) });
      assert.equal(told, null);
      assert.deepEqual(renewals, { proxy: ["a"], page: ["a"] });
      assert.deepEqual(out, { id: "a", error: null });
    });
  }

  it("a route without proxy.ts: each client asks for itself", async () => {
    const page: Page = async (incoming, response) => [await who(createRouteClient(incoming, response)), await getSession()];
    const { out, renewals, took } = await request([await issue("a", "expired")], page, { hasProxy: false, ms: SLOW });
    assert.deepEqual(renewals.page, ["a", "a"]);
    assert.equal(took, 2 * SLOW);
    assert.equal((out as unknown[])[1], null);
  });
});

/** The header `proxy.ts` would write for a session. */
async function headerOf(session: HeldSession, answer = hook()): Promise<string> {
  const { told } = await request([session], visit, { renewal: () => answer.clone() });
  assert.ok(told);
  return told;
}
/** It again, with something else in the place of some of its parts. `hash` is of the session and its refresh token, and `at` when Supabase refused. */
function rewritten(header: string, change: Partial<Record<"hash" | "at" | "status" | "version" | "body", unknown>>): string {
  const [hash, at, status, version, body] = JSON.parse(decodeURIComponent(header));
  const parts = { hash, at, status, version, body, ...change };
  return encodeURIComponent(JSON.stringify([parts.hash, parts.at, parts.status, parts.version, parts.body]));
}
const sha = (text: string) => createHash("sha256").update(text).digest("hex").slice(0, 16);

describe("a visitor who sends the header", () => {
  it("behind proxy.ts does not keep a session from being renewed", async () => {
    const session = await issue("a", "expired");
    const headers = { [REFUSED_HEADER]: await headerOf(session) };
    const { out, told, written, renewals } = await request([session], visit, { headers, renewal: () => undefined });
    assert.deepEqual(out, { id: "a", error: null });
    assert.equal(told, null);
    assert.deepEqual(renewals, { proxy: ["a"], page: [] });
    assert.ok(written.some((line) => line.startsWith(`${COOKIE_NAME}=base64-`)));
  });

  it("behind proxy.ts does not keep one that is over", async () => {
    const session = await issue("a", "expired");
    const headers = { [REFUSED_HEADER]: await headerOf(session) };
    const { told, written } = await request([session], visit, { headers, known: [], renewal: () => undefined });
    assert.equal(told, null);
    assert.ok(written.some((line) => line.startsWith(`${COOKIE_NAME}=;`)));
  });

  it("behind proxy.ts has it removed also where the session is not looked at", async () => {
    const answer = await updateSession(new NextRequest("https://moilolon.com/logo.png", { headers: { [REFUSED_HEADER]: "x" } }));
    assert.equal(forwarded(PAGE, answer).headers.has(REFUSED_HEADER), false);
  });

  // Where no `proxy.ts` runs, what the visitor sent gets to the page.
  const alone = { hasProxy: false, renewal: () => undefined };
  it("in a route without proxy.ts is nobody with an expired token, and keeps the cookies", async () => {
    const session = await issue("a", "expired");
    const { out, lines, valid } = await request([session], visit, { ...alone, headers: { [REFUSED_HEADER]: await headerOf(session) } });
    assert.equal((out as { id: null }).id, null);
    assert.deepEqual(lines, []);
    assert.deepEqual(valid, ["a"]);
  });

  it("in a route without proxy.ts is who the token says, when Supabase signed it, and nobody when not", async () => {
    const session = await issue("a", "live", { life: 60 });
    const headers = { [REFUSED_HEADER]: await headerOf(session) };
    assert.deepEqual((await request([session], visit, { ...alone, headers })).out, { id: "a", error: null });
    const cookies = forge(session, 50);
    const told = { [REFUSED_HEADER]: await headerOf({ ...session, cookies }) };
    const { out, renewals } = await request([session], visit, { ...alone, cookies, headers: told });
    assert.equal((out as { id: null }).id, null);
    assert.deepEqual(renewals.page, []);
  });

  it("in a route without proxy.ts cannot say that the session is over, nor lose its cookies", async () => {
    const session = await issue("a", "expired");
    const header = await headerOf(session, json(403, { code: "x", message: "y" }));
    const over = rewritten(header, { status: 400, body: '{"code":"refresh_token_not_found","message":"Not found"}' });
    const { out, lines, renewals } = await request([session], visit, { ...alone, headers: { [REFUSED_HEADER]: over } });
    assert.equal((out as { id: null }).id, null);
    assert.deepEqual([lines, renewals.page], [[], []]);
  });

  it("in a route without proxy.ts gives no session with it: Supabase is asked", async () => {
    const [session, other] = [await issue("a", "expired"), await issue("other", "live", { user: "someone-else" })];
    const given = rewritten(await headerOf(session), { status: 200, body: JSON.stringify(bodyOf(other)) });
    const { out, renewals } = await request([session], visit, { ...alone, headers: { [REFUSED_HEADER]: given } });
    assert.deepEqual(out, { id: "a", error: null });
    assert.deepEqual(renewals.page, ["a"]);
  });

  const junk: Record<string, (header: string) => string> = {
    "a 1": () => "1",
    "a percent sign": () => "%",
    "a null": () => "null",
    "an empty list": () => "%5B%5D",
    "a status that is no number": (header) => rewritten(header, { status: "x" }),
    "a status out of range": (header) => rewritten(header, { status: 99 }),
    "the status of an error of Supabase, which supabase-js would try again for long": (header) => rewritten(header, { status: 500 }),
    "a version that is no header": (header) => rewritten(header, { version: "\u0100" }),
    "the hash of another token": (header) => rewritten(header, { hash: "0000000000000000" }),
    "no time": (header) => rewritten(header, { at: undefined }),
    "a time that is a text": (header) => rewritten(header, { at: String(Date.now()) }),
    "a time with no end": (header) => rewritten(header, { at: 0 }).replace("%2C0%2C", "%2C1e999%2C"),
    "a time of an hour later": (header) => rewritten(header, { at: Date.now() + HOUR }),
  };
  for (const [name, make] of Object.entries(junk)) {
    it(`in a route without proxy.ts, ${name}: the session is renewed`, async () => {
      const session = await issue("a", "expired");
      const headers = { [REFUSED_HEADER]: make(await headerOf(session)) };
      const { out, renewals } = await request([session], visit, { ...alone, headers });
      assert.deepEqual(out, { id: "a", error: null });
      assert.deepEqual(renewals.page, ["a"]);
    });
  }

  it("does not read a refresh token in it, nor can look for it by its hash", async () => {
    const session = await issue("a", "expired");
    const header = decodeURIComponent(await headerOf(session));
    for (const text of [bodyOf(session).refresh_token, sha(bodyOf(session).refresh_token)]) assert.ok(!header.includes(text));
  });
});

describe("what is told serves for two time limits", () => {
  const recovers = (_: unknown, isPage: boolean) => (isPage ? undefined : hook());
  const later = (ms: number): Page => async (incoming, response) => {
    await waiting(ms);
    return who(createRouteClient(incoming, response));
  };
  // A page that goes on for long, as one that is streamed.
  for (const [token, make] of [["an expired token", () => issue("a", "expired")], ["a token that runs out meanwhile", () => issue("a", "live", { life: 4 })]] as const) {
    it(`a client made then goes by it, and one made a moment later asks, ${token}`, async () => {
      const session = await make();
      const last = await request([session], later(10_000), { renewal: recovers });
      assert.equal((last.out as { id: null }).id, null);
      assert.deepEqual(last.renewals.page, []);
      const after = await request([session], later(10_001), { renewal: recovers });
      assert.deepEqual(after.out, { id: "a", error: null });
      assert.deepEqual(after.renewals.page, ["a"]);
    });
  }

  it("since Supabase refused, and not since proxy.ts ended", async () => {
    // It waits for the keys, as the token is still good.
    const options: Options = { renewal: recovers, keysIn: (isPage) => (isPage ? 0 : 4000) };
    const last = await request([await issue("a", "live", { life: 60 })], later(6000), options);
    assert.deepEqual([last.took, last.renewals.page], [10_000, []]);
    const after = await request([await issue("a", "live", { life: 60 })], later(6001), options);
    assert.deepEqual([after.took, after.renewals.page], [10_001, ["a"]]);
  });

  it("since Supabase answered, and not since proxy.ts asked", async () => {
    const options: Options = { renewal: recovers, ms: SLOW };
    const last = await request([await issue("a", "expired")], later(10_000), options);
    assert.deepEqual([last.took, last.renewals.page], [SLOW + 10_000, []]);
    const after = await request([await issue("a", "expired")], later(10_001), options);
    assert.deepEqual([after.took, after.renewals.page], [SLOW + 10_001 + SLOW, ["a"]]);
  });

  // The clock of another machine.
  it("also when its time is up to a second ahead, and not when it is more", async () => {
    const ahead = (ms: number) => ({ url, headers }: NextRequest) => {
      const told = new Headers(headers);
      told.set(REFUSED_HEADER, rewritten(headers.get(REFUSED_HEADER)!, { at: Date.now() + ms }));
      return new NextRequest(url, { headers: told });
    };
    for (const [ms, renewals] of [[1000, []], [1001, ["a"]]] as const) {
      const run = await request([await issue("a", "expired")], visit, { renewal: recovers, meanwhile: ahead(ms) });
      assert.deepEqual(run.renewals.page, renewals);
    }
  });
});

describe("what is told is of one session", () => {
  const refusing = (id: string) => (session: string | undefined) => (session === id ? hook() : undefined);

  it("the other one of the person, when the first is over: only that one is not asked for again", async () => {
    const sessions = [await issue("b", "expired"), await issue("a", "dead")];
    const now = await request(sessions, visit, { renewal: refusing("b") });
    const asking = await request(sessions, visit, { renewal: refusing("b"), isTold: false });
    assert.deepEqual(asking.renewals, { proxy: ["a", "b"], page: ["a", "b"] });
    assert.deepEqual(now.renewals, { proxy: ["a", "b"], page: ["a"] });
    assert.deepEqual([now.out, forNames(now).lines, now.valid], [asking.out, forNames(asking).lines, asking.valid]);
    assert.deepEqual(now.valid, ["b"]);
  });

  it("one of somebody else stays as it was, and is not renewed nor ended", async () => {
    const sessions = [await issue("b", "live", { user: "someone-else" }), await issue("a", "expired")];
    const now = await request(sessions, visit);
    const asking = await request(sessions, visit, { isTold: false });
    assert.deepEqual(now.renewals, { proxy: ["a"], page: [] });
    assert.deepEqual([now.out, forNames(now).lines, now.signOuts], [asking.out, forNames(asking).lines, asking.signOuts]);
    assert.deepEqual(now.valid, ["b", "a"]);
  });

  it("a kept copy of the same one, read when the last sign-in has no other", async () => {
    const session = await issue("a", "expired");
    const [stored] = storedSessions([session.cookies], SUPABASE_URL);
    const cookies = [...(await keptCookiesOf(stored!, SUPABASE_URL, true)), { name: `${COOKIE_NAME}-signed-in`, value: "a" }];
    const now = await request([session], visit, { cookies, ms: SLOW });
    const asking = await request([session], visit, { cookies, ms: SLOW, isTold: false });
    assert.deepEqual([now.renewals.page, asking.renewals.page], [[], ["a"]]);
    assert.deepEqual([now.out, forNames(now).lines], [asking.out, forNames(asking).lines]);
  });

  it("another session in the page is renewed", async () => {
    const [a, b] = [await issue("a", "expired"), await issue("b", "expired")];
    const meanwhile = ({ headers }: NextRequest) => new NextRequest(PAGE, { headers: { [REFUSED_HEADER]: headers.get(REFUSED_HEADER)!, cookie: cookieHeader(b.cookies) } });
    const { out, told, renewals } = await request([a, b], visit, { cookies: a.cookies, renewal: refusing("a"), meanwhile });
    assert.ok(told);
    assert.deepEqual(renewals, { proxy: ["a"], page: ["b"] });
    assert.deepEqual(out, { id: "b", error: null });
  });

  it("another copy of the session in the page, with another refresh token, is renewed", async () => {
    const [before, newest] = [await issue("a", "expired", { ago: 4000 }), await issue("a", "expired")];
    const meanwhile = ({ headers }: NextRequest) => new NextRequest(PAGE, { headers: { [REFUSED_HEADER]: headers.get(REFUSED_HEADER)!, cookie: cookieHeader(newest.cookies) } });
    const { out, told, renewals } = await request([before, newest], visit, { cookies: before.cookies, renewal: (_, isPage) => (isPage ? undefined : hook()), meanwhile });
    assert.ok(told);
    assert.deepEqual(renewals, { proxy: ["a"], page: ["a"] });
    assert.deepEqual(out, { id: "a", error: null });
  });

  it("a renewal of another token than the one of the cookies read: it is asked for, and nothing is told of it", async () => {
    const [session] = storedSessions([(await issue("a", "expired")).cookies], SUPABASE_URL);
    const asked: string[] = [];
    const state = newRefreshState();
    const base = async (_: unknown, init?: RequestInit) => (asked.push(JSON.parse(String(init?.body)).refresh_token), hook());
    const renew = guardFetch(base as typeof fetch, state, `${SUPABASE_URL}/auth/v1/`, SLOW, { read: () => session, told: async () => hook() });
    const answers = [];
    for (const refresh_token of ["another", session!.refreshToken]) {
      answers.push((await renew(`${SUPABASE_URL}/auth/v1/token?grant_type=refresh_token`, { method: "POST", body: JSON.stringify({ refresh_token }) })).status);
      assert.equal(state.refusedRenewal, undefined);
    }
    assert.deepEqual([asked, answers], [["another"], [403, 403]]);
  });

  /** The cookies of a session with something else in its access token, which is of nobody then. */
  const saying = (session: HeldSession, claims: object) => {
    const [header, payload = "", signature] = session.token.split(".");
    const text = JSON.stringify({ ...JSON.parse(Buffer.from(payload, "base64url").toString()), ...claims });
    const { access_token: _, ...rest } = bodyOf(session);
    return cookiesOf([header, Buffer.from(text).toString("base64url"), signature].join("."), rest);
  };

  it("another session with the same refresh token is renewed", async () => {
    const session = await issue("a", "expired");
    const cookie = cookieHeader(saying(session, { session_id: "b" }));
    const meanwhile = ({ headers }: NextRequest) => new NextRequest(PAGE, { headers: { [REFUSED_HEADER]: headers.get(REFUSED_HEADER)!, cookie } });
    const { out, told, renewals } = await request([session], visit, { renewal: (_, isPage) => (isPage ? undefined : hook()), meanwhile });
    assert.ok(told);
    assert.deepEqual(renewals, { proxy: ["a"], page: ["a"] });
    assert.deepEqual(out, { id: "a", error: null });
  });

  // Its hash would be of the refresh token alone. A 5xx is recorded apart from the other refusals.
  const ids = [["has none", undefined], ["is no text", 5], ["is no id", "a b"]] as const;
  for (const refusal of ["the 403 of a hook", "a 500"]) for (const [name, id] of ids) {
    it(`a session whose session_id ${name}, after ${refusal}: nothing is told of it, and the page asks again`, async () => {
      const session = await issue("a", "expired");
      const cookies = saying(session, { session_id: id });
      const options: Options = { cookies, renewal: (_, isPage) => (isPage ? undefined : refusals[refusal]!()) };
      const { out, told, renewals } = await request([session], visit, options);
      assert.equal(told, null);
      assert.deepEqual(renewals, { proxy: ["a"], page: ["a"] });
      assert.deepEqual(out, { id: "a", error: null });
      // Nor does it count when a visitor says it.
      const header = rewritten(await headerOf(session), { hash: sha(`${id}.${bodyOf(session).refresh_token}`) });
      const alone = await request([session], visit, { ...options, hasProxy: false, headers: { [REFUSED_HEADER]: header } });
      assert.deepEqual(alone.renewals.page, ["a"]);
    });
  }

  // They come while the page asks for the renewal, and say that the newest copy is good.
  it("an older copy of the session: it is asked for again while there are no keys to verify the newest", async () => {
    const [before, newest] = [await issue("a", "expired", { ago: 4000 }), await issue("a", "live")];
    const renewal = async (_: unknown, isPage: boolean) => {
      if (isPage) await waiting(2000);
      return hook();
    };
    const options: Options = { cookies: [...newest.cookies, ...before.cookies], renewal, keysIn: (isPage) => (isPage ? 3500 : Infinity) };
    const now = await request([before, newest], visit, options);
    const asking = await request([before, newest], visit, { ...options, isTold: false });
    assert.ok(now.told);
    assert.deepEqual([now.out, forNames(now).lines, now.took], [asking.out, forNames(asking).lines, asking.took]);
    assert.deepEqual(now.out, { id: "a", error: null });
  });
});

describe("a sign-out after a refused renewal asks again", () => {
  const leave: Record<string, (client: ReturnType<typeof createRouteClient>, scope: "global" | "local" | "others") => Promise<unknown>> = {
    "at once": async (client, scope) => said((await client.auth.signOut({ scope })).error),
    "after a pause": async (client, scope) => {
      await waiting(100);
      return said((await client.auth.signOut({ scope })).error);
    },
    "and a visit at the same time": async (client, scope) => {
      const [{ error }] = await Promise.all([client.auth.signOut({ scope }), client.auth.getClaims()]);
      return said(error);
    },
  };
  const outs = (["global", "local", "others"] as const).flatMap((scope) => Object.entries(leave).map(([when, run]) => [scope, when, run] as const));
  for (const [scope, when, run] of outs) for (const recovers of [true, false]) {
    it(`${scope}, ${when}, when Supabase ${recovers ? "takes it by then" : "still refuses"}`, async () => {
      const [session, elsewhere] = [await issue("a", "expired"), await issue("elsewhere", "live")];
      const page: Page = (incoming, response) => run(createRouteClient(incoming, response), scope);
      const options: Options = { cookies: session.cookies, renewal: (_, isPage) => (isPage && recovers ? undefined : hook()) };
      const now = await request([session, elsewhere], page, options);
      const asking = await request([session, elsewhere], page, { ...options, isTold: false });
      const { told: _, headers: __, ...rest } = asking;
      const { told, headers: ___, ...same } = now;
      assert.ok(told);
      assert.deepEqual(forNames(same), forNames(rest));
      assert.ok(now.renewals.page.includes("a"));
      assert.equal(now.out === null, recovers);
      if (recovers) assert.deepEqual(now.valid, { global: [], local: ["elsewhere"], others: ["a"] }[scope]);
    });
  }

  it("others, called while a visit of the same client reads what proxy.ts said", async () => {
    const [session, elsewhere] = [await issue("a", "expired"), await issue("elsewhere", "live")];
    const { out, renewals, valid } = await request([session, elsewhere], async (incoming, response) => {
      const client = createRouteClient(incoming, response);
      let leaving: ReturnType<typeof client.auth.signOut> | undefined;
      const subtle = Object.getPrototypeOf(crypto.subtle) as SubtleCrypto;
      const { digest } = subtle;
      const hashing = mock.method(subtle, "digest", function (this: SubtleCrypto, ...args: Parameters<typeof digest>) {
        leaving ??= client.auth.signOut({ scope: "others" });
        return digest.apply(this, args);
      });
      try {
        await client.auth.getClaims();
        return [Boolean(leaving), said((await leaving)?.error)];
      } finally {
        hashing.mock.restore();
      }
    }, { cookies: session.cookies, renewal: (_, isPage) => (isPage ? undefined : hook()) });
    assert.deepEqual(out, [true, null]);
    assert.deepEqual(renewals.page, ["a"]);
    assert.deepEqual(valid, ["a"]);
  });

  // A visit before it in the same client went by what proxy.ts said: the sign-out does not.
  for (const scope of ["global", "local"] as const) {
    it(`${scope}, after a visit of the same client`, async () => {
      const { out, renewals, valid, lines } = await request([await issue("a", "expired")], async (incoming, response) => {
        const client = createRouteClient(incoming, response);
        return [(await who(client)).id, said((await client.auth.signOut({ scope })).error)];
      }, { renewal: (_, isPage) => (isPage ? undefined : hook()) });
      assert.deepEqual(out, [null, null]);
      assert.deepEqual(renewals.page, ["a"]);
      assert.deepEqual(valid, []);
      assert.ok(lines.some((line) => line.startsWith(`${COOKIE_NAME}=;`)));
    });
  }
});

// The tokens a run is given are new ones, and so are the names of the kept cookies: what matters is which cookies they are.
function forNames(run: { written: string[]; lines: string[] }) {
  const names = (lines: string[]) => lines.map((line) => `${line.slice(0, line.indexOf("=")).replace(/kept-[0-9a-f]+/, "kept")}${/^[^=]+=;/.test(line) ? " removed" : ""}`).toSorted();
  return { ...run, written: names(run.written), lines: names(run.lines) };
}

describe("a sign-in after a refused renewal", () => {
  const enter: Record<string, (client: ReturnType<typeof createRouteClient>, other: HeldSession) => Promise<{ error: unknown }>> = {
    "signInWithPassword": (client) => client.auth.signInWithPassword({ email: "a@example.com", password: "x" }),
    "setSession": (client, other) => client.auth.setSession(bodyOf(other)),
    "refreshSession with the token of another session": (client, other) => client.auth.refreshSession({ refresh_token: bodyOf(other).refresh_token }),
  };
  for (const [name, run] of Object.entries(enter)) for (const recovers of [true, false]) {
    it(`${name}, when Supabase ${recovers ? "takes the renewal by then" : "still refuses it"}`, async () => {
      const [session, other] = [await issue("a", "expired"), await issue("new", "live", { user: "another" })];
      const page: Page = async (incoming, response) => {
        const client = createRouteClient(incoming, response);
        const { error } = await run(client, other);
        return [said(error), await who(client)];
      };
      const options: Options = { cookies: session.cookies, renewal: (id, isPage) => (id === "new" || (isPage && recovers) ? undefined : hook()) };
      const now = await request([session, other], page, options);
      const asking = await request([session, other], page, { ...options, isTold: false });
      assert.ok(now.told);
      assert.deepEqual(now.out, [null, { id: "new", error: null }]);
      assert.deepEqual([now.out, now.renewals, now.took], [asking.out, asking.renewals, asking.took]);
      // The one it writes over is kept, so that a sign-out finds it. The copy may be written before the renewal is
      // answered and again after it, so what is compared is what the browser has at the end.
      const left = [now, asking].map(({ lines }) => {
        const jar = browserJar("moilolon.com");
        jar.receive([...linesOf(session.cookies, ""), ...lines]);
        return keptSessions([new NextRequest(PAGE, { headers: { cookie: jar.header() } }).cookies.getAll()], SUPABASE_URL).map(({ id }) => id).toSorted();
      });
      assert.deepEqual(left, [["a", "new"], ["a", "new"]]);
      assert.ok(now.valid.includes("a"));
    });
  }

  it("a site that signs in with the very token that was refused: Supabase is asked", async () => {
    const [refused, over] = [await issue("b", "expired"), await issue("a", "dead")];
    const { out, told } = await request([refused, over], async (incoming, response) => {
      const { data, error } = await createRouteClient(incoming, response).auth.refreshSession({ refresh_token: bodyOf(refused).refresh_token });
      return [Boolean(data.session), said(error)];
    }, { renewal: (id, isPage) => (id === "b" && !isPage ? hook() : undefined) });
    assert.ok(told);
    assert.deepEqual(out, [true, null]);
  });
});

describe("when Supabase would take the renewal a moment after it refused it to proxy.ts", () => {
  it("the visitor is unknown for that request, and known in the next one", async () => {
    const session = await issue("a", "expired");
    const jar = browserJar("moilolon.com");
    jar.receive(linesOf(session.cookies, ""));
    const { out, written, lines, renewals, valid } = await request([session], visit, { renewal: (_, isPage) => (isPage ? undefined : hook()) });
    assert.equal((out as { id: null }).id, null);
    assert.deepEqual(renewals, { proxy: ["a"], page: [] });
    assert.deepEqual([...written, ...lines], []);
    assert.deepEqual(valid, ["a"]);
    const next = await request([session], visit, { renewal: () => undefined });
    assert.deepEqual(next.out, { id: "a", error: null });
  });

  it("with a token still good the visitor is known, and the token is renewed in the next one", async () => {
    const session = await issue("a", "live", { life: 60 });
    const { out, written, lines } = await request([session], visit, { renewal: (_, isPage) => (isPage ? undefined : hook()) });
    assert.deepEqual(out, { id: "a", error: null });
    assert.deepEqual([...written, ...lines], []);
    const next = await request([session], visit, { renewal: () => undefined });
    assert.ok(next.written.some((line) => line.startsWith(`${COOKIE_NAME}=base64-`)));
  });

  it("requireRole sends the visitor to the sign-in, where it let them in", async () => {
    const options: Options = { renewal: (_, isPage) => (isPage ? undefined : hook()) };
    const page = pages["requireRole"]!;
    const now = await request([await issue("a", "expired")], page, options);
    const asking = await request([await issue("a", "expired")], page, { ...options, isTold: false });
    // Of the person, who has no role here.
    const [to, before] = [now, asking].map(({ out }) => (out as { digest: string }).digest);
    assert.match(to!, /login/);
    assert.match(before!, /no-access/);
  });

  it("when what it would say is that the session is over, the cookies stay until the next request, and the error is the first refusal", async () => {
    const session = await issue("a", "expired");
    const options: Options = { known: [], renewal: (_, isPage) => (isPage ? undefined : hook()) };
    const now = await request([session], visit, options);
    const asking = await request([session], visit, { ...options, isTold: false });
    assert.deepEqual([now, asking].map(({ out }) => (out as { error: { code: string } }).error.code), ["unknown", "refresh_token_not_found"]);
    assert.deepEqual([now.written, now.lines], [[], []]);
    assert.ok(asking.lines.some((line) => line.startsWith(`${COOKIE_NAME}=;`)));
    const next = await request([session], visit, { known: [], renewal: () => undefined });
    assert.ok(next.written.some((line) => line.startsWith(`${COOKIE_NAME}=;`)));
  });

  it("signOut with the scope others after a visit of the same client says that it could not", async () => {
    const [session, elsewhere] = [await issue("a", "expired"), await issue("elsewhere", "live")];
    const { out, lines, valid } = await request([session, elsewhere], async (incoming, response) => {
      const client = createRouteClient(incoming, response);
      return [(await who(client)).id, (await client.auth.signOut({ scope: "others" })).error?.message];
    }, { cookies: session.cookies, renewal: (_, isPage) => (isPage ? undefined : hook()) });
    assert.deepEqual(out, [null, "The session could not be renewed, so the others were not signed out"]);
    assert.deepEqual(lines, []);
    assert.deepEqual(valid, ["a", "elsewhere"]);
  });
});
