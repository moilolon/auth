// The sign-outs of `sign-out-states`, `sign-out-scopes`, `sign-out-failures`, `sign-out-chunks`,
// `sign-out-forged`, `sign-out-malformed`, `sign-out-visits` and
// the ones that go on its name, `sign-out-many` and `sign-out-refused`: each one from a cookie jar with browser rules, through
// Next.js's own `cookies()`. They are several files so that they run at the same time.
import assert from "node:assert/strict";
import { after, before, describe, it, mock, type TestContext } from "node:test";
import "next/dist/server/node-environment-baseline.js"; // First: the two storages need it.
import { workAsyncStorage } from "next/dist/server/app-render/work-async-storage.external.js";
import { workUnitAsyncStorage } from "next/dist/server/app-render/work-unit-async-storage.external.js";
import { createRequestStoreForAPI } from "next/dist/server/async-storage/request-store.js";
import { appendMutableCookies } from "next/dist/server/web/spec-extension/adapters/request-cookies.js";
import { NextRequest, NextResponse } from "next/server.js";
import { createClient, createRouteClient, getSession, updateSession } from "../src/next.ts";
import {
  browserJar,
  COOKIE_NAME,
  forwarded,
  json,
  sessionsAtSupabase,
  SUPABASE_URL,
  type HeldSession,
  type Kind,
  type SessionOptions,
} from "./helpers.ts";

const HOST = "moilolon.com";
export const DOMAIN = "; Domain=.moilolon.com";
const url = `https://${HOST}/logout`;
const saved = { ...process.env };
const realFetch = globalThis.fetch;
before(() => {
  process.env.SUPABASE_URL = SUPABASE_URL;
  process.env.SUPABASE_PUBLISHABLE_KEY = "sb_publishable_test";
  process.env.AUTH_COOKIE_DOMAIN = DOMAIN.slice("; Domain=".length);
  // supabase-js prints each renewal that fails, and @supabase/ssr each cookie it cannot read.
  mock.method(console, "error", () => {});
  mock.method(console, "warn", () => {});
});
after(() => {
  process.env = saved;
  globalThis.fetch = realFetch;
  mock.restoreAll();
});

// Runs a route handler as Next.js does, and returns the `Set-Cookie` lines it sends: those of the
// response merged with what was written through `cookies()`.
async function inRoute(request: NextRequest, handler: (response: NextResponse) => Promise<void>): Promise<string[]> {
  const store = createRequestStoreForAPI(request, request.nextUrl, undefined as never, undefined, undefined as never, undefined);
  const response = NextResponse.json(null);
  await workAsyncStorage.run({ route: "/logout" } as never, () => workUnitAsyncStorage.run(store, () => handler(response)));
  const headers = new Headers(response.headers);
  appendMutableCookies(headers, store.mutableCookies);
  return headers.getSetCookie();
}

// The client that signs out, and another one that reads the session before, and so renews it: the
// two write on the response (`route`) or through `cookies()` (`jar`).
type Writer = "route" | "jar";
export interface Route {
  name: string;
  proxy: boolean;
  first?: Writer;
  last: Writer;
}
const handlers: Omit<Route, "proxy">[] = [
  { name: "createRouteClient", last: "route" },
  { name: "createRouteClient after another one", first: "route", last: "route" },
  { name: "createRouteClient after getSession", first: "jar", last: "route" },
  { name: "createClient", last: "jar" },
  { name: "createClient after getSession", first: "jar", last: "jar" },
];
export const routes: Route[] = [false, true].flatMap((proxy) =>
  handlers.map((one) => ({ ...one, name: `${one.name}, ${proxy ? "with" : "without"} proxy.ts`, proxy })),
);

export const supabase = await sessionsAtSupabase();
// Sessions of other browsers: of the same person and of somebody else.
const sameUser = await supabase.issue("same user elsewhere", "live");
const otherUser = await supabase.issue("other user elsewhere", "live", { user: "someone-else" });

const encode = (json: string) => `base64-${Buffer.from(json).toString("base64url")}`;
const far = Math.floor(Date.now() / 1000) + 7200;
const [live, old] = [await supabase.issue("planted", "live"), await supabase.issue("planted", "expired")];
// An object that cannot be made a number or a text.
export const NOTHING = '{"toString":1,"valueOf":1}';
/** Cookies that are no session supabase-js can use, by what is wrong with them. */
export const planted: Record<string, string> = {
  "a user that is true": encode(`{"access_token":"${live.token}","refresh_token":"r","expires_at":${far},"user":true}`),
  "a user that is a text": encode(`{"access_token":"${live.token}","refresh_token":"r","expires_at":${far},"user":"x"}`),
  "a user that is a number": encode(`{"access_token":"${live.token}","refresh_token":"r","expires_at":${far},"user":1}`),
  "an expiry that is an object": encode(`{"access_token":"${live.token}","refresh_token":"r","expires_at":${NOTHING}}`),
  "an access token that is an object": encode(`{"access_token":${NOTHING},"refresh_token":"r","expires_at":${far}}`),
  "a refresh token that is an object": encode(`{"access_token":"${old.token}","refresh_token":${NOTHING},"expires_at":1}`),
  "an empty refresh token": encode(`{"access_token":"${old.token}","refresh_token":"","expires_at":1}`),
  "a forged token whose expiry is an object": encode(
    `{"access_token":"x.${Buffer.from(`{"exp":${NOTHING}}`).toString("base64url")}.x","refresh_token":"r","expires_at":${far},"user":true}`,
  ),
  "a null": encode("null"),
  "a number": "5",
  "a list": encode("[]"),
  "no base64": "base64-!!!",
  "no UTF-8": "base64-_w",
  "a percent sign": "%",
};

/** The `Set-Cookie` lines of some cookies, of the host alone or with `DOMAIN`. */
export const linesOf = (cookies: { name: string; value: string }[], place: string) =>
  cookies.map(({ name, value }) => `${name}=${value}; Path=/${place}`);

export type Jar = ReturnType<typeof browserJar>;

const readsWithRoute = (request: NextRequest) => async (response: NextResponse) =>
  void (await createRouteClient(request, response).auth.getSession());

/** What an ordinary request does before anybody signs out: it reads who is visiting. */
export const visits: Record<string, (jar: Jar) => Promise<void>> = {
  "a page behind proxy.ts": async (jar) => {
    const answer = await updateSession(new NextRequest(url, { headers: { cookie: jar.header() } }));
    jar.receive(answer.headers.getSetCookie());
    // A page cannot write cookies: what `getSession` would write is lost.
    await inRoute(forwarded(url, answer), async () => void (await getSession()));
  },
  "getSession in a route": async (jar) => {
    const request = new NextRequest(url, { headers: { cookie: jar.header() } });
    jar.receive(await inRoute(request, async () => void (await getSession())));
  },
  "createRouteClient in a route": async (jar) => {
    const request = new NextRequest(url, { headers: { cookie: jar.header() } });
    jar.receive(await inRoute(request, readsWithRoute(request)));
  },
  "both clients in a route behind proxy.ts": async (jar) => {
    const answer = await updateSession(new NextRequest(url, { headers: { cookie: jar.header() } }));
    jar.receive(answer.headers.getSetCookie());
    const request = forwarded(url, answer);
    jar.receive(await inRoute(request, async (response) => {
      await getSession();
      await readsWithRoute(request)(response);
    }));
  },
};

/** Runs something while Supabase answers every renewal like this. */
export async function whileRefusing(refusal: () => Response, run: () => Promise<void>): Promise<void> {
  const fetch = globalThis.fetch;
  globalThis.fetch = async (input, init) =>
    String(input).includes("/auth/v1/token") ? refusal() : fetch(input, init);
  try {
    await run();
  } finally {
    globalThis.fetch = fetch;
  }
}

export interface SignOutOptions {
  /** `global` is what `signOut()` does by default. */
  scope?: "global" | "local";
  /** The number of the call to renew or to sign out, of those the route makes, that fails. */
  failing?: number;
  /** How it fails: a status, or 0 for a network error. */
  status?: number;
  /** Whether a refresh token is good again after it was used. */
  again?: boolean;
  /** The `Cookie` header, instead of the one a browser that got `lines` sends. */
  header?: string;
  /** What happens in the browser before the sign-out. */
  before?: (jar: Jar) => Promise<void>;
  /** What Supabase answers to the renewal `proxy.ts` asks for in the request that signs out. */
  refusal?: () => Response;
}

/**
 * Signs out from a browser that got `lines`, which hold `sessions`. Returns whether the call that
 * had to fail was made, how many calls to renew or to sign out the route made, the sessions of the
 * browser that are still valid at Supabase, and what is wrong of this: no session cookie is left;
 * no session of the browser stays valid; of the other browsers, with `global` the sessions of the
 * same user end and with `local` none; and there is an error only if a call failed and its session
 * may still be valid.
 */
export async function signOut(
  sessions: HeldSession[],
  lines: string[],
  route: Route,
  { scope = "local", failing = -1, status = 429, again = false, header, before, refusal }: SignOutOptions = {},
) {
  supabase.start([...sessions, sameUser, otherUser], again);
  let failed: string | undefined;
  let inProxy = true;
  let asked = false; // Whether the sign-out has been asked for, and whether the call failed then.
  let failedThen = false;
  let calls = 0;
  globalThis.fetch = async (input, init) => {
    if (!inProxy && !String(input).endsWith("jwks.json") && calls++ === failing) {
      failed = supabase.sessionOf(init) ?? "none";
      failedThen = asked;
      if (status === 0) throw new TypeError("fetch failed");
      return json(status, {});
    }
    return supabase.fetch(input, init);
  };
  const jar = browserJar(HOST);
  jar.receive(lines);
  await before?.(jar);
  let request = new NextRequest(url, { headers: { cookie: header ?? jar.header() } });
  if (route.proxy) {
    const proxy = async () => {
      const answer = await updateSession(request);
      jar.receive(answer.headers.getSetCookie());
      request = forwarded(url, answer);
    };
    await (refusal ? whileRefusing(refusal, proxy) : proxy());
  }
  inProxy = false;
  let error: { status?: number; message: string } | null = null;
  jar.receive(await inRoute(request, async (response) => {
    if (route.first === "jar") await getSession();
    if (route.first === "route") await createRouteClient(request, response).auth.getSession();
    const client = route.last === "jar" ? await createClient() : createRouteClient(request, response);
    asked = true;
    ({ error } = await client.auth.signOut(scope === "global" ? undefined : { scope }));
  }));
  const left = jar.names().filter((name) => name.startsWith(COOKIE_NAME));
  const valid = sessions.map(({ id }) => id).filter((id) => supabase.valid.has(id));
  // The session of the call that failed is still valid, or was over, the call was to say so and no
  // other call ended all the sessions of its user.
  const ofFailed = sessions.find(({ id }) => id === failed);
  const over = ofFailed && ofFailed.kind !== "live" && ofFailed.kind !== "expired";
  const allEnded = scope === "global" && sessions.some(({ id, user }) => user === ofFailed?.user && supabase.revoked.includes(id));
  const open = failed !== undefined && (valid.includes(failed) || (over && failedThen && !allEnded));
  const ended = scope === "global" && sessions.some(({ id, user }) => user === sameUser.user && supabase.revoked.includes(id));
  const wrong = [
    ...(left.length ? [`cookies left: ${left}`] : []),
    ...(valid.some((id) => id !== failed) ? [`still valid: ${valid}`] : []),
    ...(supabase.valid.has(sameUser.id) === ended ? [`the same user elsewhere: ${ended ? "still valid" : "ended"}`] : []),
    ...(supabase.valid.has(otherUser.id) ? [] : ["ended the session of another user"]),
    ...((error !== null) !== Boolean(open) ? [`error ${(error as Error | null)?.message ?? null}`] : []),
  ];
  return { wrong: wrong.join("; "), failed: failed !== undefined, calls, valid };
}

export interface Case {
  what: string;
  sessions: HeldSession[];
  lines: string[];
}

// The sign-out itself is of other files: here, the two places its request may come from.
export const signOuts = routes.filter(({ name }) => name.startsWith("createRouteClient, "));

/**
 * Visits, signs out, and says what was wrong of either: a visit asks for nothing but what it reads,
 * and changes a cookie only after a renewal.
 */
export async function visitAndSignOut(
  { sessions, lines }: Pick<Case, "sessions" | "lines">,
  how: string,
  times: number,
  route: Route = signOuts[0]!,
): Promise<{ wrong: string }> {
  const wrong: string[] = [];
  const before = async (jar: Jar) => {
    for (let i = 0; i < times; i++) {
      const [had, calls] = [jar.entries(), supabase.calls.length];
      await visits[how]!(jar);
      const now = new Map(jar.entries());
      const changed = had.filter(([key, value]) => now.get(key) !== value).map(([key]) => key);
      const made = supabase.calls.slice(calls).map(({ url }) => url);
      const renewed = made.some((url) => url.includes("/auth/v1/token"));
      if (made.some((url) => url.includes("/auth/v1/logout"))) wrong.push("signed out");
      if (!renewed && (changed.length > 0 || now.size !== had.length)) wrong.push(`changed with no renewal: ${changed}`);
      // Through `cookies()` nothing says that the one of the host alone is of the session read.
      const ofHost = changed.filter((key) => !key.includes(" ."));
      if (how === "getSession in a route" && ofHost.length > 0) wrong.push(`changed of the host: ${ofHost}`);
    }
  };
  const result = await signOut(sessions, lines, route, { before });
  return { wrong: [...wrong, result.wrong].filter(Boolean).join("; ") };
}

/**
 * Two sessions of each of `kinds`, stored in each of the ways given, and each in each place. They
 * are of one person, or with `apart` of two.
 */
export async function everyPair(kinds: Kind[], shapes: Record<string, SessionOptions>, apart = false): Promise<Case[]> {
  const every = (id: string, user?: string) =>
    Promise.all(kinds.flatMap((kind) =>
      Object.entries(shapes).map(async ([shape, size]) => ({
        what: `${kind} ${shape}`,
        session: await supabase.issue(id, kind, { user, ...size }),
      })),
    ));
  const [first, second] = [await every("a"), await every("b", apart ? "user-of-b" : undefined)];
  return first.flatMap((a) => second.flatMap((b) => [["", DOMAIN], [DOMAIN, ""]].map(([placeA = "", placeB = ""]) => ({
    what: `${a.what} of the ${placeA ? "domain" : "host"}, then ${b.what}`,
    sessions: [a.session, b.session],
    lines: [...linesOf(a.session.cookies, placeA), ...linesOf(b.session.cookies, placeB)],
  }))));
}

/** Runs the cases, and says how many there were and which went wrong. */
export async function check(
  t: TestContext,
  what: string,
  run: (wrong: (what: string, result: { wrong: string }) => void) => Promise<void>,
): Promise<void> {
  const all: string[] = [];
  let count = 0;
  await run((name, result) => {
    count++;
    if (result.wrong) all.push(`${name}: ${result.wrong}`);
  });
  t.diagnostic(`${count} ${what}, ${all.length} wrong`);
  assert.ok(count > 0);
  assert.deepEqual(all, []);
}

/**
 * Signs out after each of those visits, from every state of two sessions of one person. For the
 * files `sign-out-visits-proxy` and `sign-out-visits-routes`.
 */
export function describeVisits(hows: string[]): void {
  for (const how of hows) {
    describe(`a sign-out after ${how}`, async () => {
      const shapes = { whole: {}, chunks: { size: 3000 }, "three chunks": { size: 5000 } };
      const cases = await everyPair(["live", "expired", "dead"], shapes);
      for (const times of [1, 3]) {
        it(`from every state of two sessions, visited ${times} times`, (t) => check(t, "states", async (add) => {
          for (const one of cases) {
            for (const route of signOuts) add(`${one.what}, ${route.name}`, await visitAndSignOut(one, how, times, route));
          }
        }));
      }
    });
  }
}

/** Every order that keeps what each one has in its own. */
export function orders<T>(a: T[], b: T[]): T[][] {
  const [first, ...restA] = a;
  const [other, ...restB] = b;
  if (first === undefined || other === undefined) return [[...a, ...b]];
  return [...orders(restA, b).map((rest) => [first, ...rest]), ...orders(a, restB).map((rest) => [other, ...rest])];
}
