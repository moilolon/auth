// The sign-outs and the visits of `sign-out-states`, `sign-out-scopes`, `sign-out-failures`,
// `sign-out-chunks`, `sign-out-forged`, `sign-out-malformed`, `sign-out-many`, `sign-out-refused`, and
// `sign-out-visits` and `sign-out-renewals` with the ones that go on their names: each one from a
// cookie jar with browser rules, through Next.js's own `cookies()`. They are several files so that
// they run at the same time.
import assert from "node:assert/strict";
import { after, before, describe, it, mock, type TestContext } from "node:test";
import "next/dist/server/node-environment-baseline.js"; // First: the two storages need it.
import { workAsyncStorage } from "next/dist/server/app-render/work-async-storage.external.js";
import { workUnitAsyncStorage } from "next/dist/server/app-render/work-unit-async-storage.external.js";
import { createRequestStoreForAPI } from "next/dist/server/async-storage/request-store.js";
import { appendMutableCookies } from "next/dist/server/web/spec-extension/adapters/request-cookies.js";
import { NextRequest, NextResponse } from "next/server.js";
import { isKeptCookie, isSessionCookie } from "../src/cookies.ts";
import { lengthOf, MAX_KEPT_LENGTH } from "../src/keep.ts";
import { createClient, createRouteClient, getSession, updateSession } from "../src/next.ts";
import { keptSessions, readStoredSession, storedSessions, type Cookie, type StoredSession } from "../src/stored-session.ts";
import {
  browserJar,
  COOKIE_NAME,
  forgetKeys,
  forwarded,
  HOUR,
  json,
  sessionsAtSupabase,
  standStill,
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
standStill(); // Nothing hangs in the files that use this one.

// Runs a route handler as Next.js does, and returns the `Set-Cookie` lines it sends: those of the
// response merged with what was written through `cookies()`.
export async function inRoute(request: NextRequest, handler: (response: NextResponse) => Promise<void>): Promise<string[]> {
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
  (await createRouteClient(request, response).auth.getClaims()).data?.claims.sub;

/** What an ordinary request does before anybody signs out: it reads who is visiting, and says it. */
export const visits: Record<string, (jar: Jar) => Promise<string | undefined>> = {
  "a page behind proxy.ts": async (jar) => {
    const answer = await updateSession(new NextRequest(url, { headers: { cookie: jar.header() } }));
    jar.receive(answer.headers.getSetCookie());
    // A page cannot write cookies: what `getSession` would write is lost.
    let who: string | undefined;
    await inRoute(forwarded(url, answer), async () => void (who = (await getSession())?.userId));
    return who;
  },
  "getSession in a route": async (jar) => {
    const request = new NextRequest(url, { headers: { cookie: jar.header() } });
    let who: string | undefined;
    jar.receive(await inRoute(request, async () => void (who = (await getSession())?.userId)));
    return who;
  },
  "createRouteClient in a route": async (jar) => {
    const request = new NextRequest(url, { headers: { cookie: jar.header() } });
    let who: string | undefined;
    jar.receive(await inRoute(request, async (response) => void (who = await readsWithRoute(request)(response))));
    return who;
  },
  "both clients in a route behind proxy.ts": async (jar) => {
    const answer = await updateSession(new NextRequest(url, { headers: { cookie: jar.header() } }));
    jar.receive(answer.headers.getSetCookie());
    const request = forwarded(url, answer);
    const who: (string | undefined)[] = [];
    jar.receive(await inRoute(request, async (response) => {
      who.push((await getSession())?.userId);
      who.push(await readsWithRoute(request)(response));
    }));
    return who[0] === who[1] ? who[0] : `${who}`;
  },
};

/** Runs something while Supabase answers every renewal like this. */
export async function whileRefusing(refusal: () => Response, run: () => Promise<unknown>): Promise<void> {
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
  again?: boolean | "families";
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
 * same user end and with `local` none, but for the people signed out of everywhere because the browser
 * had too many (`everywhere`, the users); and there is an error only if a call failed and its session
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
  let endedBefore: string[] = []; // What a visit ended: the sign-out may ask for it again.
  let calls = 0;
  const everywhere: string[] = [];
  globalThis.fetch = async (input, init) => {
    if (!inProxy && !String(input).endsWith("jwks.json") && calls++ === failing) {
      failed = supabase.sessionOf(init) ?? "none";
      failedThen = asked;
      if (status === 0) throw new TypeError("fetch failed");
      return json(status, {});
    }
    const response = await supabase.fetch(input, init);
    const user = sessions.find(({ id }) => id === supabase.sessionOf(init))?.user;
    if (scope === "local" && user && response.status === 204 && String(input).endsWith("logout?scope=global")) everywhere.push(user);
    return response;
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
    endedBefore = [...supabase.revoked];
    ({ error } = await client.auth.signOut(scope === "global" ? undefined : { scope }));
  }));
  const left = jar.names().filter((name) => name.startsWith(COOKIE_NAME));
  const valid = sessions.map(({ id }) => id).filter((id) => supabase.valid.has(id));
  // The session of the call that failed is still valid, or was over, the call was to say so and no
  // other call ended all the sessions of its user.
  const ofFailed = sessions.find(({ id }) => id === failed);
  const over = ofFailed && ((ofFailed.kind !== "live" && ofFailed.kind !== "expired") || endedBefore.includes(ofFailed.id));
  const endedNow = supabase.revoked.slice(endedBefore.length);
  const allEnded = scope === "global" && sessions.some(({ id, user }) => user === ofFailed?.user && endedNow.includes(id));
  const open = failed !== undefined && (valid.includes(failed) || (over && failedThen && !allEnded));
  const ended = everywhere.includes(sameUser.user) ||
    (scope === "global" && sessions.some(({ id, user }) => user === sameUser.user && endedNow.includes(id)));
  const wrong = [
    ...(left.length ? [`cookies left: ${left}`] : []),
    ...(valid.some((id) => id !== failed) ? [`still valid: ${valid}`] : []),
    ...(supabase.valid.has(sameUser.id) === ended ? [`the same user elsewhere: ${ended ? "still valid" : "ended"}`] : []),
    ...(supabase.valid.has(otherUser.id) ? [] : ["ended the session of another user"]),
    ...((error !== null) !== Boolean(open) ? [`error ${(error as Error | null)?.message ?? null}`] : []),
  ];
  return { wrong: wrong.join("; "), failed: failed !== undefined, calls, valid, everywhere, error: error as Error | null };
}

export interface Case {
  what: string;
  sessions: HeldSession[];
  lines: string[];
}

// The sign-out itself is of other files: here, the two places its request may come from.
export const signOuts = routes.filter(({ name }) => name.startsWith("createRouteClient, "));

/** What a visit did, for the tests that count: see `watch`. */
export interface Watched {
  wrong: string[];
  /** The calls to renew, to sign out and to ask for the user. */
  calls: { renewals: number; signOuts: number; users: number };
  /** How long the `Cookie` header was before it and is after it. */
  header: [before: number, after: number];
}

const isSession = ({ name }: Cookie) => isSessionCookie(name, SUPABASE_URL);
const isKept = ({ name }: Cookie) => isKeptCookie(name, SUPABASE_URL);

/**
 * Makes one of `visits` and says what was wrong of it:
 * - with no renewal it changes nothing, and with one session it asks for nothing more;
 * - it ends only sessions of the person who goes on, never one with a greater id than the one that
 *   stays, and none that it leaves in the browser, once it knows which cookie is of the domain;
 * - the visitor goes on with the session that was read or, when it was over or Supabase never gave it,
 *   with another one of the same person, if the browser had one;
 * - every session that is still valid is in the browser, in the session cookies or kept;
 * - the kept cookies fit in their limit, none is of a session that is over and has a good token, and they have the
 *   session of the session cookies only when the visit found others or no cookie with the mark (or with `mayHoldTwice`), or
 *   as it was before this renewal, with no access token.
 */
export async function watch(jar: Jar, how: string, { mayHoldTwice = false } = {}): Promise<Watched> {
  const wrong: string[] = [];
  const cookies = () => jar.entries().map(([key, value]) => ({ name: key.split(" ")[0]!, value }));
  // By the token, as a forged one may say it is of any. A short one has none, and its refresh token says.
  const idOf = (one: Partial<StoredSession> = {}) => supabase.idOf(one.accessToken) ?? (one.accessToken ? "" : supabase.ofRefresh(one.refreshToken)) ?? "";
  // The last cookie of each name. Its chunks may be those of the host alone and of the domain, mixed: then
  // the one a mark says is of the domain.
  const current = (all: Cookie[]) => {
    const last = readStoredSession(all.filter(isSession).toReversed(), SUPABASE_URL);
    return last && idOf(last) ? last : (storedSessions([all.filter(isSession)], SUPABASE_URL).find((one) => one.isOfDomain && isGood(one)) ?? last);
  };
  const [had, all, before, valid] = [jar.entries(), cookies(), jar.header().length, new Map(supabase.valid)];
  const [calls, revoked] = [supabase.calls.length, supabase.revoked.length];
  const held = storedSessions([all.filter(isSession)], SUPABASE_URL);
  const isGood = (one?: StoredSession) => valid.has(idOf(one)) && !supabase.isSpent(one?.refreshToken);
  const read = current(all);
  const others = [...held, ...keptSessions([all], SUPABASE_URL)].filter((one) =>
    one.accessToken && isGood(one) && supabase.isPair(one) && valid.get(idOf(one)) === read?.user);
  const who = await visits[how]!(jar);
  const paths = supabase.calls.slice(calls).map(({ url }) => new URL(url).pathname.replace("/auth/v1/", ""));
  const count = (path: string) => paths.filter((one) => one === path).length;
  const made = { renewals: count("token"), signOuts: count("logout"), users: count("user") };
  const after = cookies();
  const now = new Map(jar.entries());
  const changed = had.filter(([key, value]) => now.get(key) !== value).map(([key]) => key);
  if (made.renewals === 0 && (changed.length > 0 || now.size !== had.length || paths.some((path) => !path.includes("jwks")))) {
    // One that is over may give way to one that is good, with no call.
    if (!(read && !isGood(read))) wrong.push(`with no renewal, changed ${changed} and called ${paths}`);
  }
  const ended = supabase.revoked.slice(revoked);
  if (held.length < 2 && made.signOuts + made.users > 0) wrong.push(`called ${paths} for one session`);
  if (made.signOuts + made.users > 2 * held.length) wrong.push(`called ${paths}`);
  if (made.renewals > 2 * (held.length + 1)) wrong.push(`called ${paths}`);
  const [was, is] = [idOf(read), idOf(current(after))];
  if (isGood(read) && (is !== was || !supabase.valid.has(was) || who !== valid.get(was))) wrong.push(`${was} was reading, ${is || "nobody"} goes on as ${who}`);
  if (read && !isGood(read) && others.length > 0) {
    // With no renewal nothing is written, and the last cookie is still the one that is not read.
    const isOne = made.renewals === 0 || others.some((one) => idOf(one) === is);
    if (who !== read.user || !isOne) wrong.push(`${is || "nobody"} goes on as ${who}, and not ${others.map(idOf)}`);
  }
  const [stored, kept] = [storedSessions([after.filter(isSession)], SUPABASE_URL), keptSessions([after], SUPABASE_URL)];
  const left = [...stored, ...kept].map(idOf);
  const lost = [...new Set(held.map(idOf))].filter((id) => supabase.valid.has(id) && !left.includes(id));
  if (lost.length > 0) wrong.push(`lost ${lost}`);
  // While nothing says which of two cookies is the one of the host alone, that one stays, over or not.
  const isKnown = held.some(({ isOfDomain }) => isOfDomain);
  const stays = (isKnown ? [...stored, ...kept] : kept).map(idOf);
  if (ended.some((id) => stays.includes(id) || id >= is || valid.get(id) !== valid.get(is))) wrong.push(`ended ${ended}, and ${is || "nobody"} goes on`);
  const dead = kept.filter((one) => one.accessToken && one.exp! * 1000 > Date.now() && supabase.isPair(one) && !supabase.valid.has(idOf(one)));
  if (dead.length > 0 && !mayHoldTwice) wrong.push(`kept ${dead.map(idOf)}, over`);
  if (lengthOf(after.filter(isKept)) > MAX_KEPT_LENGTH) wrong.push("kept too much");
  const isAsBefore = (token: string) => [...held, ...keptSessions([all], SUPABASE_URL)].some((one) => one.accessToken && one.refreshToken === token);
  const twice = kept.filter(({ id, accessToken, refreshToken }) =>
    stored.some((one) => one.id === id && !one.isMix) && (accessToken || !isAsBefore(refreshToken)));
  if (twice.length > 0 && new Set(held.map(idOf)).size < 2 && made.renewals > 0 && isKnown && !mayHoldTwice) wrong.push(`holds ${twice.map(({ id }) => id)} twice`);
  return { wrong, calls: made, header: [before, jar.header().length] };
}

// Through `cookies()` a session that is over does not take the cookies of the host alone.
export const leavesHostOnly = (how: string) => how === "getSession in a route";

/** Makes some visits, signs out, and says what was wrong of either. */
export async function visitAndSignOut(
  { sessions, lines }: Pick<Case, "sessions" | "lines">,
  how: string,
  times: number,
  route: Route = signOuts[0]!,
  again?: SignOutOptions["again"],
): Promise<{ wrong: string }> {
  const wrong: string[] = [];
  const before = async (jar: Jar) => {
    for (let i = 0; i < times; i++) {
      wrong.push(...(await watch(jar, how, { mayHoldTwice: leavesHostOnly(how) })).wrong);
    }
  };
  const result = await signOut(sessions, lines, route, { before, again });
  return { wrong: [...wrong, result.wrong].filter(Boolean).join("; ") };
}

/**
 * Two sessions of each of `kinds`, stored in each of the ways given, and each in each place. They
 * are of one person, or with `apart` of two, and their tokens do not run out in the same second.
 */
export async function everyPair(kinds: Kind[], shapes: Record<string, SessionOptions>, apart = false): Promise<Case[]> {
  const every = (id: string, exp: SessionOptions, user?: string) =>
    Promise.all(kinds.flatMap((kind) =>
      Object.entries(shapes).map(async ([shape, size]) => ({
        what: `${kind} ${shape}`,
        session: await supabase.issue(id, kind, { user, ...exp, ...size }),
      })),
    ));
  const [first, second] = [await every("a", {}), await every("b", { life: 3500, ago: 75 }, apart ? "user-of-b" : undefined)];
  return first.flatMap((a) => second.flatMap((b) => [["", DOMAIN], [DOMAIN, ""]].map(([placeA = "", placeB = ""]) => ({
    what: `${a.what} of the ${placeA ? "domain" : "host"}, then ${b.what}`,
    sessions: [a.session, b.session],
    lines: [...linesOf(a.session.cookies, placeA), ...linesOf(b.session.cookies, placeB)],
  }))));
}

export const RENEWALS = 20;

/**
 * Makes a visit an hour, each of which renews the session, and signs out: says what was wrong and how
 * the header went. `mayAdd` is what the header may take over what the browser sent.
 */
export async function renewals(
  { sessions, lines }: Pick<Case, "sessions" | "lines">,
  how: string,
  i: number,
  mayAdd = MAX_KEPT_LENGTH,
) {
  const wrong: string[] = [];
  const sizes: number[] = [];
  const start = Date.now();
  await forgetKeys(); // Or no visit would lack them: those of the last case came twenty hours from now.
  const before = async (jar: Jar) => {
    for (let n = 0; n < RENEWALS; n++) {
      const { wrong: ofVisit, header } = await watch(jar, how, { mayHoldTwice: leavesHostOnly(how) });
      if (n === 0) sizes.push(header[0]);
      sizes.push(header[1]);
      if (ofVisit.length > 0) wrong.push(`visit ${n}: ${ofVisit}`);
      mock.timers.tick(HOUR);
    }
  };
  const result = await signOut(sessions, lines, signOuts[i % 2]!, { before, again: "families" });
  mock.timers.setTime(start);
  const [sent = 0, ...rest] = sizes;
  // The tokens keep their length here, so the renewed session does not grow. What is kept took more in
  // the session cookies it came in, except where those stay.
  if (Math.max(...rest) > sent + mayAdd) wrong.push(`grew: ${sizes}`);
  // Once each session has been renewed, no visit adds a character. The first may only be of a live one,
  // and what the second keeps of the session that stays is gone with the third.
  if (rest.slice(2).some((size, n) => size > rest[n + 1]!)) wrong.push(`rises: ${sizes}`);
  return { wrong: [...wrong, result.wrong].filter(Boolean).join("; "), sizes };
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
