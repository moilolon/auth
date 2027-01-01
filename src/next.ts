// The Next.js side: the clients bound to a request, `updateSession`, `getSession` and
// `requireRole`. The logic is in the other files and takes what it needs as arguments, so the
// tests run it without a Next.js server. Imports end in `.js` because `next` has no `exports`
// map: Node's ES modules need the full file name. `next/navigation` cannot: Turbopack fails to
// build a route that imports it with the extension. So it is `#next/navigation`, which
// `package.json` resolves without it for Next's server code (the `react-server` condition) and
// with it for Node.
import type { SupabaseClient } from "@supabase/supabase-js";
import { cookies, headers } from "next/headers.js";
import { redirect } from "#next/navigation";
import { NextResponse, type NextRequest } from "next/server.js";
import { createSessionClient, MAX_SESSIONS, type ClientDeps, type CookieStore, type CookieToSet } from "./client.ts";
import { readConfig } from "./config.ts";
import { cookieRemoval, hostOnlyRemovals, isKeptCookie, isSessionCookie, isVerifierCookie, keptCookieName, NOT_ALL_KEPT, sharedCookieRemovals, signedInCookieName, type CookieRemovalOptions } from "./cookies.ts";
import { lengthOf } from "./keep.ts";
import { isRefreshable } from "./matcher.ts";
import { refusalHeader } from "./refusal.ts";
import { assertAbsoluteNext, loginRedirectUrl, readSession, readVisitor, requireRoleWith, UNKNOWN, type Session, type Visitor } from "./session.ts";
import { distinct, keptCookiesOf, keptSessions, readStoredSession, storedSessions, type Cookie } from "./stored-session.ts";

/**
 * The request header `updateSession` fills with the URL asked for, so `requireRole` can send it as
 * `?next=`.
 */
export const NEXT_HEADER = "x-moilolon-next";

/**
 * The request header `updateSession` sets when Supabase did not answer in time and it could not
 * verify the visitor, so that the page does not wait for it again. It can only deny: it carries no
 * session, and `getSession` and `requireRole` answer «no session» when they see it.
 */
export const UNREACHABLE_HEADER = "x-moilolon-auth-unreachable";

/**
 * The request header `updateSession` sets when the renewal of a token did not answer in time and
 * the token, still valid, was verified. It only keeps the clients of this request from trying that
 * renewal again: each one still verifies the token, and an expired one is no session.
 */
export const SKIP_RENEWAL_HEADER = "x-moilolon-auth-skip-renewal";

/**
 * The request header `updateSession` sets when Supabase refused a renewal and did not say that the session is over (a
 * hook, a 429, a 5xx…), with that answer (`refusalHeader`). A client that wants the same renewal goes on as if it had
 * asked and got it, except to sign out, and for two time limits. It names the session and its refresh token by a hash,
 * so it says nothing of another one.
 */
export const REFUSED_HEADER = "x-moilolon-auth-refused";

// Under either of the first two, a token that still wants a renewal is one whose renewal already failed in
// `proxy.ts`, and a client uses it as it is. `getSession` and `requireRole` never get here under
// `UNREACHABLE_HEADER`, but a sign-out does: with an expired token it has to renew it first, or
// nothing would be revoked at Supabase, which may be answering again by now.
function skipsRenewal(incoming: Pick<Headers, "has">): ClientDeps["skipRenewal"] {
  if (incoming.has(SKIP_RENEWAL_HEADER)) return true;
  return incoming.has(UNREACHABLE_HEADER) ? "unexpired" : false;
}

/** What `updateSession` told the clients of this request. */
const toldBy = (incoming: Headers): ClientDeps => ({ skipRenewal: skipsRenewal(incoming), told: incoming.get(REFUSED_HEADER) ?? undefined });

function writeCookies(response: NextResponse, list: Iterable<CookieToSet>): void {
  for (const { name, value, options } of list) response.cookies.set(name, value, options);
}

/**
 * The Supabase client for server components, server actions and route handlers that only read
 * the session. In a server component the cookies cannot be written; the `proxy.ts` of the site
 * renews the token before the page runs, so a write that is refused is ignored. To sign out in
 * a route, use `createRouteClient`: this one does not see what is written on the response.
 */
export async function createClient(): Promise<SupabaseClient> {
  const config = readConfig();
  const jar = await cookies();
  const incoming = await headers();
  const store: CookieStore = {
    getAll: () => jar.getAll(),
    setAll: (list) => {
      try {
        for (const { name, value, options } of list) jar.set(name, value, options);
        return true;
      } catch {
        return false; // A server component: see above.
      }
    },
    seen: async () => [parseCookieHeader(incoming.get("cookie"))],
    target: jar,
    keepsHostOnly: true,
  };
  return createSessionClient(config, store, toldBy(incoming)).client;
}

/**
 * The Supabase client for a route handler that signs someone in or out (the callback, the
 * logout): reads the request's cookies, and what `response` already changes in them, and writes the
 * session onto `response`, with the cache headers @supabase/ssr asks for. Build the response
 * first, return that same one.
 */
export function createRouteClient(request: NextRequest | Request, response: NextResponse): SupabaseClient {
  const config = readConfig();
  const sent = parseCookieHeader(request.headers.get("cookie"));
  const store: CookieStore = {
    // As the browser will have them: another client of this route may have written on the response.
    getAll: () => {
      const now = new Map<string, string>();
      // Of a name sent twice (with the domain and of the host alone), the last one, which is what
      // `proxy.ts` and `cookies()` read.
      for (const { name, value } of [...sent, ...response.cookies.getAll()]) now.set(name, value);
      return [...now].filter(([, value]) => value !== "").map(([name, value]) => ({ name, value }));
    },
    setAll: (list, extraHeaders) => {
      writeCookies(response, list);
      for (const [key, value] of Object.entries(extraHeaders)) response.headers.set(key, value);
    },
    // `cookies()` has what `getSession`, `requireRole` or `createClient` renewed before in this
    // route: Next.js adds it to the response at the end, except for the names it already has.
    seen: async () => {
      try {
        return [(await cookies()).getAll(), sent];
      } catch {
        return [sent]; // Not inside a request of Next.js.
      }
    },
    target: response,
  };
  return createSessionClient(config, store, toldBy(request.headers)).client;
}

/**
 * Removes the PKCE verifiers the request carries, for the callback of the sign-in: call it on the
 * response it returns, however the sign-in ended (a cancel or an error never reaches Supabase,
 * which leaves them in the browser). Call it after `exchangeCodeForSession`, so that its removal
 * is the one that stays. The session cookies are not touched.
 */
export function clearVerifiers(request: NextRequest | Request, response: NextResponse): void {
  const config = readConfig();
  const names = parseCookieHeader(request.headers.get("cookie"))
    .map(({ name }) => name)
    .filter((name) => isVerifierCookie(name, config.supabaseUrl));
  writeCookies(response, [...hostOnlyRemovals(names, config), ...names.map((name) => cookieRemoval(name, config))]);
}

/**
 * Removes a cookie of the site's own that it wrote with `sharedCookieOptions`, as the package removes those of the
 * session: with `AUTH_COOKIE_DOMAIN`, the one of the host alone, which a browser may keep from before the domain was
 * set, and the one of the domain; without it, the only one there is. Whatever `response` held under that name is
 * written over, and a value set after this call under the same name stays, beside the removal of the host alone.
 */
export function removeCookie(response: NextResponse, name: string, options: CookieRemovalOptions = {}): void {
  writeCookies(response, sharedCookieRemovals(name, options));
}

function parseCookieHeader(header: string | null): Cookie[] {
  if (!header) return [];
  return header
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const at = part.indexOf("=");
      const name = at === -1 ? part : part.slice(0, at);
      const value = at === -1 ? "" : part.slice(at + 1);
      try {
        return { name, value: decodeURIComponent(value) };
      } catch {
        return { name, value };
      }
    });
}

/**
 * What a site calls from its `proxy.ts` to renew the token before the page runs. Return what it
 * returns. It renews on the request too, so the page in this same request sees the new token
 * and does not spend the already-rotated refresh token again, and it copies onto the response
 * the cookies and the cache headers @supabase/ssr asks for. A refresh that fails for a 429 or
 * the network leaves the cookie as it was.
 */
export async function updateSession(request: NextRequest, deps: ClientDeps = {}): Promise<NextResponse> {
  const requestHeaders = new Headers(request.headers);
  // Always overwritten: what the visitor sent in this header is never trusted.
  requestHeaders.set(NEXT_HEADER, request.nextUrl.href);
  // Deleted on every request: only what is set below reaches the page.
  requestHeaders.delete(UNREACHABLE_HEADER);
  requestHeaders.delete(SKIP_RENEWAL_HEADER);
  requestHeaders.delete(REFUSED_HEADER);
  let response = NextResponse.next({ request: { headers: requestHeaders } });
  if (!isRefreshable(request.nextUrl.pathname)) return response;

  // supabase-js writes in several goes (a rejected session: each pending verifier, their index and
  // then the rest) and each one builds the response again, so what was written before is kept here:
  // those cookies are already off the request, and no later code could remove them.
  const config = readConfig();
  const written = new Map<string, CookieToSet>();
  const writtenHeaders: Record<string, string> = {};
  // `request.cookies` keeps the last cookie of each name, and renewing or removing the session it
  // reads also removes the cookies of another one stored in another way (one whole, one in chunks).
  // A sign-out in the page has to know of every session the browser sent, so the ones that are not the
  // one left go on as a visit keeps them, each in a cookie of its own: the chunks as they came would be
  // put together with the ones of the renewed session. So do the ones a visit before had kept: this one may have
  // no room for all of them, and the page is the last to know. Not the ones Supabase said are over, or gave
  // another one for. All that take no more than what the browser sent, as each one is shorter kept than in
  // its own cookie: only planted chunks, of which a few make thousands, may leave some out, and then a mark
  // makes the sign-out say so. The names that are no longer there go on empty, for the sign-out to remove them all: Next.js
  // drops the ones it cannot decode.
  const all = parseCookieHeader(request.headers.get("cookie"));
  const sent = all.filter(({ name }) => isSessionCookie(name, config.supabaseUrl));
  const sentKept = all.filter(({ name }) => isKeptCookie(name, config.supabaseUrl));
  const forwardedCookies = async () => {
    const now = readStoredSession(request.cookies.getAll(), config.supabaseUrl);
    const known = [...state.done, ...(now ? [now] : [])];
    const toKeep = distinct([...storedSessions([sent], config.supabaseUrl), ...keptSessions([sentKept], config.supabaseUrl)], known);
    const kept: Cookie[] = [];
    let room = lengthOf([...sent, ...sentKept]);
    for (const [i, session] of toKeep.entries()) {
      const cookies = await keptCookiesOf(session, config.supabaseUrl);
      room -= lengthOf(cookies);
      if (i > MAX_SESSIONS && room < 0) {
        kept.push({ name: keptCookieName(NOT_ALL_KEPT, config.supabaseUrl), value: "1" });
        break;
      }
      kept.push(...cookies);
    }
    // Of two ids of the last sign-in one was planted, for this host alone: the page reads the session read here.
    const signedIn = signedInCookieName(config.supabaseUrl);
    const isRead = all.some(({ name, value }) => name === signedIn && value === now?.id);
    const rest = request.cookies.getAll().filter(({ name }) => !kept.some((one) => one.name === name))
      .map((one) => (one.name === signedIn && isRead ? { name: signedIn, value: now?.id ?? "" } : one));
    const removed = [...new Set(sent.map(({ name }) => name))].filter((name) => !request.cookies.has(name));
    return [...kept, ...rest, ...removed.map((name) => ({ name, value: "" }))].map(({ name, value }) => `${name}=${encodeURIComponent(value)}`).join("; ");
  };
  const store: CookieStore = {
    getAll: () => request.cookies.getAll(),
    seen: async () => [all],
    target: request,
    setAll: async (list: CookieToSet[], extraHeaders) => {
      for (const cookie of list) {
        written.set(cookie.name, cookie);
        // The page gets the sessions the browser sent, so it is told of this one empty: only to remove
        // it in a sign-out.
        if (cookie.name === keptCookieName(NOT_ALL_KEPT, config.supabaseUrl)) {
          if (!request.cookies.has(cookie.name)) request.cookies.set(cookie.name, "");
        } else if (cookie.value === "") request.cookies.delete(cookie.name);
        else request.cookies.set(cookie.name, cookie.value);
      }
      Object.assign(writtenHeaders, extraHeaders);
      requestHeaders.set("cookie", await forwardedCookies());
      response = NextResponse.next({ request: { headers: requestHeaders } });
      writeCookies(response, written.values());
      for (const [key, value] of Object.entries(writtenHeaders)) response.headers.set(key, value);
    },
  };
  const { client, state } = createSessionClient(config, store, { ...deps, keysWithRenewal: true });
  // Verifying the token is what renews it when it has expired. A cookie that cannot be verified
  // (a real `kid` with another `alg`, an unknown `alg`) is no session, not a 500 on every route.
  let verified = false;
  try {
    const { data, error } = await client.auth.getClaims();
    // By an older copy, the session read has run out: a sign-out of the page has to renew it, as for one not verified.
    verified = !error && !!data && !state.isByOlder;
  } catch {
    // no session
  }
  // With a verified token, only the renewal may have been missing: the page verifies the token for itself,
  // and is only told not to wait for that renewal again.
  if (state.timedOut) requestHeaders.set(verified ? SKIP_RENEWAL_HEADER : UNREACHABLE_HEADER, "1");
  const told = state.refusedRenewal && (await refusalHeader(state.refusedRenewal));
  if (told) requestHeaders.set(REFUSED_HEADER, told);
  if (state.timedOut || told) {
    // The request headers Next.js forwards are written on the response; the cookies already there
    // stay.
    const forwarded = NextResponse.next({ request: { headers: requestHeaders } });
    forwarded.headers.forEach((value, key) => response.headers.set(key, value));
  }
  return response;
}

/** Who is visiting, or `null`: from a token whose signature was verified. */
export async function getSession(): Promise<Session | null> {
  if ((await headers()).has(UNREACHABLE_HEADER)) return null;
  return readSession(await createClient());
}

/**
 * Who is visiting, as `getSession`, but telling «nobody» (`null`) from «Supabase did not say» (`UNKNOWN`): a 429, a
 * 5xx, no answer in time, here or in `proxy.ts`, or a renewal that a hook or a ban refuses. Neither is a session.
 */
export async function getVisitor(): Promise<Visitor> {
  if ((await headers()).has(UNREACHABLE_HEADER)) return UNKNOWN;
  return readVisitor(await createClient());
}

// How Next.js names, on the response of `updateSession`, the request headers the page will run with.
const FORWARDED = "x-middleware-request-";

/**
 * Who is visiting, or `null`, for a `proxy.ts` that has to know after `updateSession`, as one that sends away who may
 * not enter: from a token whose signature was verified, read as the page will read it, with the cookies and the
 * headers `updateSession` left for it on `response`, so nothing is asked of Supabase that the page would not ask.
 * What it writes goes on `response`. It lets nobody in by itself: the page checks again (`requireRole`).
 */
export async function sessionOf(request: NextRequest | Request, response: NextResponse): Promise<Session | null> {
  const forwarded = new Headers(
    [...response.headers].filter(([name]) => name.startsWith(FORWARDED)).map(([name, value]): [string, string] => [name.slice(FORWARDED.length), value]),
  );
  if (forwarded.has(UNREACHABLE_HEADER)) return null;
  try {
    return await readSession(createRouteClient(new Request(request.url, { headers: forwarded }), response));
  } catch {
    return null; // The site is not configured: no session, not a 500 on every route.
  }
}

/**
 * The session, if it has the role, or one of them; for a page or a route. No session redirects to the sign-in
 * with `?next=` (the page asked for, when the site's `proxy.ts` ran on it, or `options.next`, which
 * must be an absolute URL); a session with another role, or none, redirects to the «no access» page. An
 * empty list lets nobody in.
 */
export async function requireRole(role: string | readonly string[], options: { next?: string } = {}): Promise<Session> {
  const config = readConfig();
  const incoming = await headers();
  const next = options.next === undefined ? incoming.get(NEXT_HEADER) : assertAbsoluteNext(options.next);
  if (incoming.has(UNREACHABLE_HEADER)) return redirect(loginRedirectUrl(config, next));
  return requireRoleWith(await createClient(), role, { config, next, redirect });
}
