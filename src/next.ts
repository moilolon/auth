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
import { createSessionClient, type ClientDeps, type CookieStore, type CookieToSet } from "./client.ts";
import { readConfig, type AuthConfig } from "./config.ts";
import { cookieRemoval, hostOnlyRemovals, isVerifierCookie } from "./cookies.ts";
import { isRefreshable } from "./matcher.ts";
import { assertAbsoluteNext, loginRedirectUrl, readSession, requireRoleWith, type Session } from "./session.ts";

/** The request header `updateSession` fills with the URL asked for, so `requireRole` can send it as `?next=`. */
export const NEXT_HEADER = "x-moilolon-next";

/**
 * The request header `updateSession` sets when Supabase did not answer in time and it could not
 * verify the visitor, so that the page does not wait for it again. It can only deny: it carries no session, and
 * `getSession` and `requireRole` answer «no session» when they see it.
 */
export const UNREACHABLE_HEADER = "x-moilolon-auth-unreachable";

/**
 * The request header `updateSession` sets when the renewal of a token did not answer in time and
 * the token, still valid, was verified. It only keeps the clients of this request from trying that
 * renewal again: each one still verifies the token, and an expired one is no session.
 */
export const SKIP_RENEWAL_HEADER = "x-moilolon-auth-skip-renewal";

// Under either header, a token that still wants a renewal is one whose renewal already failed in
// `proxy.ts`, and a client uses it as it is. `getSession` and `requireRole` never get here under
// `UNREACHABLE_HEADER`, but a sign-out does: with an expired token it has to renew it first, or
// nothing would be revoked at Supabase, which may be answering again by now.
function skipsRenewal(incoming: Pick<Headers, "has">): ClientDeps["skipRenewal"] {
  if (incoming.has(SKIP_RENEWAL_HEADER)) return true;
  return incoming.has(UNREACHABLE_HEADER) ? "unexpired" : false;
}

// Whether it removes the cookie of the host alone while the package's cookies have a domain.
const isHostOnlyRemoval = (value: string, domain: unknown, config: AuthConfig) =>
  value === "" && !domain && config.cookieDomain !== undefined;

// Writes the cookies on a response. `response.cookies` keeps one cookie per key, and rewrites every
// `Set-Cookie` from them on each write, so a removal of the host-only cookie goes under a key of
// its own, with the real name in the options, or the one with the domain would replace it. It is
// left out when the name is already on the response: it would come last there, and where Next.js
// merges by name (a route that also writes through `cookies()`) the last one is the one it keeps.
function writeCookies(response: NextResponse, list: Iterable<CookieToSet>, config: AuthConfig): void {
  for (const { name, value, options } of list) {
    if (!isHostOnlyRemoval(value, options.domain, config)) response.cookies.set(name, value, options);
    else if (!response.cookies.has(name)) response.cookies.set(`${name}!host-only`, value, { ...options, name });
  }
}

/**
 * The Supabase client for server components, server actions and route handlers that only read
 * the session. In a server component the cookies cannot be written; the `proxy.ts` of the site
 * renews the token before the page runs, so a write that is refused is ignored. To sign out, use
 * `createRouteClient`: `cookies()` keeps one cookie per name, so here a sign-out cannot also remove
 * a cookie of the host alone when there is an `AUTH_COOKIE_DOMAIN`.
 */
export async function createClient(): Promise<SupabaseClient> {
  const config = readConfig();
  const jar = await cookies();
  const store: CookieStore = {
    getAll: () => jar.getAll(),
    setAll: (list) => {
      try {
        for (const { name, value, options } of list) {
          // It would hide the session from the client, and the removal with the domain replaces it.
          if (isHostOnlyRemoval(value, options.domain, config)) continue;
          jar.set(name, value, options);
        }
      } catch {
        // A server component: see above.
      }
    },
  };
  const skipRenewal = skipsRenewal(await headers());
  return createSessionClient(config, store, { skipRenewal }).client;
}

/**
 * The Supabase client for a route handler that signs someone in or out (the callback, the
 * logout): reads the request's cookies, and what `response` already changes in them, and writes the
 * session onto `response`, with the cache headers @supabase/ssr asks for. Build the response
 * first, return that same one.
 */
export function createRouteClient(request: NextRequest | Request, response: NextResponse): SupabaseClient {
  const config = readConfig();
  const store: CookieStore = {
    // As the browser will have them: another client of this route may have written on the response.
    getAll: () => {
      const now = new Map<string, string>();
      for (const { name, value } of parseCookieHeader(request.headers.get("cookie"))) {
        // Sent twice (with the domain and of the host alone), supabase-js reads the first.
        if (!now.has(name)) now.set(name, value);
      }
      for (const { name, value, domain } of response.cookies.getAll()) {
        if (value !== "") now.set(name, value);
        else if (!isHostOnlyRemoval(value, domain, config)) now.delete(name);
      }
      return [...now].map(([name, value]) => ({ name, value }));
    },
    setAll: (list, extraHeaders) => {
      writeCookies(response, list, config);
      for (const [key, value] of Object.entries(extraHeaders)) response.headers.set(key, value);
    },
    // What `getSession` or `createClient` renewed before in this route: Next.js adds it to the
    // response at the end, except for the names the response already has.
    alsoWritten: async () => {
      try {
        return (await cookies()).getAll().map(({ name }) => name);
      } catch {
        return []; // Not inside a request of Next.js.
      }
    },
  };
  const skipRenewal = skipsRenewal(request.headers);
  return createSessionClient(config, store, { skipRenewal }).client;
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
  writeCookies(response, [...hostOnlyRemovals(names, config), ...names.map((name) => cookieRemoval(name, config))], config);
}

function parseCookieHeader(header: string | null): { name: string; value: string }[] {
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
  let response = NextResponse.next({ request: { headers: requestHeaders } });
  if (!isRefreshable(request.nextUrl.pathname)) return response;

  // supabase-js writes in several goes (a rejected session: each pending verifier, their index and
  // then the rest) and each one builds the response again, so what was written before is kept here:
  // those cookies are already off the request, and no later code could remove them.
  const config = readConfig();
  const written = new Map<string, CookieToSet>();
  const writtenHeaders: Record<string, string> = {};
  const store: CookieStore = {
    getAll: () => request.cookies.getAll(),
    setAll: (list: CookieToSet[], extraHeaders) => {
      for (const cookie of list) {
        if (cookie.value === "") request.cookies.delete(cookie.name);
        else request.cookies.set(cookie.name, cookie.value);
        const hostOnly = isHostOnlyRemoval(cookie.value, cookie.options.domain, config);
        written.set(hostOnly ? `${cookie.name}!host-only` : cookie.name, cookie);
      }
      Object.assign(writtenHeaders, extraHeaders);
      requestHeaders.set("cookie", request.headers.get("cookie") ?? "");
      response = NextResponse.next({ request: { headers: requestHeaders } });
      writeCookies(response, written.values(), config);
      for (const [key, value] of Object.entries(writtenHeaders)) response.headers.set(key, value);
    },
  };
  const { client, state } = createSessionClient(config, store, { ...deps, keysWithRenewal: true });
  // Verifying the token is what renews it when it has expired. A cookie that cannot be verified
  // (a real `kid` with another `alg`, an unknown `alg`) is no session, not a 500 on every route.
  let verified = false;
  try {
    const { data, error } = await client.auth.getClaims();
    verified = !error && !!data;
  } catch {
    // no session
  }
  // With a verified token, the call that ran out of time can only be the renewal: the page verifies
  // the token for itself, and is only told not to wait for that renewal again.
  if (state.timedOut) {
    requestHeaders.set(verified ? SKIP_RENEWAL_HEADER : UNREACHABLE_HEADER, "1");
    // The request headers Next.js forwards are written on the response; the cookies already there stay.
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
 * The session, if it has the role; for a page or a route. No session redirects to the sign-in
 * with `?next=` (the page asked for, when the site's `proxy.ts` ran on it, or `options.next`, which must be an absolute URL);
 * a session without the role redirects to the «no access» page.
 */
export async function requireRole(role: string, options: { next?: string } = {}): Promise<Session> {
  const config = readConfig();
  const incoming = await headers();
  const next = options.next === undefined ? incoming.get(NEXT_HEADER) : assertAbsoluteNext(options.next);
  if (incoming.has(UNREACHABLE_HEADER)) return redirect(loginRedirectUrl(config, next));
  return requireRoleWith(await createClient(), role, { config, next, redirect });
}
