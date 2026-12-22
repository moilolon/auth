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
import { readConfig } from "./config.ts";
import { cookieRemoval, isVerifierCookie } from "./cookies.ts";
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
 * The Supabase client for server components, server actions and route handlers that only read
 * the session. In a server component the cookies cannot be written; the `proxy.ts` of the site
 * renews the token before the page runs, so a write that is refused is ignored.
 */
export async function createClient(): Promise<SupabaseClient> {
  const jar = await cookies();
  const store: CookieStore = {
    getAll: () => jar.getAll(),
    setAll: (list) => {
      try {
        for (const { name, value, options } of list) jar.set(name, value, options);
      } catch {
        // A server component: see above.
      }
    },
  };
  return createSessionClient(readConfig(), store).client;
}

/**
 * The Supabase client for a route handler that signs someone in or out (the callback, the
 * logout): reads the request's cookies and writes the session onto `response`, with the cache
 * headers @supabase/ssr asks for. Build the response first, return that same one.
 */
export function createRouteClient(request: NextRequest | Request, response: NextResponse): SupabaseClient {
  const store: CookieStore = {
    getAll: () => parseCookieHeader(request.headers.get("cookie")),
    setAll: (list, extraHeaders) => {
      for (const { name, value, options } of list) response.cookies.set(name, value, options);
      for (const [key, value] of Object.entries(extraHeaders)) response.headers.set(key, value);
    },
  };
  return createSessionClient(readConfig(), store).client;
}

/**
 * Removes the PKCE verifiers the request carries, for the callback of the sign-in: call it on the
 * response it returns, however the sign-in ended (a cancel or an error never reaches Supabase,
 * which leaves them in the browser). Call it after `exchangeCodeForSession`, so that its removal
 * is the one that stays. The session cookies are not touched.
 */
export function clearVerifiers(request: NextRequest | Request, response: NextResponse): void {
  const config = readConfig();
  for (const { name } of parseCookieHeader(request.headers.get("cookie"))) {
    if (!isVerifierCookie(name, config.supabaseUrl)) continue;
    const removal = cookieRemoval(name, config);
    response.cookies.set(removal.name, removal.value, removal.options);
  }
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
  let response = NextResponse.next({ request: { headers: requestHeaders } });
  if (!isRefreshable(request.nextUrl.pathname)) return response;

  const store: CookieStore = {
    getAll: () => request.cookies.getAll(),
    setAll: (list: CookieToSet[], extraHeaders) => {
      for (const { name, value, options } of list) {
        if (value === "") request.cookies.delete(name);
        else request.cookies.set(name, value);
      }
      requestHeaders.set("cookie", request.headers.get("cookie") ?? "");
      response = NextResponse.next({ request: { headers: requestHeaders } });
      for (const { name, value, options } of list) response.cookies.set(name, value, options);
      for (const [key, value] of Object.entries(extraHeaders)) response.headers.set(key, value);
    },
  };
  const { client, state } = createSessionClient(readConfig(), store, deps);
  // Verifying the token is what renews it when it has expired. A cookie that cannot be verified
  // (a real `kid` with another `alg`, an unknown `alg`) is no session, not a 500 on every route.
  let verified = false;
  try {
    const { data, error } = await client.auth.getClaims();
    verified = !error && !!data;
  } catch {
    // no session
  }
  // With a verified token (a renewal that timed out while the old one is still valid) nothing
  // is said: the page verifies for itself.
  if (!verified && state.timedOut) {
    requestHeaders.set(UNREACHABLE_HEADER, "1");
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
