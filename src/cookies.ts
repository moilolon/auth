import { readCookieConfig, type AuthConfig } from "./config.ts";

export interface SessionCookieOptions {
  domain?: string;
  path: string;
  httpOnly: true;
  secure: boolean;
  sameSite: "lax";
  maxAge: number;
}

// The session lives as long as @supabase/ssr's own default (400 days, the most browsers keep).
const MAX_AGE = 400 * 24 * 60 * 60;

// What follows the session cookie's name in the PKCE verifiers: the current one, one per recent
// flow and the index of those, each whole or in chunks.
const VERIFIER_SUFFIX = /^-(?:flows?-(?:[A-Za-z0-9_-]+-)?)?code-verifier(?:\.\d+)?$/;

/**
 * The session cookie of a project, as supabase-js names it: its ref is the first label of the
 * URL's host.
 */
export const sessionCookieName = (supabaseUrl: string): string =>
  `sb-${new URL(supabaseUrl).hostname.split(".")[0]}-auth-token`;

/** Whether it is the session cookie of this project, or one of its chunks (`.0`, `.1`…). */
export function isSessionCookie(name: string, supabaseUrl: string): boolean {
  const session = sessionCookieName(supabaseUrl);
  return name.startsWith(session) && /^(\.\d+)?$/.test(name.slice(session.length));
}

/**
 * Where a visit keeps a session it takes from the session cookies (`settle.ts`), until a sign-out
 * revokes it: a name of its own for each, whole or in chunks. supabase-js does not read it.
 */
export const keptCookieName = (id: string, supabaseUrl: string): string => `${sessionCookieName(supabaseUrl)}-kept-${id}`;

/** Says that a visit left a session out of those it kept. No `id` of a session is as short. */
export const NOT_ALL_KEPT = "more";

/**
 * What a sign-out leaves for as long as the access tokens it found last, and an hour at least: the `session_id` of
 * each session it signed out, and no token. A visit that was still running may write its cookies after the sign-out,
 * and its token would be good until it runs out.
 */
export const signedOutCookieName = (supabaseUrl: string): string => `${sessionCookieName(supabaseUrl)}-signed-out`;

/**
 * What a sign-in leaves: its `session_id`, and no token. Every host reads
 * that session while the browser has it, whatever cookie of its own it has and whatever a visit that was
 * running writes after the sign-in. The next one writes its own over it, so the browser has the last,
 * whatever the clocks of the hosts say. A sign-out removes it.
 */
export const signedInCookieName = (supabaseUrl: string): string => `${sessionCookieName(supabaseUrl)}-signed-in`;

/**
 * Which session a host goes on with when the one of the domain is of somebody else: its `session_id`, a
 * dot and what `signedInCookieName` had then, and no token. A cookie of the host alone, in place of the session
 * cookie it had there, which said the same (`settling` in `settle.ts`). Of no use once the browser does not
 * have that session, or when somebody signs in later in any host.
 */
export const personCookieName = (supabaseUrl: string): string => `${sessionCookieName(supabaseUrl)}-person`;

/**
 * The marks (`tagOf`) of the refresh tokens Supabase said it will never take, and no token. A visit does not ask it for
 * one of them again. It lasts as long as the cookie that keeps such a session; a sign-out removes it, and asks.
 */
export const neverCookieName = (supabaseUrl: string): string => `${sessionCookieName(supabaseUrl)}-never`;

/** Whether it is one `keptCookieName` gives, or one of its chunks. */
export function isKeptCookie(name: string, supabaseUrl: string): boolean {
  const start = keptCookieName("", supabaseUrl);
  return name.startsWith(start) && /^[\w-]+(\.\d+)?$/.test(name.slice(start.length));
}

/**
 * Whether it is a verifier of this project. Another project's, on a host that shares cookies
 * (`localhost` across ports), is not.
 */
export function isVerifierCookie(name: string, supabaseUrl: string): boolean {
  const session = sessionCookieName(supabaseUrl);
  return name.startsWith(session) && VERIFIER_SUFFIX.test(name.slice(session.length));
}

/**
 * What removes a cookie written with `cookieOptions`: the same name, domain and path, expired.
 * `Expires` as well as `Max-Age=0`: when a route also writes through `cookies()`, Next.js merges
 * both and drops a `Max-Age` of 0, which would leave the cookie there with an empty value.
 */
export function cookieRemoval(name: string, config: Pick<AuthConfig, "cookieDomain" | "secureCookies">) {
  return { name, value: "", options: { ...cookieOptions(config), maxAge: 0, expires: new Date(0) } };
}

/**
 * The name under which the removal of the cookie of the host alone is written: the same one and a
 * space. Next.js keeps one cookie per name, in `response.cookies`, in `cookies()` and when it
 * merges both, and that removal and the one with the domain have to reach the browser together. The
 * space makes them two names for Next.js and one for the browser: RFC 6265, section 5.2, has it
 * remove the whitespace around the name of a `Set-Cookie`. Tried in Chrome, Edge and Brave. The
 * case `test =3` of the web platform test `cookies/name/name.html` passes in Firefox 162; Safari
 * 27.3 fails that whole file for cookies left by other tests, but reports this one as `test=3`. Not
 * verified on a device with Safari. It is only good for a removal, never for a value.
 */
export const hostOnlyName = (name: string): string => `${name} `;

/**
 * With `AUTH_COOKIE_DOMAIN`, what removes the cookie of the same name that belongs to the host
 * alone (written before the domain was set): for the browser it is another cookie. None without a
 * domain, where `cookieRemoval` is already that one.
 */
export function hostOnlyRemovals(names: string[], config: Pick<AuthConfig, "cookieDomain" | "secureCookies">) {
  if (!config.cookieDomain) return [];
  return names.map((name) => cookieRemoval(hostOnlyName(name), { ...config, cookieDomain: undefined }));
}

/**
 * The options of every session cookie, set explicitly because @supabase/ssr does not make the
 * cookie `httpOnly` by itself.
 *
 * - `httpOnly`: JavaScript in the page cannot read the session.
 * - `sameSite=lax`: the cookie travels on a top-level navigation from another site (the return
 *   from the sign-in), never on a cross-site subrequest.
 * - `secure`: always, except in `next dev` on the site's own host (no `AUTH_COOKIE_DOMAIN`),
 *   where the page is plain `http` and some browsers (Safari) drop a `Secure` cookie there.
 *   Previews and `next start` on `localhost` are `https` or a secure context, so they keep it.
 * - `domain`: `AUTH_COOKIE_DOMAIN` when set (Production: the whole domain); otherwise none, so
 *   the cookie belongs to the host that set it, which is what a preview and `localhost` need.
 */
export function cookieOptions(
  config: Pick<AuthConfig, "cookieDomain" | "secureCookies">,
): SessionCookieOptions {
  return {
    ...(config.cookieDomain ? { domain: config.cookieDomain } : {}),
    path: "/",
    httpOnly: true,
    secure: config.secureCookies,
    sameSite: "lax",
    maxAge: MAX_AGE,
  };
}

export type SharedCookieOptions = Omit<SessionCookieOptions, "httpOnly">;

/**
 * The options of a cookie of its own that a site shares as the session is shared: the `domain`, `secure`, `sameSite`,
 * `path` and `maxAge` of `cookieOptions`, by `AUTH_COOKIE_DOMAIN` and `NODE_ENV`. Not `httpOnly`: the site says whether
 * JavaScript may read its cookie, and writes over any of the others (`{ ...sharedCookieOptions(), path: "/auth" }`).
 */
export function sharedCookieOptions(config: Pick<AuthConfig, "cookieDomain" | "secureCookies"> = readCookieConfig()): SharedCookieOptions {
  const { httpOnly: _, ...options } = cookieOptions(config);
  return options;
}

export interface CookieRemovalOptions {
  /** The path the cookie was written with; `/` when not given. */
  path?: string;
  /** Whether the removal says `HttpOnly`, as the cookie did. */
  httpOnly?: boolean;
}

/**
 * What removes a cookie of a site written with `sharedCookieOptions`, as `cookieRemoval` and `hostOnlyRemovals` remove
 * those of the session: with `AUTH_COOKIE_DOMAIN`, first the one of the host alone (under `hostOnlyName`) and then the
 * one of the domain; without it, the only one there is.
 */
export function sharedCookieRemovals(
  name: string,
  { path = "/", httpOnly = false }: CookieRemovalOptions = {},
  config: Pick<AuthConfig, "cookieDomain" | "secureCookies"> = readCookieConfig(),
) {
  return [...hostOnlyRemovals([name], config), cookieRemoval(name, config)].map((removal) => {
    const { httpOnly: _, ...options } = removal.options;
    return { ...removal, options: { ...options, path, ...(httpOnly ? { httpOnly } : {}) } };
  });
}
