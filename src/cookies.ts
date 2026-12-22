import type { AuthConfig } from "./config.ts";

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

// `sb-<project ref>-auth-token`, and its chunks `.0`, `.1`…
const SESSION_COOKIE = /^sb-.+-auth-token(\.\d+)?$/;
// The PKCE verifiers beside it: the current one, one per recent flow and the index of those.
const VERIFIER_COOKIE = /^sb-.+-auth-token-(?:flows?-(?:[A-Za-z0-9_-]+-)?)?code-verifier(?:\.\d+)?$/;

export const isSessionCookie = (name: string): boolean => SESSION_COOKIE.test(name);
export const isVerifierCookie = (name: string): boolean => VERIFIER_COOKIE.test(name);

/** What removes a cookie written with `cookieOptions`: the same name, domain and path, expired. */
export function cookieRemoval(name: string, config: Pick<AuthConfig, "cookieDomain" | "secureCookies">) {
  return { name, value: "", options: { ...cookieOptions(config), maxAge: 0 } };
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
