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
