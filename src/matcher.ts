// What a site's proxy.ts runs on. Next.js reads `config.matcher` statically from proxy.ts, so a
// site cannot call a function there: it writes the literal list in its own proxy.ts, and this
// helper is what the package's tests (and a site's, if it wants) check that list against.

const AUTH_ROUTES = ["/login", "/auth/:path*", "/logout", "/api/session"];

export interface MatcherOptions {
  /**
   * Add the sign-in routes and `/api/session`. Default `true`; a site without them passes `false`.
   */
  authRoutes?: boolean;
}

/**
 * The matcher for a site's `proxy.ts`: its private routes (`/messages` also covers
 * `/messages/anything`), the sign-in routes and `/api/session`. Never `/`, a file such as
 * `/nav.js`, or a public page: those are served from the build with no function.
 */
export function authMatcher(privatePaths: readonly string[], options: MatcherOptions = {}): string[] {
  const own = privatePaths.map((path) => {
    if (!path.startsWith("/") || path === "/") {
      throw new Error(`authMatcher: "${path}" is not a private path (it must start with "/" and not be "/")`);
    }
    return /[:(*]/.test(path) ? path : `${path.replace(/\/$/, "")}/:path*`;
  });
  return [...own, ...(options.authRoutes === false ? [] : AUTH_ROUTES)];
}

/** Whether `updateSession` does anything for this path: never a file nor a `_next` asset. */
export function isRefreshable(pathname: string): boolean {
  if (pathname.startsWith("/_next/")) return false;
  const last = pathname.slice(pathname.lastIndexOf("/") + 1);
  return !/\.[A-Za-z0-9]+$/.test(last);
}
