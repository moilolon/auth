// What a site sets in its environment, read and checked in one place. Nothing here is a secret:
// the publishable key is public by design, and the package holds no other key.

export type Env = Record<string, string | undefined>;

export interface AuthConfig {
  /** The address of the Supabase project (`SUPABASE_URL`). */
  supabaseUrl: string;
  /** Its publishable key (`SUPABASE_PUBLISHABLE_KEY`). */
  publishableKey: string;
  /** `AUTH_COOKIE_DOMAIN`, when set; otherwise the cookie belongs to the site's own host. */
  cookieDomain: string | undefined;
  /** Where the sign-in is (`AUTH_LOGIN_URL`). */
  loginUrl: string;
  /** The hosts the sign-in may send the visitor back to (`AUTH_ALLOWED_HOSTS`). */
  allowedHosts: string[];
  /** `false` only for `next dev` on the site's own host, where `secure` would break `http`. */
  secureCookies: boolean;
}

export const DEFAULT_LOGIN_URL = "https://moilolon.com/login";

// An exact list, never a wildcard on the domain: the cookie reaches everything served under it,
// but a return URL or a cross-origin answer is only for the sites listed here.
export const DEFAULT_ALLOWED_HOSTS: readonly string[] = [
  "moilolon.com",
  "portfolio.moilolon.com",
  "dashboard.moilolon.com",
];

/** The hosts of `AUTH_ALLOWED_HOSTS` (comma separated), or the default list when it is unset. */
export function parseAllowedHosts(value: string | undefined): string[] {
  const hosts = (value ?? "")
    .split(",")
    .map((host) => host.trim().toLowerCase())
    .filter(Boolean);
  if (hosts.length === 0) return [...DEFAULT_ALLOWED_HOSTS];
  for (const host of hosts) {
    // A host is `name` or `name:port`: no wildcard, scheme, path or credentials.
    if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$/.test(host)) {
      throw new Error(`AUTH_ALLOWED_HOSTS: "${host}" is not an exact host (no wildcards, no scheme)`);
    }
  }
  return hosts;
}

/**
 * Where Supabase Auth of a project is, with the slash at the end, as supabase-js makes it: `SUPABASE_URL` may
 * have a path or end in a slash.
 */
export function authUrlOf(supabaseUrl: string): string {
  const { origin, pathname } = new URL("auth/v1/", supabaseUrl.endsWith("/") ? supabaseUrl : `${supabaseUrl}/`);
  return origin + pathname;
}

/**
 * What the cookies go by, which needs nothing of Supabase: `AUTH_COOKIE_DOMAIN`, and whether this is `next dev` on
 * the site's own host.
 */
export function readCookieConfig(env: Env = process.env): Pick<AuthConfig, "cookieDomain" | "secureCookies"> {
  const cookieDomain = env.AUTH_COOKIE_DOMAIN?.trim() || undefined;
  return { cookieDomain, secureCookies: !(env.NODE_ENV === "development" && !cookieDomain) };
}

/** Where the sign-in is and who it may send back, which needs nothing of Supabase either. */
export function readAddresses(env: Env = process.env): Pick<AuthConfig, "loginUrl" | "allowedHosts"> {
  return {
    loginUrl: env.AUTH_LOGIN_URL?.trim() || DEFAULT_LOGIN_URL,
    allowedHosts: parseAllowedHosts(env.AUTH_ALLOWED_HOSTS),
  };
}

export function readConfig(env: Env = process.env): AuthConfig {
  const supabaseUrl = env.SUPABASE_URL?.trim();
  const publishableKey = env.SUPABASE_PUBLISHABLE_KEY?.trim();
  if (!supabaseUrl) throw new Error("SUPABASE_URL is not set");
  if (!publishableKey) throw new Error("SUPABASE_PUBLISHABLE_KEY is not set");
  const { cookieDomain, secureCookies } = readCookieConfig(env);
  const { loginUrl, allowedHosts } = readAddresses(env);
  return { supabaseUrl, publishableKey, cookieDomain, loginUrl, allowedHosts, secureCookies };
}
