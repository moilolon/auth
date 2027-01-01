import { parseAllowedHosts } from "./config.ts";

export interface SafeNextOptions {
  /**
   * Exact hosts (`name` or `name:port`). Defaults to `AUTH_ALLOWED_HOSTS`, then the production
   * list.
   */
  allowedHosts?: readonly string[];
}

const PLACEHOLDER = "http://relative.invalid";

/**
 * The hosts the sign-in may send a visitor back to: `AUTH_ALLOWED_HOSTS`, or the production list.
 */
export function allowedHosts(env: Record<string, string | undefined> = process.env): string[] {
  return parseAllowedHosts(env.AUTH_ALLOWED_HOSTS);
}

/**
 * Lets a return URL through only if its host is on the list; returns it normalised, or `null`.
 *
 * Accepted: an absolute `https` URL whose host is exactly on the list (`http` only for
 * `localhost`), and a path of this same site (`/x`). Everything else is `null`: `//host`,
 * `\` anywhere, control characters and spaces (browsers strip them and read what is left),
 * other schemes (`javascript:`), credentials in the URL, a host that merely starts or ends like a
 * listed one, a subdomain that is not listed, and a bare `host/path`.
 */
export function safeNext(url: string | null | undefined, options: SafeNextOptions = {}): string | null {
  if (typeof url !== "string" || url === "") return null;
  if (/[\u0000-\u0020\u007f\\]/.test(url)) return null;

  if (url.startsWith("/")) {
    if (url.startsWith("//")) return null;
    let parsed: URL;
    try {
      parsed = new URL(url, PLACEHOLDER);
    } catch {
      return null;
    }
    if (parsed.origin !== PLACEHOLDER) return null;
    const result = parsed.pathname + parsed.search + parsed.hash;
    // Removing dot segments can leave `//host` (`/.//evil.com`): check what comes out, not what
    // went in.
    if (result.startsWith("//") || result.startsWith("/\\")) return null;
    return result;
  }

  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  const secure = parsed.protocol === "https:";
  const localhost = parsed.protocol === "http:" && parsed.hostname === "localhost";
  if (!secure && !localhost) return null;
  if (parsed.username || parsed.password) return null;
  const hosts = options.allowedHosts ?? allowedHosts();
  if (!hosts.includes(parsed.host)) return null;
  return parsed.href;
}

/**
 * The origin, if it is exactly that of a host on the list (`https://host`, or `http://localhost:port` when listed);
 * `null` otherwise, also for `"null"`, which a page with no referrer sends. For a site to say who may read an answer
 * asked for with credentials, or whether a form was posted from one of the sites.
 */
export function allowedOrigin(origin: string | null | undefined, options: SafeNextOptions = {}): string | null {
  if (!origin) return null;
  const url = safeNext(origin, options);
  return url && URL.canParse(url) && new URL(url).origin === origin ? origin : null;
}
