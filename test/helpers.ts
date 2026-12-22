// Fakes for the tests: a Supabase that signs tokens with a key made here, and cookies in memory.
// Nothing touches the network.
import { stringToBase64URL } from "@supabase/ssr";
import { readConfig, type AuthConfig } from "../src/config.ts";
import type { CookieStore, CookieToSet } from "../src/client.ts";

export const SUPABASE_URL = "https://abcdefgh.supabase.co";
export const COOKIE_NAME = "sb-abcdefgh-auth-token";

export function testConfig(extra: Record<string, string> = {}): AuthConfig {
  return readConfig({ SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY: "sb_publishable_test", ...extra });
}

const b64 = (data: string | Uint8Array) =>
  typeof data === "string" ? stringToBase64URL(data) : Buffer.from(data).toString("base64url");

export interface TestKey {
  kid: string;
  privateKey: CryptoKey;
  jwk: JsonWebKey & { kid: string; alg: string; use: string };
}

let counter = 0;

/**
 * A fresh ES256 key. Each has its own `kid`, because supabase-js caches the keys it fetches by
 * `kid`.
 */
export async function makeKey(): Promise<TestKey> {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const kid = `test-key-${process.pid}-${++counter}`;
  const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid, alg: "ES256", use: "sig" };
  return { kid, privateKey: pair.privateKey, jwk: jwk as TestKey["jwk"] };
}

/** A token signed with `key` and announcing `kid`, which may be another key's (a bad signature). */
export async function signToken(
  key: TestKey,
  claims: Record<string, unknown> = {},
  kid: string = key.kid,
): Promise<string> {
  const header = b64(JSON.stringify({ alg: "ES256", typ: "JWT", kid }));
  const now = Math.floor(Date.now() / 1000);
  const payload = b64(
    JSON.stringify({
      sub: "11111111-1111-4111-8111-111111111111",
      aud: "authenticated",
      role: "authenticated",
      email: "someone@example.com",
      iat: now,
      exp: now + 3600,
      ...claims,
    }),
  );
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key.privateKey,
    new TextEncoder().encode(`${header}.${payload}`),
  );
  return `${header}.${payload}.${b64(new Uint8Array(signature))}`;
}

/** The cookie value @supabase/ssr reads: `base64-` and the session as JSON. */
export function sessionCookie(accessToken: string, extra: Record<string, unknown> = {}): { name: string; value: string } {
  const expiresAt = extra.expires_at ?? Math.floor(Date.now() / 1000) + 3600;
  const session = {
    access_token: accessToken,
    refresh_token: "refresh-token-1",
    token_type: "bearer",
    expires_in: 3600,
    expires_at: expiresAt,
    user: { id: "11111111-1111-4111-8111-111111111111", aud: "authenticated", email: "someone@example.com" },
    ...extra,
  };
  return { name: COOKIE_NAME, value: `base64-${b64(JSON.stringify(session))}` };
}

export function decodeCookie(value: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(value.replace(/^base64-/, ""), "base64url").toString("utf8"));
}

export interface Recorded {
  /** Every cookie write the client asked for, in order. */
  writes: CookieToSet[];
  headers: Record<string, string>[];
  store: CookieStore;
}

export function memoryStore(initial: { name: string; value: string }[] = []): Recorded {
  const writes: CookieToSet[] = [];
  const headers: Record<string, string>[] = [];
  return {
    writes,
    headers,
    store: {
      getAll: () => initial,
      setAll: (cookies, extra) => {
        writes.push(...cookies);
        headers.push(extra);
      },
    },
  };
}

export interface FakeSupabaseOptions {
  keys?: TestKey[];
  /** Replaces what the signing keys endpoint answers. */
  jwks?: () => Response | Promise<Response>;
  /**
   * What `/auth/v1/user` answers (supabase-js asks it to check a token it cannot verify itself).
   * Default: 401.
   */
  user?: () => Response | Promise<Response>;
  /** What `/auth/v1/logout` answers. Default: no route. */
  logout?: (token: string) => Response | Promise<Response>;
  /** What `/auth/v1/token` answers; a function, or a ready `Response` factory. */
  token?: (request: { url: URL; grant: string | null; body: unknown }) => Response | Promise<Response>;
}

export interface FakeSupabase {
  fetch: typeof fetch;
  calls: { method: string; url: string }[];
}

/** A Supabase call that never answers, and ignores the abort signal. */
export const hang = () => new Promise<Response>(() => {});

export const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/** A Supabase that serves its signing keys and answers the token endpoint as the test says. */
export function fakeSupabase(options: FakeSupabaseOptions = {}): FakeSupabase {
  const calls: FakeSupabase["calls"] = [];
  const fake: typeof fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    calls.push({ method: init?.method ?? "GET", url: url.href });
    if (url.pathname.endsWith("/.well-known/jwks.json")) {
      if (options.jwks) return options.jwks();
      return json(200, { keys: (options.keys ?? []).map((key) => key.jwk) });
    }
    if (url.pathname.endsWith("/auth/v1/user")) {
      return options.user ? options.user() : json(401, { code: "bad_jwt", message: "invalid JWT" });
    }
    if (url.pathname.endsWith("/auth/v1/logout") && options.logout) {
      return options.logout((new Headers(init?.headers).get("authorization") ?? "").replace("Bearer ", ""));
    }
    if (url.pathname.endsWith("/auth/v1/token") && options.token) {
      const body = typeof init?.body === "string" ? JSON.parse(init.body) : null;
      return options.token({ url, grant: url.searchParams.get("grant_type"), body });
    }
    throw new Error(`The test did not expect a request to ${url.href}`);
  };
  return { fetch: fake, calls };
}

/**
 * The name of the cookie a `Set-Cookie` line is about, as a browser reads it: without the spaces
 * around it.
 */
export const nameOf = (line: string) => line.slice(0, line.indexOf("=")).trim();

/**
 * The cookies of a browser that visits `host` (RFC 6265, 5.2 to 5.4): one per name, domain and
 * path, the one of the host alone apart from the one of a domain, and a cookie written again keeps
 * its place. The paths are all `/` here.
 */
export function browserJar(host: string) {
  const jar = new Map<string, { name: string; value: string }>();
  return {
    receive(lines: string[]) {
      for (const line of lines) {
        const [pair = "", ...attributes] = line.split(";");
        const at = pair.indexOf("=");
        const [name, value] = [pair.slice(0, at).trim(), pair.slice(at + 1).trim()];
        const all = new Map(attributes.map((one) => {
          const [key = "", ...rest] = one.split("=");
          return [key.trim().toLowerCase(), rest.join("=").trim()];
        }));
        const domain = all.get("domain")?.replace(/^\./, "").toLowerCase();
        // A domain that is not the host's own or a parent of it: the browser ignores the line.
        if (domain && host !== domain && !host.endsWith(`.${domain}`)) continue;
        const key = `${name} ${domain ? `.${domain}` : host} ${all.get("path")}`;
        // `Max-Age` wins over `Expires`.
        const gone = all.has("max-age") ? Number(all.get("max-age")) <= 0 : Date.parse(all.get("expires") ?? "") <= Date.now();
        if (gone) jar.delete(key);
        else jar.set(key, { name, value });
      }
    },
    /** The `Cookie` header of the next request. */
    header: () => [...jar.values()].map(({ name, value }) => `${name}=${value}`).join("; "),
    /** What it holds: name and domain. */
    names: () => [...jar.keys()].map((key) => key.split(" ").slice(0, 2).join(" ")),
  };
}
