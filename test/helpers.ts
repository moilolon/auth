// Fakes for the tests: a Supabase that signs tokens with a key made here, and cookies in memory.
// Nothing touches the network.
import { stringToBase64URL } from "@supabase/ssr";
import { NextRequest, type NextResponse } from "next/server.js";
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

export type Kind = "live" | "expired" | "dead";

/** A session as a browser holds it. */
export interface HeldSession {
  id: string;
  kind: Kind;
  token: string;
  /** The cookies that hold it: one, or chunks. */
  cookies: { name: string; value: string }[];
}

/** How long a session is: `size` more characters after the tokens, `pad` more in the access one. */
export interface SessionSize {
  size?: number;
  pad?: number;
}

const CHUNK = 3180; // @supabase/ssr's

/**
 * A Supabase that knows its sessions: `live` and `expired` ones are valid there (the second needs a
 * renewal), a `dead` one is not. Each refresh token is good once, and it refuses an expired access
 * token or one it did not issue, as if its signature were wrong. `start` puts it back to the
 * sessions given, so that they can be used again: making one is what takes time.
 */
export async function sessionsAtSupabase() {
  const key = await makeKey();
  // The session of each token it ever issued, and the refresh tokens already used.
  const issued = new Map<string, { id: string; exp: number }>();
  const refreshes = new Map<string, { id: string; after: SessionSize }>();
  const spent = new Set<string>();
  const valid = new Set<string>();
  const revoked: string[] = [];
  let count = 0;
  const now = () => Math.floor(Date.now() / 1000);

  async function tokens(id: string, exp: number, { size = 0, pad = 0 }: SessionSize, after: SessionSize) {
    const refresh_token = `refresh-${++count}`;
    refreshes.set(refresh_token, { id, after });
    const user = { id: "11111111-1111-4111-8111-111111111111", user_metadata: { text: id.padEnd(size, id) } };
    // `session_id` comes last, as in a real token, so a cut may leave it apart from `exp`.
    const access_token = await signToken(key, { exp, count, pad: id.repeat(pad), session_id: id });
    issued.set(access_token, { id, exp });
    return { access_token, refresh_token, token_type: "bearer", expires_in: 3600, expires_at: exp, user };
  }

  /** `life` is how long a live token has left, and `after` the size of the session once renewed. */
  async function issue(
    id: string,
    kind: Kind,
    { life = 3600, after, ...size }: SessionSize & { life?: number; after?: SessionSize } = {},
  ): Promise<HeldSession> {
    const { access_token, ...rest } = await tokens(id, kind === "live" ? now() + life : now() - 60, size, after ?? size);
    const { value } = sessionCookie(access_token, rest);
    const chunks = value.match(new RegExp(`.{1,${CHUNK}}`, "g")) ?? [];
    const cookies = chunks.length === 1
      ? [{ name: COOKIE_NAME, value }]
      : chunks.map((chunk, i) => ({ name: `${COOKIE_NAME}.${i}`, value: chunk }));
    return { id, kind, token: access_token, cookies };
  }

  const { fetch, calls } = fakeSupabase({
    keys: [key],
    token: async ({ body }) => {
      const { refresh_token } = body as { refresh_token: string };
      const { id = "", after = {} } = refreshes.get(refresh_token) ?? {};
      if (!valid.has(id) || spent.has(refresh_token)) return json(400, { code: "refresh_token_not_found", message: "Not found" });
      spent.add(refresh_token);
      return json(200, await tokens(id, now() + 3600, after, after));
    },
    logout: (token) => {
      const { id = "", exp = 0 } = issued.get(token) ?? {};
      if (exp <= now()) return json(403, { code: "bad_jwt", message: "invalid JWT" });
      if (!valid.delete(id)) return json(403, { code: "session_not_found", message: "Not found" });
      revoked.push(id);
      return new Response(null, { status: 204 });
    },
  });
  return {
    issue,
    start(sessions: HeldSession[]) {
      valid.clear();
      spent.clear();
      revoked.length = 0;
      calls.length = 0;
      for (const { id, kind } of sessions) if (kind !== "dead") valid.add(id);
    },
    /** The session a call to renew or to sign out is about, if its token is one it issued. */
    sessionOf(init?: RequestInit): string | undefined {
      const token = (new Headers(init?.headers).get("authorization") ?? "").replace("Bearer ", "");
      return issued.get(token)?.id ?? refreshes.get(JSON.parse(String(init?.body ?? "{}")).refresh_token)?.id;
    },
    valid,
    revoked,
    calls,
    fetch,
  };
}

/** The request a route gets once `proxy.ts` has run, as Next.js builds it. */
export function forwarded(url: string, response: NextResponse): NextRequest {
  const headers = new Headers();
  for (const name of (response.headers.get("x-middleware-override-headers") ?? "").split(",")) {
    headers.set(name, response.headers.get(`x-middleware-request-${name}`) ?? "");
  }
  return new NextRequest(url, { headers });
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
