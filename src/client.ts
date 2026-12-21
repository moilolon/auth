import { createServerClient } from "@supabase/ssr";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { AuthConfig } from "./config.ts";
import { cookieOptions } from "./cookies.ts";

type Fetch = typeof fetch;

export interface CookieToSet {
  name: string;
  value: string;
  options: Record<string, unknown>;
}

/** Where a client reads the request's cookies and writes the response's. */
export interface CookieStore {
  getAll(): { name: string; value: string }[];
  setAll(cookies: CookieToSet[], headers: Record<string, string>): void | Promise<void>;
}

export interface ClientDeps {
  /** The `fetch` the client talks to Supabase with. Tests pass a fake; sites never do. */
  fetch?: Fetch;
}

/** What happened to the token refresh of one client. */
export interface RefreshState {
  /** The refresh failed for a reason that says nothing about the token (429, 5xx, network). */
  transientFailure: boolean;
}

const isTokenUrl = (url: string) => url.includes("/auth/v1/token");
const isRefreshUrl = (url: string) => isTokenUrl(url) && url.includes("grant_type=refresh_token");

function requestUrl(input: Parameters<Fetch>[0]): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

// A refresh that failed for a reason unrelated to the token. It is answered with a 429, which
// supabase-js treats as final: with a 502/503/504 or a thrown network error it would retry with
// a growing wait for up to 30 seconds, and a proxy cannot hold a page that long.
function transientRefreshFailure(): Response {
  return new Response(
    JSON.stringify({ code: "over_request_rate_limit", message: "The token could not be refreshed now" }),
    { status: 429, headers: { "content-type": "application/json" } },
  );
}

// The GitHub provider token is what lets whoever holds it act on GitHub as the user. Nothing of
// this package needs it, so it never reaches the session cookie: it is cut from the answer
// before supabase-js can store it.
async function withoutProviderTokens(response: Response): Promise<Response> {
  let body: unknown;
  try {
    body = await response.clone().json();
  } catch {
    return response;
  }
  if (typeof body !== "object" || body === null) return response;
  if (!("provider_token" in body) && !("provider_refresh_token" in body)) return response;
  const { provider_token: _t, provider_refresh_token: _r, ...rest } = body as Record<string, unknown>;
  const headers = new Headers(response.headers);
  headers.delete("content-length");
  headers.delete("content-encoding");
  headers.delete("transfer-encoding");
  return new Response(JSON.stringify(rest), {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/**
 * Wraps `fetch` so that (1) a refresh that fails with a 429, a 5xx or a network error is
 * recorded in `state` and, if it was a network error or a 5xx, turned into a final answer, and
 * (2) the GitHub provider token is cut from what the token endpoint returns.
 */
export function guardFetch(base: Fetch, state: RefreshState): Fetch {
  return async (input, init) => {
    const url = requestUrl(input);
    const refresh = isRefreshUrl(url);
    let response: Response;
    try {
      response = await base(input, init);
    } catch (error) {
      if (!refresh) throw error;
      state.transientFailure = true;
      return transientRefreshFailure();
    }
    if (refresh && response.status === 429) {
      state.transientFailure = true;
    } else if (refresh && response.status >= 500) {
      state.transientFailure = true;
      return transientRefreshFailure();
    }
    if (isTokenUrl(url) && response.ok) return withoutProviderTokens(response);
    return response;
  };
}

// `sb-<project ref>-auth-token`, and its chunks `.0`, `.1`…
const SESSION_COOKIE = /^sb-.+-auth-token(\.\d+)?$/;
const isRemoval = (cookie: CookieToSet) => cookie.value === "" || cookie.options?.maxAge === 0;

export interface SessionClient {
  client: SupabaseClient;
  state: RefreshState;
}

/**
 * The Supabase client for one request, with the session in cookies set as this package says.
 *
 * @supabase/ssr clears the cookie whenever supabase-js drops the session, and supabase-js drops
 * it after a refresh that fails with a 429 (spike S2 saw it). This client never writes a
 * removal after a transient refresh failure, so the cookie stays and the next request tries
 * again; only a refresh Supabase answers with an invalid token (or a sign-out) clears it.
 */
export function createSessionClient(config: AuthConfig, store: CookieStore, deps: ClientDeps = {}): SessionClient {
  const state: RefreshState = { transientFailure: false };
  const client = createServerClient(config.supabaseUrl, config.publishableKey, {
    cookieOptions: cookieOptions(config),
    cookies: {
      getAll: () => store.getAll(),
      setAll: (cookies, headers) => {
        const toWrite = state.transientFailure ? cookies.filter((cookie) => !isRemoval(cookie)) : cookies;
        if (toWrite.length === 0) return;
        return store.setAll(toWrite as CookieToSet[], headers);
      },
    },
    global: { fetch: guardFetch(deps.fetch ?? fetch, state) },
  });
  // A sign-out always clears the cookies. With an expired access token supabase-js refreshes
  // first, and if that refresh fails for a 429, a 5xx or the network it returns without removing
  // the session (and the guard drops the removals it did ask for): the visitor would stay signed
  // in. So whatever signOut did, the removals are written here, past the guard.
  const signOut = client.auth.signOut.bind(client.auth);
  client.auth.signOut = async (...args: Parameters<typeof signOut>) => {
    // `others` signs out the other sessions and keeps this one: its cookie stays.
    const keepsThisSession = args[0]?.scope === "others";
    try {
      return await signOut(...args);
    } finally {
      const removals: CookieToSet[] = store
        .getAll()
        .filter(({ name }) => SESSION_COOKIE.test(name))
        .map(({ name }) => ({ name, value: "", options: { ...cookieOptions(config), maxAge: 0 } }));
      if (!keepsThisSession && removals.length > 0) await store.setAll(removals, { "Cache-Control": "no-store" });
    }
  };
  // @supabase/ssr is typed against the CommonJS build of supabase-js and this package against the
  // ES module one: the same class, which TypeScript sees as two.
  return { client: client as unknown as SupabaseClient, state };
}
