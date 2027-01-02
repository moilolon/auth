import type { Fetch } from "./within.ts";

/**
 * What a call asks Supabase Auth. `sign-in` is any that gives a session and is no renewal: a password, a code, an
 * account somebody makes, a second factor or a passkey.
 */
export type AuthCall = "keys" | "user" | "update-user" | "renewal" | "sign-in" | "sign-out";

// Which one it is, by its whole address. supabase-js sends everything through the same `fetch`, and the path of a file
// of Storage or of a function may end as any of these: its content is of whoever wrote it, and says nothing of keys
// nor of sessions.
export function authCall(url: string, method: string, authUrl: string): AuthCall | undefined {
  const { origin, pathname, searchParams } = new URL(url);
  if (!(origin + pathname).startsWith(authUrl)) return undefined;
  const path = (origin + pathname).slice(authUrl.length);
  if (path === ".well-known/jwks.json") return "keys";
  if (path === "user") return method === "GET" ? "user" : "update-user";
  if (path === "logout") return "sign-out";
  if (path === "token") return searchParams.get("grant_type") === "refresh_token" ? "renewal" : "sign-in";
  return /^(signup|(.+\/)?verify)$/.test(path) ? "sign-in" : undefined;
}

// The one that trades the code of a sign-in for its session, with the verifier of that sign-in.
export const isExchange = (url: string): boolean => new URL(url).searchParams.get("grant_type") === "pkce";

// The calls a page waits for before it knows who is visiting, and the one a sign-out waits for.
export const hasTimeLimit = (call?: AuthCall) => call === "keys" || call === "user" || call === "renewal" || call === "sign-out";

export function requestUrl(input: Parameters<Fetch>[0]): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

// The call supabase-js makes to renew a session.
export const refreshRequest = (authUrl: string, apikey: string, refreshToken: string): [url: string, init: RequestInit] => [
  `${authUrl}token?grant_type=refresh_token`,
  {
    method: "POST",
    headers: { apikey, "content-type": "application/json;charset=UTF-8" },
    body: JSON.stringify({ refresh_token: refreshToken }),
  },
];

export function refreshTokenOf(init: RequestInit | undefined): string {
  try {
    return String(JSON.parse(String(init?.body)).refresh_token);
  } catch {
    return "";
  }
}
