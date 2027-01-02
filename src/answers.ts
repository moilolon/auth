// A refresh that failed for a reason unrelated to the token. It is answered with a 429, which
// supabase-js treats as final: with a 502/503/504 or a thrown network error it would retry with
// a growing wait for up to 30 seconds, and a proxy cannot hold a page that long.
export function transientRefreshFailure(): Response {
  return new Response(
    JSON.stringify({ code: "over_request_rate_limit", message: "The token could not be refreshed now" }),
    { status: 429, headers: { "content-type": "application/json" } },
  );
}

// What Supabase answered before to a refresh token it will never take, for supabase-js to read as it did then.
export const neverTaken = () =>
  new Response(JSON.stringify({ code: "validation_failed", message: "Refresh token is not valid" }), {
    status: 400,
    headers: { "content-type": "application/json", "x-supabase-api-version": "2024-01-01" },
  });

// The answers that say the session is over, so there is nothing left to revoke. Only by their code: a
// 400, 403 or 404 may also be of a gateway, a hook of the project or a banned user, and then the
// session is still there.
export const OVER = [
  "refresh_token_not_found",
  "refresh_token_already_used",
  "session_expired",
  "session_not_found",
  "user_not_found",
];

// Of those, the ones that leave nothing to revoke. A refresh token that comes back used says that no
// refresh token of the session is good, or with the rotation turned off not even that: an access token
// given before may still be.
export const GONE = OVER.filter((code) => code !== "refresh_token_already_used");

// What supabase-js calls a token that is no token of the project and a session that is not there: it gives
// `session_not_found` that name, and no code.
const NOBODY_NAMES = ["AuthInvalidJwtError", "AuthSessionMissingError"];

// The codes of Supabase that say there is nobody: the ones for which a visit drops the session it read (`OVER`, and
// `validation_failed` to its renewal, `isNever` in `askToRenew`, in `guard.ts`) and `bad_jwt`, its answer about a token
// that is not good.
const NOBODY_CODES = [...OVER, "validation_failed", "bad_jwt"];

/**
 * Whether the error `getClaims()` or `getUser()` returned to a visit says that there is nobody: by its code or its
 * name, never by its status. Any other error says nothing of the visitor, who may have a session: a 429, a 5xx, no
 * answer, a refusal of the hook or a ban, a publishable key that is refused. It is for the error of a visit: to a
 * sign-in, `validation_failed` is a bad request.
 *
 * Only for the first call of a client that has just been made: after a renewal that failed, supabase-js says to the
 * next one that there is no session.
 */
export function saysNobody(error: unknown): boolean {
  if (typeof error !== "object" || error === null) return false;
  const { name, code } = error as { name?: unknown; code?: unknown };
  return (typeof name === "string" && NOBODY_NAMES.includes(name)) || (typeof code === "string" && NOBODY_CODES.includes(code));
}

interface ErrorBody {
  code?: unknown;
  error_code?: unknown;
  message?: unknown;
}

// What an answer that is not a 2xx says. The code is in one field or the other, by the version of
// the API.
export async function errorOf(response: Response): Promise<{ code?: string; message?: string }> {
  try {
    const { code, error_code, message }: ErrorBody = await response.clone().json();
    const text = (value: unknown) => (typeof value === "string" ? value : undefined);
    return { code: text(code) ?? text(error_code), message: text(message) };
  } catch {
    return {}; // Not JSON, or not an object: it is not of Supabase Auth.
  }
}

// Whether a renewal answered with a 2xx has a session, by what supabase-js looks for. For one that
// has none it would drop the session of the cookies, or try again for 30 s.
export async function hasTokens(response: Response): Promise<boolean> {
  try {
    const { access_token, refresh_token, expires_in } = await response.clone().json();
    return Boolean(access_token && refresh_token && expires_in);
  } catch {
    return false;
  }
}

// Whether Supabase says that a sign-out is done: only with a 204. Any other 2xx is of somebody in between.
export const isDone = ({ status }: Response) => status === 204;

// The refusals of a sign-out supabase-js returns no error for.
export const TAKEN_FOR_DONE = [401, 403, 404];

// The GitHub provider token is what lets whoever holds it act on GitHub as the user. Nothing of
// this package needs it, so it never reaches the session cookie: it is cut from the answer
// before supabase-js can store it.
export async function withoutProviderTokens(response: Response): Promise<Response> {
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

// The user in the body of an answer, or nothing when it has none.
export async function userIn(response: Response, read = (body: any) => body): Promise<{ id: string } | undefined> {
  try {
    const user = read(await response.clone().json());
    return typeof user?.id === "string" ? user : undefined;
  } catch {
    return undefined;
  }
}

// An answer to whose a token is, when it says that or why Supabase refuses it. A 5xx, a 429 or what a gateway answers
// says nothing of the token, and whoever asks again may know.
export async function aboutToken(response: Response): Promise<Response | undefined> {
  if (response.status >= 500 || response.status === 429) return undefined;
  return (await userIn(response)) || (await errorOf(response)).code ? response : undefined;
}
