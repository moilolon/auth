// The sessions a list of cookies holds. The browser may send two cookies of one name (of the host
// alone and of the domain), whole or in chunks, and nothing in the header says which is which.
import { stringFromBase64URL } from "@supabase/ssr";
import { sessionCookieName } from "./cookies.ts";

export interface Cookie {
  name: string;
  value: string;
}

/** A session as it is in the cookies: not verified. */
export interface StoredSession {
  accessToken: string;
  refreshToken: string;
  /**
   * When the token expires, as it says itself: a mix of chunks may have the two tokens of a session
   * and the `expires_at` of nobody.
   */
  expiresAt?: number;
  /** The claim `session_id`, which stays the same when the session is renewed. */
  id?: string;
  /** Put together from chunks when a name had several values: it may be a mix of two sessions. */
  mayBeMix?: true;
}

// Bounds for a header made to be expensive. Two whole sessions of four chunks take 30 attempts.
const MAX_ATTEMPTS = 128;

function claimsOf(accessToken: string): Record<string, unknown> {
  try {
    return JSON.parse(stringFromBase64URL(accessToken.split(".")[1] ?? "")) ?? {};
  } catch {
    return {};
  }
}

/** The claim `session_id` of a token that nobody has verified. */
export function sessionId(accessToken: string): string | undefined {
  const { session_id: id } = claimsOf(accessToken);
  return typeof id === "string" ? id : undefined;
}

function decode(value: string): StoredSession | undefined {
  try {
    const session = JSON.parse(value.startsWith("base64-") ? stringFromBase64URL(value.slice(7)) : value);
    const { access_token: accessToken, refresh_token: refreshToken, expires_at } = session;
    if (typeof accessToken !== "string" || typeof refreshToken !== "string") return undefined;
    const { exp = expires_at } = claimsOf(accessToken);
    const id = sessionId(accessToken);
    return { accessToken, refreshToken, ...(typeof exp === "number" ? { expiresAt: exp } : {}), ...(id ? { id } : {}) };
  } catch {
    return undefined;
  }
}

/** What a cookie with only this session holds. */
export const cookieValueOf = ({ accessToken, refreshToken, expiresAt }: StoredSession): string =>
  JSON.stringify({ access_token: accessToken, refresh_token: refreshToken, token_type: "bearer", expires_at: expiresAt });

/** Whether both are the same session with the same tokens. */
export const isSame = (a: StoredSession, b: StoredSession): boolean =>
  a.accessToken === b.accessToken && a.refreshToken === b.refreshToken;

/**
 * Whether revoking `a` revokes `b`: it is `b` after a renewal. A mix may have the `session_id` of
 * one session and the later `expires_at` of another, so what may be one takes nobody's place.
 */
export const isRenewalOf = (a: StoredSession, b: StoredSession): boolean =>
  !a.mayBeMix && a.id !== undefined && a.id === b.id && (a.expiresAt ?? 0) > (b.expiresAt ?? 0);

/**
 * The session @supabase/ssr reads from the cookies: the whole cookie if there is one, or the
 * chunks; of a repeated name, the first.
 */
export function readStoredSession(cookies: Cookie[], supabaseUrl: string): StoredSession | undefined {
  const name = sessionCookieName(supabaseUrl);
  const valueOf = (wanted: string) => cookies.find((cookie) => cookie.name === wanted)?.value;
  const whole = valueOf(name);
  if (whole) return decode(whole);
  let value = "";
  for (let i = 0, chunk = valueOf(`${name}.0`); chunk; chunk = valueOf(`${name}.${++i}`)) value += chunk;
  return decode(value);
}

/**
 * Every session the lists hold, each once: a whole cookie, chunks, and a name that comes more than
 * once in a list read each time. The order of the header does not say which chunks go together (a
 * cookie written again keeps its place), so the chunks of one name are tried with each of the next
 * until they read as a session. A mix of two sessions may read as one: Supabase refuses its token,
 * and the two are in the result as well. Chunks of different lists are never put together: each
 * list is what one place held at one time.
 */
export function storedSessions(lists: Cookie[][], supabaseUrl: string): StoredSession[] {
  const name = sessionCookieName(supabaseUrl);
  const found: StoredSession[] = [];
  const add = (value: string, mayBeMix: boolean): boolean => {
    const session = decode(value);
    if (!session) return false;
    let known = found.find((one) => isSame(one, session));
    if (!known) found.push((known = session));
    // A list with one cookie per name does not say that it was made from one that had more.
    if (mayBeMix) known.mayBeMix = true;
    return true;
  };
  let attempts = 0;
  for (const cookies of lists) {
    const values = (wanted: string) =>
      [...new Set(cookies.filter((cookie) => cookie.name === wanted && cookie.value).map(({ value }) => value))];
    for (const value of values(name)) add(value, false);
    let mayBeMix = false;
    let pending = [""];
    for (let i = 0; pending.length > 0; i++) {
      const chunks = values(`${name}.${i}`);
      mayBeMix ||= chunks.length > 1;
      const unfinished: string[] = [];
      for (const start of pending) {
        for (const chunk of chunks) {
          if (++attempts > MAX_ATTEMPTS) return found;
          if (!add(start + chunk, mayBeMix)) unfinished.push(start + chunk);
        }
      }
      pending = unfinished;
    }
  }
  return found;
}
