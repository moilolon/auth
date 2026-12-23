// The sessions a list of cookies holds. The browser may send two cookies of one name (of the host
// alone and of the domain), whole or in chunks, and nothing in the header says which is which.
import { stringFromBase64URL } from "@supabase/ssr";
import { sessionCookieName } from "./cookies.ts";

export interface Cookie {
  name: string;
  value: string;
}

/**
 * What a token says of itself. It is only sure when Supabase accepted the token: a forged one may
 * have anything in these claims, of any type.
 */
export interface TokenClaims {
  exp?: number;
  /** The claim `session_id`, which stays the same when the session is renewed. */
  id?: string;
  /** The claim `sub`: whose session it is. */
  user?: string;
}

/**
 * A session as it is in the cookies. Nobody has verified it: a cookie can be forged, or chunks of
 * two sessions put together, so nothing here may decide that a session need not be revoked.
 */
export interface StoredSession extends TokenClaims {
  accessToken: string;
  refreshToken: string;
  /** The `expires_at` of the cookie, which supabase-js goes by. */
  expiresAt?: number;
}

// Bounds for a header made to be expensive. Two whole sessions of four chunks take 30 attempts.
const MAX_ATTEMPTS = 128;

// The characters of a token. A mix of chunks may have others where they join, which cannot even be
// sent in a header: Supabase never gave a token with them.
const TOKEN = /^[\w-]+\.[\w-]+\.[\w-]+$/;

export function claimsOf(accessToken: string): TokenClaims {
  try {
    const { exp, session_id: id, sub: user } = JSON.parse(stringFromBase64URL(accessToken.split(".")[1] ?? ""));
    return { exp, id, user };
  } catch {
    return {};
  }
}

function decode(value: string): StoredSession | undefined {
  try {
    const session = JSON.parse(value.startsWith("base64-") ? stringFromBase64URL(value.slice(7)) : value);
    const { access_token: accessToken, refresh_token: refreshToken, expires_at: expiresAt } = session;
    if (typeof accessToken !== "string" || typeof refreshToken !== "string") return undefined;
    if (!TOKEN.test(accessToken)) return undefined;
    return { accessToken, refreshToken, expiresAt, ...claimsOf(accessToken) };
  } catch {
    return undefined;
  }
}

/**
 * What a cookie with only this session holds. The expiry is the one of the token: a mix of chunks
 * may have the two tokens of a session and the `expires_at` of nobody.
 */
export const cookieValueOf = ({ accessToken, refreshToken, exp }: StoredSession): string =>
  JSON.stringify({ access_token: accessToken, refresh_token: refreshToken, token_type: "bearer", expires_at: exp });

/** Whether both are the same session with the same tokens. */
export const isSame = (a: StoredSession, b: StoredSession): boolean =>
  a.accessToken === b.accessToken && a.refreshToken === b.refreshToken;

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
 * Every session the lists hold, each pair of tokens once: a whole cookie, chunks, and a name that
 * comes more than once in a list read each time. The order of the header does not say which chunks
 * go together (a cookie written again keeps its place), so each chunk of one name is tried with
 * each of the next, and what reads as a session is one. A mix of two sessions may read as one:
 * Supabase refuses its token, and the two are in the result as well. Chunks of different lists are
 * never put together: each list is what one place held at one time.
 */
export function storedSessions(lists: Cookie[][], supabaseUrl: string): StoredSession[] {
  const name = sessionCookieName(supabaseUrl);
  const found: StoredSession[] = [];
  const add = (value: string): void => {
    const session = decode(value);
    if (session && !found.some((one) => isSame(one, session))) found.push(session);
  };
  let attempts = 0;
  for (const cookies of lists) {
    const values = (wanted: string) =>
      [...new Set(cookies.filter((cookie) => cookie.name === wanted && cookie.value).map(({ value }) => value))];
    for (const value of values(name)) add(value);
    let starts = [""];
    for (let i = 0; starts.length > 0; i++) {
      const chunks = values(`${name}.${i}`);
      const joined: string[] = [];
      for (const start of starts) {
        for (const chunk of chunks) {
          if (++attempts > MAX_ATTEMPTS) return found;
          add(start + chunk);
          joined.push(start + chunk);
        }
      }
      starts = joined;
    }
  }
  return found;
}
