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
  /** What its cookie holds, with the chunks put together. */
  value: string;
  accessToken: string;
  refreshToken: string;
  expiresAt?: number;
  /** The claim `session_id`, which stays the same when the session is renewed. */
  id?: string;
}

// Bounds for a header made to be expensive. Two whole sessions of four chunks take 30 attempts.
const MAX_ATTEMPTS = 128;

function sessionId(accessToken: string): string | undefined {
  try {
    const { session_id: id } = JSON.parse(stringFromBase64URL(accessToken.split(".")[1] ?? ""));
    return typeof id === "string" ? id : undefined;
  } catch {
    return undefined;
  }
}

function decode(value: string): StoredSession | undefined {
  try {
    const session = JSON.parse(value.startsWith("base64-") ? stringFromBase64URL(value.slice(7)) : value);
    const { access_token: accessToken, refresh_token: refreshToken, expires_at: expiresAt } = session;
    if (typeof accessToken !== "string" || typeof refreshToken !== "string") return undefined;
    const id = sessionId(accessToken);
    return { value, accessToken, refreshToken, ...(typeof expiresAt === "number" ? { expiresAt } : {}), ...(id ? { id } : {}) };
  } catch {
    return undefined;
  }
}

/** Whether both are the same session with the same tokens. */
const isSame = (a: StoredSession, b: StoredSession): boolean =>
  a.accessToken === b.accessToken && a.refreshToken === b.refreshToken;

/** Whether revoking `a` revokes `b`: the same one, or `b` as it was before `a` renewed it. */
export const covers = (a: StoredSession, b: StoredSession): boolean =>
  isSame(a, b) || (a.id !== undefined && a.id === b.id && (a.expiresAt ?? 0) > (b.expiresAt ?? 0));

/**
 * The session @supabase/ssr reads from the cookies: the whole cookie if there is one, or the
 * chunks.
 */
export function readStoredSession(cookies: Cookie[], supabaseUrl: string): StoredSession | undefined {
  const name = sessionCookieName(supabaseUrl);
  const valueOf = (wanted: string) => cookies.find((cookie) => cookie.name === wanted)?.value;
  let value = valueOf(name);
  if (!value) {
    value = "";
    for (let i = 0, chunk = valueOf(`${name}.0`); chunk; chunk = valueOf(`${name}.${++i}`)) value += chunk;
  }
  return decode(value);
}

/**
 * Every session the cookies hold, with a name that comes more than once read each time. The order
 * of the header does not say which chunks go together (a cookie written again keeps its place), so
 * the chunks of one name are tried with each of the next until they read as a session. A mix of two
 * sessions may read as one: Supabase refuses its token, and the two are in the list as well.
 */
export function storedSessions(cookies: Cookie[], supabaseUrl: string): StoredSession[] {
  const name = sessionCookieName(supabaseUrl);
  const values = (wanted: string) =>
    [...new Set(cookies.filter((cookie) => cookie.name === wanted && cookie.value).map(({ value }) => value))];
  const found: StoredSession[] = [];
  const add = (value: string): boolean => {
    const session = decode(value);
    if (session && !found.some((one) => isSame(one, session))) found.push(session);
    return session !== undefined;
  };
  values(name).forEach(add);
  let attempts = 0;
  let pending = [""];
  for (let i = 0; pending.length > 0; i++) {
    const chunks = values(`${name}.${i}`);
    const unfinished: string[] = [];
    for (const start of pending) {
      for (const chunk of chunks) {
        if (++attempts > MAX_ATTEMPTS) return found;
        if (!add(start + chunk)) unfinished.push(start + chunk);
      }
    }
    pending = unfinished;
  }
  return found;
}
