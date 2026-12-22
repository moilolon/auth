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
  /** Put together from chunks that other sessions may have too, so it may be a mix of two. */
  mayBeMix?: true;
}

// Bounds for a header made to be expensive. Two whole sessions of four chunks take 30 attempts.
const MAX_ATTEMPTS = 128;

// The characters of a token. A mix of chunks may have others where they join, which cannot even be
// sent in a header: nothing that has them is a session.
const TOKEN = /^[\w-]+\.[\w-]+\.[\w-]+$/;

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
    if (!TOKEN.test(accessToken)) return undefined;
    const id = sessionId(accessToken);
    return { value, accessToken, refreshToken, ...(typeof expiresAt === "number" ? { expiresAt } : {}), ...(id ? { id } : {}) };
  } catch {
    return undefined;
  }
}

/** Whether both are the same session with the same tokens. */
const isSame = (a: StoredSession, b: StoredSession): boolean =>
  a.accessToken === b.accessToken && a.refreshToken === b.refreshToken;

/**
 * Whether revoking `a` revokes `b`: the same one, or `b` as it was before `a` renewed it. A mix may
 * have the `session_id` of one session and the later `expires_at` of another, and revokes neither:
 * what may be one only covers itself.
 */
export const covers = (a: StoredSession, b: StoredSession): boolean =>
  isSame(a, b) || (!a.mayBeMix && a.id !== undefined && a.id === b.id && (a.expiresAt ?? 0) > (b.expiresAt ?? 0));

/** The names that come with more than one value in the lists, taken together. */
export function repeatedNames(lists: Cookie[][]): Set<string> {
  const values = new Map<string, string>();
  const repeated = new Set<string>();
  for (const { name, value } of lists.flat()) {
    if (value === "") continue;
    if ((values.get(name) ?? value) !== value) repeated.add(name);
    values.set(name, value);
  }
  return repeated;
}

// With one chunk there is nothing to mix, and with no name repeated, nothing to mix it with.
const asChunks = (session: StoredSession, names: string[], repeated: Set<string>): StoredSession =>
  names.length > 1 && names.some((name) => repeated.has(name)) ? { ...session, mayBeMix: true } : session;

/**
 * The session @supabase/ssr reads from the cookies: the whole cookie if there is one, or the
 * chunks. `repeated` are the names that had other values where the cookies come from: a list with
 * one cookie per name does not say so by itself.
 */
export function readStoredSession(
  cookies: Cookie[],
  supabaseUrl: string,
  repeated: Set<string> = new Set(),
): StoredSession | undefined {
  const name = sessionCookieName(supabaseUrl);
  const valueOf = (wanted: string) => cookies.find((cookie) => cookie.name === wanted)?.value;
  const whole = valueOf(name);
  if (whole) return decode(whole);
  let value = "";
  const names: string[] = [];
  for (let i = 0, chunk = valueOf(`${name}.0`); chunk; chunk = valueOf(`${name}.${++i}`)) {
    value += chunk;
    names.push(`${name}.${i}`);
  }
  const session = decode(value);
  return session && asChunks(session, names, repeated);
}

/**
 * Every session the cookies hold, with a name that comes more than once read each time. The order
 * of the header does not say which chunks go together (a cookie written again keeps its place), so
 * the chunks of one name are tried with each of the next until they read as a session. A mix of two
 * sessions may read as one: Supabase refuses its token, and the two are in the list as well, as
 * `covers` keeps it from taking their place. `repeated` is as in `readStoredSession`.
 */
export function storedSessions(cookies: Cookie[], supabaseUrl: string, repeated: Set<string>): StoredSession[] {
  const name = sessionCookieName(supabaseUrl);
  const values = (wanted: string) =>
    [...new Set(cookies.filter((cookie) => cookie.name === wanted && cookie.value).map(({ value }) => value))];
  const found: StoredSession[] = [];
  const add = (value: string, names: string[]): boolean => {
    const session = decode(value);
    if (session && !found.some((one) => isSame(one, session))) found.push(asChunks(session, names, repeated));
    return session !== undefined;
  };
  for (const value of values(name)) add(value, [name]);
  let attempts = 0;
  let pending = [""];
  const names: string[] = [];
  for (let i = 0; pending.length > 0; i++) {
    const chunks = values(`${name}.${i}`);
    const unfinished: string[] = [];
    names.push(`${name}.${i}`);
    for (const start of pending) {
      for (const chunk of chunks) {
        if (++attempts > MAX_ATTEMPTS) return found;
        if (!add(start + chunk, names)) unfinished.push(start + chunk);
      }
    }
    pending = unfinished;
  }
  return found;
}
