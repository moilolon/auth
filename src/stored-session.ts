// The sessions a list of cookies holds. The browser may send two cookies of one name (of the host
// alone and of the domain), whole or in chunks, and nothing in the header says which is which.
import { createChunks, MAX_CHUNK_SIZE, stringFromBase64URL } from "@supabase/ssr";
import { isKeptCookie, isSessionCookie, keptCookieName, sessionCookieName } from "./cookies.ts";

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
  /**
   * It is chunks of others put together: its `expires_at` is not the `exp` of its token, and each of
   * its chunks is of another one where they are the same, as Supabase gives them. So it is no
   * session of its own. One that no other explains is not marked, as it might be.
   */
  isMix?: boolean;
  /**
   * One cookie has both tokens, so whoever wrote it had the two. Chunks of two sessions, or a chunk
   * somebody planted before the real next one, may put together the tokens of different ones.
   */
  isOfOnePiece?: boolean;
}

// How many characters of one list are tried, for a header made to be expensive: some 50 ms. One of
// 16 KB, the most Node.js takes, does not reach it.
const MAX_TRIED = 4_000_000;

// The characters of a token. A mix of chunks may have others where they join, which cannot even be
// sent in a header: Supabase never gave a token with them.
const TOKEN = /^[\w-]+\.[\w-]+\.[\w-]+$/;

const numberOf = (value: unknown) => (typeof value === "number" ? value : undefined);

export function claimsOf(accessToken: string): TokenClaims {
  try {
    const { exp, session_id: id, sub: user } = JSON.parse(stringFromBase64URL(accessToken.split(".")[1] ?? ""));
    return { exp: numberOf(exp), id, user };
  } catch {
    return {};
  }
}

// What the JSON of a cookie has, of whatever type, or nothing when it is no JSON.
function parse(value: string): Record<string, unknown> {
  try {
    return JSON.parse(value.startsWith("base64-") ? stringFromBase64URL(value.slice(7)) : value) ?? {};
  } catch {
    return {};
  }
}

function decode(value: string): StoredSession | undefined {
  const { access_token: accessToken, refresh_token: refreshToken, expires_at: expiresAt } = parse(value);
  if (typeof accessToken !== "string" || typeof refreshToken !== "string") return undefined;
  if (!TOKEN.test(accessToken)) return undefined;
  return { accessToken, refreshToken, expiresAt: numberOf(expiresAt), ...claimsOf(accessToken) };
}

/**
 * What a kept cookie holds: the two tokens, with a dot between. An access token has three parts, so
 * the refresh token is all that follows them. No JSON nor base64, as it goes in every request.
 */
export const keptValueOf = ({ accessToken, refreshToken }: StoredSession): string => `${accessToken}.${refreshToken}`;

/** The cookies that keep a session: one, or chunks. */
export async function keptCookiesOf(session: StoredSession, supabaseUrl: string): Promise<Cookie[]> {
  const value = keptValueOf(session);
  // The name says nothing of the tokens, and is the same for whoever keeps the same session.
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  const id = [...new Uint8Array(digest).slice(0, 8)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  return createChunks(keptCookieName(id, supabaseUrl), value);
}

function decodeKept(value: string): StoredSession | undefined {
  const parts = value.split(".");
  const accessToken = parts.slice(0, 3).join(".");
  if (!TOKEN.test(accessToken)) return undefined;
  return { accessToken, refreshToken: parts.slice(3).join("."), ...claimsOf(accessToken) };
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
export const readStoredSession = (cookies: Cookie[], supabaseUrl: string): StoredSession | undefined =>
  decode(storedValue(cookies, sessionCookieName(supabaseUrl)));

function storedValue(cookies: Cookie[], name: string): string {
  const valueOf = (wanted: string) => cookies.find((cookie) => cookie.name === wanted)?.value;
  const whole = valueOf(name);
  if (whole) return whole;
  let value = "";
  for (let i = 0, chunk = valueOf(`${name}.0`); chunk; chunk = valueOf(`${name}.${++i}`)) value += chunk;
  return value;
}

/**
 * The cookies as supabase-js can read them. It throws on some that are JSON but no session it wrote
 * (a `user` that is not an object, an `expires_at` that is not a number, an empty refresh token),
 * in every call and also where nobody can catch it: @supabase/ssr makes each client read the
 * session as soon as it exists. Any host of the domain can plant one, or a last chunk that makes
 * one of the real session. Others, such as `{}`, it takes for a broken session, and removes every
 * cookie of the name: the real one's too. So what it could not use is replaced by a text that is no
 * JSON, which it takes for no session and leaves alone. A sign-out finds what they hold with
 * `storedSessions`.
 */
export function readableCookies(cookies: Cookie[], supabaseUrl: string): Cookie[] {
  const name = sessionCookieName(supabaseUrl);
  const { access_token, refresh_token, expires_at, user } = parse(storedValue(cookies, name));
  const isText = typeof access_token === "string" && typeof refresh_token === "string";
  const isUser = !user || typeof user === "object";
  if (isText && refresh_token !== "" && typeof expires_at === "number" && isUser) return cookies;
  if (!cookies.some((cookie) => isSessionCookie(cookie.name, supabaseUrl))) return cookies;
  return [...cookies.filter((cookie) => cookie.name !== name), { name, value: "no session" }];
}

/**
 * Every session the session cookies of the lists hold, each pair of tokens once: a whole cookie, chunks, and a name that
 * comes more than once in a list read each time. The order of the header does not say which chunks
 * go together (a cookie written again keeps its place), so each chunk of one name is tried with
 * each of the next, and what reads as a session is one. Every chunk but the last is as long as
 * @supabase/ssr makes them, so nothing follows a shorter one: many short ones cannot multiply. A
 * mix of two sessions may read as one: Supabase refuses its token, and the two are in the result as
 * well. Chunks of different lists are never put together: each list is what one place held at one
 * time.
 */
export const storedSessions = (lists: Cookie[][], supabaseUrl: string): StoredSession[] =>
  sessionsNamed(sessionCookieName(supabaseUrl), lists, decode);

/** The sessions a visit has kept in the lists. */
export const keptSessions = (lists: Cookie[][], supabaseUrl: string): StoredSession[] =>
  keptNames(lists, supabaseUrl).flatMap((name) => sessionsNamed(name, lists, decodeKept));

/** The names of the cookies, chunks too, that keep nothing but the session with this `session_id`. */
export function keptNamesOf(id: string, lists: Cookie[][], supabaseUrl: string): string[] {
  const own = keptNames(lists, supabaseUrl).filter((name) => {
    const sessions = sessionsNamed(name, lists, decodeKept);
    return sessions.length > 0 && sessions.every((session) => session.id === id);
  });
  return [...new Set(lists.flat().map(({ name }) => name))].filter((name) => own.includes(withoutChunk(name)));
}

const withoutChunk = (name: string) => name.replace(/\.\d+$/, "");

function keptNames(lists: Cookie[][], supabaseUrl: string): string[] {
  const names = lists.flat().map(({ name }) => name).filter((name) => isKeptCookie(name, supabaseUrl));
  return [...new Set(names.map(withoutChunk))];
}

function sessionsNamed(name: string, lists: Cookie[][], read: typeof decode): StoredSession[] {
  const found: StoredSession[] = [];
  for (const cookies of lists) {
    const ofList: { session: StoredSession; chunks: string[] }[] = [];
    const add = (value: string, chunks: string[] = []): void => {
      const session = read(value);
      if (session) ofList.push({ session, chunks });
    };
    let tried = 0;
    const values = (wanted: string) =>
      [...new Set(cookies.filter((cookie) => cookie.name === wanted && cookie.value).map(({ value }) => value))];
    for (const value of values(name)) add(value);
    let starts: string[][] = [[]];
    for (let i = 0; starts.length > 0; i++) {
      const chunks = values(`${name}.${i}`);
      const unfinished: string[][] = [];
      for (const [start, chunk] of pairs(starts, chunks)) {
        const all = [...start, chunk];
        const value = all.join("");
        tried += value.length;
        if (tried > MAX_TRIED) break; // Of this list: the session may be in the next one.
        add(value, all);
        if (chunk.length === MAX_CHUNK_SIZE) unfinished.push(all);
      }
      starts = unfinished;
    }
    const isAsGiven = ({ expiresAt, exp }: StoredSession) => expiresAt === exp;
    const given = ofList.filter(({ session }) => isAsGiven(session));
    for (const { session, chunks } of ofList) {
      const isMix = chunks.length > 1 && !isAsGiven(session) &&
        chunks.every((chunk, i) => given.some((one) => one.chunks[i] === chunk));
      const isOfOnePiece = chunks.length <= 1 || hasBoth(chunks[0] ?? "", session);
      const same = found.find((one) => isSame(one, session));
      if (!same) found.push({ ...session, isMix, isOfOnePiece });
      else {
        same.isMix &&= isMix;
        same.isOfOnePiece ||= isOfOnePiece;
      }
    }
  }
  return found;
}

// Whether the first chunk of a session has its two tokens. The chunk may end in the middle of a
// character, so it is read as bytes: the tokens are plain letters.
function hasBoth(chunk: string, { accessToken, refreshToken }: StoredSession): boolean {
  let text = chunk;
  if (chunk.startsWith("base64-")) {
    const encoded = chunk.slice("base64-".length).replaceAll("-", "+").replaceAll("_", "/");
    try {
      text = atob(encoded.slice(0, encoded.length - (encoded.length % 4)));
    } catch {
      return false;
    }
  }
  return text.includes(`"${accessToken}"`) && text.includes(`"${refreshToken}"`);
}

function* pairs<T>(starts: T[], chunks: string[]): Generator<[start: T, chunk: string]> {
  for (const start of starts) for (const chunk of chunks) yield [start, chunk];
}
