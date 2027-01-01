// The sessions a list of cookies holds. The browser may send two cookies of one name (of the host
// alone and of the domain), whole or in chunks, and nothing in the header says which is which.
import { createChunks, MAX_CHUNK_SIZE, stringFromBase64URL, stringToBase64URL } from "@supabase/ssr";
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
  /** How long the token is good for since it was issued, in seconds. */
  life?: number;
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
   * Its access token is cut in two chunks, so it may be the start of one and the end of another. When
   * another session has the same refresh token, that one is enough to end what this one may be.
   */
  isSpliced?: boolean;
  /** This package renewed it and wrote it for the whole domain, so every host has it. */
  isOfDomain?: boolean;
  /** The text of the session cookie, whole. A kept one has none. */
  text?: string;
  /** What `tagOf` says of the refresh token the renewal that gave it was asked with. Only a renewal of this package. */
  follows?: string;
}

/** The session of a kept cookie with no room for the access token: it is renewed before any use. */
const isShort = ({ accessToken }: StoredSession) => accessToken === "";

// How many characters of one list are tried, for a header made to be expensive: some 50 ms. One of
// 16 KB, the most Node.js takes, does not reach it.
const MAX_TRIED = 4_000_000;

// The characters of a token. A mix of chunks may have others where they join, which cannot even be
// sent in a header: Supabase never gave a token with them.
const TOKEN = /^[\w-]+\.[\w-]+\.[\w-]+$/;

const numberOf = (value: unknown) => (typeof value === "number" ? value : undefined);

/** A `session_id` or a `sub` as Supabase gives them, a UUID, and nothing that needs an escape. */
export const isId = (value: unknown): value is string => typeof value === "string" && /^[\w-]{1,64}$/.test(value);

export function claimsOf(accessToken: string): TokenClaims {
  try {
    const { exp, iat, session_id: id, sub: user } = JSON.parse(stringFromBase64URL(accessToken.split(".")[1] ?? ""));
    const [end, start] = [numberOf(exp), numberOf(iat)];
    return { exp: end, id, user, life: end && start ? end - start : undefined };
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
  const { access_token: accessToken, refresh_token: refreshToken, expires_at: expiresAt, of_domain: ofDomain, follows } = parse(value);
  if (typeof accessToken !== "string" || typeof refreshToken !== "string") return undefined;
  if (!TOKEN.test(accessToken)) return undefined;
  return { accessToken, refreshToken, expiresAt: numberOf(expiresAt), ...claimsOf(accessToken), isOfDomain: ofDomain === true, text: value, follows: typeof follows === "string" ? follows : undefined };
}

/**
 * What a kept cookie holds: the two tokens, with a dot between. An access token has three parts, so
 * the refresh token is all that follows them. No JSON nor base64, as it goes in every request. When
 * there is no room for an access token, `..<session_id>.<sub>.<refresh token>`: a renewal gives
 * another one, and the two ids say what it is of, as those of the token do.
 */
function keptValueOf({ accessToken, refreshToken, id, user }: StoredSession, short: boolean): string {
  if (!short) return `${accessToken}.${refreshToken}`;
  return ["", "", isId(id) ? id : "", isId(user) ? user : "", refreshToken].join(".");
}

/** The cookies that keep a session, one or chunks, whole or `short`. */
export async function keptCookiesOf(session: StoredSession, supabaseUrl: string, short = isShort(session)): Promise<Cookie[]> {
  const value = keptValueOf(session, short);
  // The name says nothing of the tokens, and is the same for whoever keeps the same session: two
  // visits at once may get two access tokens for it, but the same refresh token.
  return createChunks(keptCookieName(await hashOf(session), supabaseUrl), value);
}

/**
 * What stands for a session, with the refresh token it has, where neither must be read. The id is in it too, as a
 * refresh token of Supabase is short enough to look for it by its hash alone.
 */
export async function hashOf({ id, refreshToken }: StoredSession): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${id}.${refreshToken}`));
  return [...new Uint8Array(digest).slice(0, 8)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function decodeKept(value: string): StoredSession | undefined {
  const parts = value.split(".");
  if (value.startsWith("..") && parts.length > 4) {
    const [id, user] = [parts[2], parts[3]].map((one) => one || undefined);
    return { accessToken: "", refreshToken: parts.slice(4).join("."), id, user };
  }
  const accessToken = parts.slice(0, 3).join(".");
  if (!TOKEN.test(accessToken)) return undefined;
  return { accessToken, refreshToken: parts.slice(3).join("."), ...claimsOf(accessToken) };
}

/**
 * What a cookie with only this session holds. The expiry is the one of the token: a mix of chunks
 * may have the two tokens of a session and the `expires_at` of nobody. Without one, it has run out.
 */
export const cookieValueOf = ({ accessToken, refreshToken, exp = 1 }: StoredSession): string =>
  JSON.stringify({ access_token: accessToken, refresh_token: refreshToken, token_type: "bearer", expires_at: exp });

/**
 * A session with no access token as supabase-js can read it: with one that has run out and says nothing but
 * whose it is, so it is renewed before any use.
 */
export function toRenew({ refreshToken, id, user }: StoredSession): StoredSession {
  const accessToken = ["e30", stringToBase64URL(JSON.stringify({ session_id: id, sub: user, exp: 1 })), "none"].join(".");
  return { accessToken, refreshToken, ...claimsOf(accessToken) };
}

/**
 * A short mark of a refresh token, to know it again without writing it down (FNV-1a, 32 bits): not to keep it secret,
 * and with no `await`.
 */
export function tagOf(refreshToken: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < refreshToken.length; i++) hash = Math.imul(hash ^ refreshToken.charCodeAt(i), 0x01000193) >>> 0;
  return hash.toString(16).padStart(8, "0");
}

/** The `user` of a session cookie, as it says. */
export function userOf({ text = "" }: StoredSession): object | undefined {
  const { user } = parse(text);
  return typeof user === "object" && user !== null ? user : undefined;
}

/** Whether both are the same session with the same tokens. */
export const isSame = (a: StoredSession, b: StoredSession): boolean =>
  a.accessToken === b.accessToken && a.refreshToken === b.refreshToken;

/**
 * The session @supabase/ssr reads from the cookies: the whole cookie if there is one, or the
 * chunks; of a repeated name, the first.
 */
export const readStoredSession = (cookies: Cookie[], supabaseUrl: string): StoredSession | undefined =>
  decode(storedValue(cookies, sessionCookieName(supabaseUrl)));

/**
 * The refresh token supabase-js reads from the cookies, also when the access token beside it is none
 * that Supabase could have given, as in a mix of chunks: `readStoredSession` has no session then.
 */
export function refreshTokenIn(cookies: Cookie[], supabaseUrl: string): string | undefined {
  const { refresh_token: refreshToken } = parse(storedValue(cookies, sessionCookieName(supabaseUrl)));
  return typeof refreshToken === "string" && refreshToken ? refreshToken : undefined;
}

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
  if (isReadable(storedValue(cookies, name))) return cookies;
  if (!cookies.some((cookie) => isSessionCookie(cookie.name, supabaseUrl))) return cookies;
  return [...cookies.filter((cookie) => cookie.name !== name), { name, value: "no session" }];
}

/** Whether supabase-js can use what a session cookie holds. */
export function isReadable(text: string): boolean {
  const { access_token, refresh_token, expires_at, user } = parse(text);
  const isText = typeof access_token === "string" && typeof refresh_token === "string";
  return isText && refresh_token !== "" && typeof expires_at === "number" && (!user || typeof user === "object");
}

/**
 * Every session the session cookies of the lists hold, each pair of tokens once: a whole cookie,
 * chunks, and a name that comes more than once in a list read each time. The order of the header does not say which chunks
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

/**
 * The names of the cookies, chunks too, that keep nothing but sessions of which `is` says yes.
 */
export function keptNamesOf(is: (session: StoredSession) => boolean, lists: Cookie[][], supabaseUrl: string): string[] {
  const own = keptNames(lists, supabaseUrl).filter((name) => {
    const sessions = sessionsNamed(name, lists, decodeKept);
    return sessions.length > 0 && sessions.every(is);
  });
  return [...new Set(lists.flat().map(({ name }) => name))].filter((name) => own.includes(withoutChunk(name)));
}

// First the ones that are as Supabase gave them, as chunks of two sessions may not be, and of those the
// newest.
const byWorth = (a: StoredSession, b: StoredSession) =>
  Number(isShort(a)) - Number(isShort(b)) || Number(a.isSpliced ?? false) - Number(b.isSpliced ?? false) ||
  Number(Boolean(a.text) && a.expiresAt !== a.exp) - Number(Boolean(b.text) && b.expiresAt !== b.exp) || (b.exp ?? 0) - (a.exp ?? 0);

/**
 * The sessions without the ones that add nothing to the rest or to `known`, the best first: the same
 * tokens again, and a mix that others explain (`isMix`). Nor an access token that is cut in two chunks
 * when another session has its refresh token: of all that share the end, where that token is, one at
 * most is a session, and the refresh token is enough to end it.
 */
export function distinct(sessions: StoredSession[], known: StoredSession[] = []): StoredSession[] {
  const all = [...known];
  for (const one of sessions.filter(({ isMix }) => !isMix).toSorted(byWorth)) {
    const isKnown = all.some((other) => other.refreshToken === one.refreshToken &&
      (one.isSpliced || isShort(one) || other.accessToken === one.accessToken));
    if (!isKnown) all.push(one);
  }
  return all.slice(known.length);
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
        // The start of a kept one reads as a session with part of its refresh token.
        const isStart = read === decodeKept && chunk.length === MAX_CHUNK_SIZE && values(`${name}.${i + 1}`).length > 0;
        if (!isStart) add(value, all);
        if (chunk.length === MAX_CHUNK_SIZE) unfinished.push(all);
      }
      starts = unfinished;
    }
    const isAsGiven = ({ expiresAt, exp }: StoredSession) => expiresAt === exp;
    const given = ofList.filter(({ session }) => isAsGiven(session));
    for (const { session, chunks } of ofList) {
      const isMix = chunks.length > 1 && !isAsGiven(session) &&
        chunks.every((chunk, i) => given.some((one) => one.chunks[i] === chunk));
      const isSpliced = chunks.length > 1 && !textOf(chunks[0] ?? "").includes(session.accessToken);
      const same = found.find((one) => isSame(one, session));
      if (!same) found.push({ ...session, isMix, isSpliced });
      else {
        same.isMix &&= isMix;
        same.isSpliced &&= isSpliced;
      }
    }
  }
  return found;
}

// What the first chunk of a session says. It may end in the middle of a character, so it is read as
// bytes: the tokens are plain letters.
function textOf(chunk: string): string {
  if (!chunk.startsWith("base64-")) return chunk;
  const encoded = chunk.slice("base64-".length).replaceAll("-", "+").replaceAll("_", "/");
  try {
    return atob(encoded.slice(0, encoded.length - (encoded.length % 4)));
  } catch {
    return "";
  }
}

/** Whether one cookie has the two tokens of a session, so that no other one put its refresh token there. */
export const isOfOneCookie = ({ accessToken, refreshToken }: StoredSession, cookies: Cookie[]): boolean =>
  cookies.some(({ value }) => [accessToken, refreshToken].every((token) => textOf(value).includes(token)));

function* pairs<T>(starts: T[], chunks: string[]): Generator<[start: T, chunk: string]> {
  for (const start of starts) for (const chunk of chunks) yield [start, chunk];
}
