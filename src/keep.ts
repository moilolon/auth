// What a visit writes to keep the sessions it takes from the session cookies: only which cookies, and
// what they hold. When it does is in `client.ts`.
import type { AuthConfig } from "./config.ts";
import { cookieOptions, cookieRemoval, isKeptCookie, keptCookieName, NOT_ALL_KEPT } from "./cookies.ts";
import { distinct, isSame, keptCookiesOf, keptSessions, type Cookie, type StoredSession } from "./stored-session.ts";

/**
 * What all the kept cookies of a browser may take of its `Cookie` header, names included and
 * whatever the visits: some twenty-five sessions, of which the newest have their access token too.
 * Node.js takes 16 KB of headers, and the session itself may need most of them.
 */
export const MAX_KEPT_LENGTH = 4_000;

/** What some cookies take of the `Cookie` header. */
export const lengthOf = (cookies: Cookie[]) =>
  cookies.reduce((sum, { name, value }) => sum + name.length + encodeURIComponent(value).length + "=; ".length, 0);

export interface ToKeep {
  session: StoredSession;
  /** How long its cookie lasts, when it is not as long as the one of a session. */
  maxAge?: number;
}

/**
 * The cookies to write so that the browser keeps these sessions, the first ones before, and the ones
 * it had: all of them within `MAX_KEPT_LENGTH`. The access token of a session may take most of that,
 * and the refresh token is enough to end it, so the ones that do not fit whole are kept short. When
 * not even that fits, `areAll` is false and a mark makes the next sign-out say so. `copy` is the
 * session the browser goes on with: it is the last one to get a place, and no mark says it has none.
 * With `isTight`, the ones that were not whole are kept short: the browser still has all its session
 * cookies, and the header has to have room for both.
 */
export async function keeping(
  config: AuthConfig,
  sessions: ToKeep[],
  copy: StoredSession | undefined,
  lists: Cookie[][],
  isTight = false,
): Promise<{ cookies: (Cookie & { options: object })[]; areAll: boolean }> {
  const url = config.supabaseUrl;
  const mark = { name: keptCookieName(NOT_ALL_KEPT, url), value: "1" };
  const had = keptSessions(lists, url);
  const ageOf = (one: StoredSession) => sessions.find(({ session }) => session === one)?.maxAge;
  // One cookie for each refresh token of a session, whatever the access token beside it.
  const wanted = distinct([...sessions.map(({ session }) => session), ...had]).filter(({ id, refreshToken }, i, list) =>
    list.findIndex((one) => one.id === id && one.refreshToken === refreshToken) === i);
  const all = await Promise.all([...wanted, ...(copy ? distinct([copy], wanted) : [])].map(async (session) => {
    const [short, whole] = [await keptCookiesOf(session, url, true), await keptCookiesOf(session, url)];
    return { session, short, whole, cookies: undefined as Cookie[] | undefined };
  }));
  let room = MAX_KEPT_LENGTH - lengthOf([mark]);
  // The shortest first: a planted one may have a refresh token of any length, and takes nobody's place.
  for (const one of all.toSorted((a, b) => Number(a.session === copy) - Number(b.session === copy) || lengthOf(a.short) - lengthOf(b.short))) {
    if (lengthOf(one.short) > room) continue;
    one.cookies = one.short;
    room -= lengthOf(one.short);
  }
  for (const one of all) {
    const more = lengthOf(one.whole) - lengthOf(one.short);
    const isTooMuch = isTight && !had.some((other) => isSame(other, one.session));
    if (!one.cookies || more > room || isTooMuch) continue;
    one.cookies = one.whole;
    room -= more;
  }
  const areAll = all.every(({ session, cookies }) => cookies || session === copy);
  const kept = all.flatMap(({ session, cookies = [] }) =>
    cookies.map((cookie) => ({ ...cookie, options: { ...cookieOptions(config), ...(ageOf(session) ? { maxAge: ageOf(session) } : {}) } })));
  if (!areAll) kept.push({ ...mark, options: { ...cookieOptions(config) } });
  // The ones the browser has are not written again, but for the sessions it loses now: another visit at the
  // same time, as a renewal in another host, may be removing that cookie.
  const lost = all.filter(({ session }) => sessions.some((one) => one.session === session)).flatMap(({ cookies = [] }) => cookies);
  const has = (one: Cookie) => !lost.some(({ name }) => name === one.name) &&
    lists.flat().some((cookie) => cookie.name === one.name && cookie.value === one.value);
  const names = [...new Set(lists.flat().map(({ name }) => name))].filter((name) => isKeptCookie(name, url) && name !== mark.name);
  return {
    cookies: [...names.filter((name) => !kept.some((cookie) => cookie.name === name)).map((name) => cookieRemoval(name, config)), ...kept.filter((cookie) => !has(cookie))],
    areAll,
  };
}
