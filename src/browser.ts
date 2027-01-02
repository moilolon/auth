import type { CookieToSet } from "./client.ts";
import { isKeptCookie, isSessionCookie, isVerifierCookie, neverCookieName, personCookieName, signedInCookieName } from "./cookies.ts";
import type { SharedState } from "./state.ts";
import type { Cookie } from "./stored-session.ts";

// What a client has written the session cookies on. The sessions the browser sent are dealt with by
// then: a sign-out revoked them, or a visit kept them.
const written = new WeakSet<object>();

export const isRemoval = (cookie: CookieToSet) => cookie.value === "" || cookie.options?.maxAge === 0;

/**
 * What one client reads and writes of the browser's cookies, over what its parts share. What is taken from the object here
 * is set when the client is made and never again.
 */
export function browserOf(shared: SharedState) {
  const { config, url, store } = shared;

  const isSession = ({ name }: Cookie) => isSessionCookie(name, url);
  const ofThisProject = (name: string) =>
    [personCookieName(url), signedInCookieName(url), neverCookieName(url)].includes(name) || [isSessionCookie, isKeptCookie, isVerifierCookie].some((is) => is(name, url));
  const isHostOnly = ({ options }: CookieToSet) => config.cookieDomain !== undefined && !options.domain;
  const seen = async () => [store.getAll(), ...((await store.seen?.()) ?? [])];
  // The places that still say what the browser has: not what it sent, once a client has written.
  const lists = async () => (store.target && written.has(store.target) ? [store.getAll()] : await seen());
  const write = async (list: CookieToSet[], headers: Record<string, string>): Promise<boolean> => {
    if ((await store.setAll(list, headers)) === false) return false;
    if (store.target && list.some(isSession)) written.add(store.target);
    return true;
  };

  return { isSession, ofThisProject, isHostOnly, seen, lists, write };
}
