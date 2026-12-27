// Whether Supabase gave a token: by its signature and the public keys of the project, with no call for
// each token. It says nothing of whether the session is still valid, nor of the refresh token beside it.
import type { SupabaseClient } from "@supabase/supabase-js";

interface Key extends JsonWebKey {
  kid?: string;
}

// The keys of each project, as supabase-js has them in a cache of its own that it does not share.
const known = new Map<string, { keys: Key[]; at: number }>();
const TTL_MS = 10 * 60 * 1000;

async function keysIn(response: Response): Promise<Key[] | undefined> {
  try {
    const { keys } = await response.clone().json();
    return response.ok && Array.isArray(keys) ? keys : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Keeps the keys of an answer of Supabase, so that nobody asks twice. Once for each answer, as it comes: their ten
 * minutes count from now.
 */
export async function rememberKeys(supabaseUrl: string, response: Response): Promise<void> {
  const keys = await keysIn(response);
  if (keys) known.set(supabaseUrl, { keys, at: Date.now() });
}

// The header of a token, or nothing when it is no JSON.
function headerOf(token: string): { alg?: unknown; kid?: unknown } {
  try {
    return JSON.parse(atob((token.split(".")[0] ?? "").replaceAll("-", "+").replaceAll("_", "/"))) ?? {};
  } catch {
    return {};
  }
}

// The id of the key that says whether Supabase signed a token. None when it signs with a secret, or the token names none.
function kidOf(token: string): string | undefined {
  const { alg, kid } = headerOf(token);
  return typeof alg === "string" && typeof kid === "string" && kid && !alg.startsWith("HS") ? kid : undefined;
}
const has = (keys: Key[], kid: string) => keys.some((key) => key.kid === kid);

/** Whether the keys of the project are known, so that a visit need not ask for them to choose, and still are in `ms`. */
export const hasKeys = (supabaseUrl: string, ms = 0): boolean => (known.get(supabaseUrl)?.at ?? 0) + TTL_MS >= Date.now() + ms;

/** Whether a token names a key. Of one that does not, only Supabase says whose it is. */
export const namesKey = (token: string): boolean => kidOf(token) !== undefined;

/** Whether the keys that are known have the one a token names, and still do in `ms`. */
export function hasKeyOf(supabaseUrl: string, token: string, ms = 0): boolean {
  const kid = kidOf(token);
  return kid !== undefined && hasKeys(supabaseUrl, ms) && has(known.get(supabaseUrl)!.keys, kid);
}

/**
 * The keys of the project while `hasKeys`, for supabase-js to verify a token with. A renewal does not ask for them
 * then, and one that takes the whole time limit leaves none to ask in.
 */
export const knownKeys = (supabaseUrl: string): { keys: Key[] } | undefined =>
  hasKeys(supabaseUrl) ? { keys: known.get(supabaseUrl)!.keys } : undefined;

/**
 * Says of a token whether the project signed it, expired or not. `undefined` when it cannot tell: the
 * keys had no answer, the project signs with a secret, which only Supabase has, or its key is not one
 * of the project now, as when it was revoked: Supabase may still renew that session. `load` asks for the
 * keys, once; with a client that lives for longer than they last, once in that time.
 */
export function signatureChecker(
  supabaseUrl: string,
  verify: SupabaseClient["auth"]["getClaims"],
  ask: () => Promise<Response>,
): { isSigned: (token: string) => Promise<boolean | undefined>; load: () => Promise<Key[]> } {
  const checked = new Map<string, Promise<boolean | undefined>>();
  let asked: Promise<Key[]> | undefined;
  let since = Date.now();
  const load = () => (asked ??= ask().then(async (response) => (await keysIn(response)) ?? [], () => []));
  async function check(token: string): Promise<boolean | undefined> {
    const kid = kidOf(token);
    if (!kid) return headerOf(token).alg ? undefined : false;
    let list = hasKeys(supabaseUrl) ? known.get(supabaseUrl)!.keys : [];
    if (!has(list, kid)) {
      list = await load();
      if (!has(list, kid)) return undefined;
    }
    try {
      const { data, error } = await verify(token, { jwks: { keys: list as never }, allowExpired: true });
      return !error && Boolean(data);
    } catch {
      return false;
    }
  }
  const isSigned = (token: string) => {
    if (Date.now() - since > TTL_MS) {
      since = Date.now();
      asked = undefined;
      checked.clear();
    }
    const answer = checked.get(token) ?? check(token);
    checked.set(token, answer);
    return answer;
  };
  return { isSigned, load };
}
