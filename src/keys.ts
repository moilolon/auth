// Whether Supabase gave a token: by its signature and the public keys of the project, with no call for
// each token. It says nothing of whether the session is still valid, nor of the refresh token beside it.
import type { SupabaseClient } from "@supabase/supabase-js";

interface Key extends JsonWebKey {
  kid?: string;
}

// The keys of each project, as supabase-js has them in a cache of its own that it does not share.
const known = new Map<string, { keys: Key[]; at: number }>();
const TTL_MS = 10 * 60 * 1000;

/** Takes the keys from an answer Supabase gave to somebody else, so that nobody asks twice. */
export async function rememberKeys(supabaseUrl: string, response: Response): Promise<Key[]> {
  try {
    const { keys } = await response.clone().json();
    if (!response.ok || !Array.isArray(keys)) return [];
    known.set(supabaseUrl, { keys, at: Date.now() });
    return keys;
  } catch {
    return [];
  }
}

// The header of a token, or nothing when it is no JSON.
function headerOf(token: string): { alg?: unknown; kid?: unknown } {
  try {
    return JSON.parse(atob((token.split(".")[0] ?? "").replaceAll("-", "+").replaceAll("_", "/"))) ?? {};
  } catch {
    return {};
  }
}

/** Whether the keys of the project are known, so that a visit need not ask for them to choose. */
export const hasKeys = (supabaseUrl: string): boolean => (known.get(supabaseUrl)?.at ?? 0) + TTL_MS >= Date.now();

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
 * keys, once.
 */
export function signatureChecker(
  supabaseUrl: string,
  verify: SupabaseClient["auth"]["getClaims"],
  ask: () => Promise<Response>,
): { isSigned: (token: string) => Promise<boolean | undefined>; load: () => Promise<Key[]> } {
  const checked = new Map<string, Promise<boolean | undefined>>();
  let asked: Promise<Key[]> | undefined;
  const load = () => (asked ??= ask().then((response) => rememberKeys(supabaseUrl, response), () => []));
  async function check(token: string): Promise<boolean | undefined> {
    const { alg, kid } = headerOf(token);
    if (typeof alg !== "string" || typeof kid !== "string" || alg.startsWith("HS")) return alg ? undefined : false;
    const { keys, at } = known.get(supabaseUrl) ?? { keys: [], at: 0 };
    const has = (list: Key[]) => list.some((key) => key.kid === kid);
    let list = keys;
    if (!has(keys) || at + TTL_MS < Date.now()) {
      list = await load();
      if (!has(list)) return undefined;
    }
    try {
      const { data, error } = await verify(token, { jwks: { keys: list as never }, allowExpired: true });
      return !error && Boolean(data);
    } catch {
      return false;
    }
  }
  const isSigned = (token: string) => {
    const answer = checked.get(token) ?? check(token);
    checked.set(token, answer);
    return answer;
  };
  return { isSigned, load };
}
