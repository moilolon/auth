// What `proxy.ts` tells the clients after it, in the same request, of a renewal Supabase refused for no reason of
// the session: the answer, as it came, so that each one goes on as if it had asked.
import { hashOf, type StoredSession } from "./stored-session.ts";

/** An answer to a renewal that says nothing of the session, the session it is of and when it came. */
export interface Refusal {
  session: StoredSession;
  answer: Response;
  at: number;
}

// supabase-js reads the code of an error only with it.
const API_VERSION = "x-supabase-api-version";
/** How long the header may be. A longer answer is of a gateway, and it goes unsaid: whoever needs it asks again. */
const MAX_TOLD_LENGTH = 1_000;
/** How far ahead the clock of `proxy.ts` may be: it may run on another machine than the page. */
const MAX_AHEAD_MS = 1_000;

/** The value of the header, or nothing when it does not fit. */
export async function refusalHeader({ session, answer, at }: Refusal): Promise<string | undefined> {
  const said = [await hashOf(session), at, answer.status, answer.headers.get(API_VERSION), await answer.text()];
  const value = encodeURIComponent(JSON.stringify(said));
  return value.length <= MAX_TOLD_LENGTH ? value : undefined;
}

/**
 * The answer a header has about the renewal of a session, or nothing when it is of another one, or of longer ago than
 * `maxAge`: an old refusal may not be so any more. Only a refusal: where no `proxy.ts` runs the visitor may have
 * written it, and no session is taken from here.
 */
export async function refusalOf(header: string, session: StoredSession, maxAge: number): Promise<Response | undefined> {
  try {
    const [hash, at, status, version, body] = JSON.parse(decodeURIComponent(header));
    const age = typeof at === "number" ? Date.now() - at : NaN;
    if (!(age >= -MAX_AHEAD_MS && age <= maxAge)) return undefined;
    if (hash !== (await hashOf(session)) || !(status >= 400 && status < 500)) return undefined;
    return new Response(String(body), { status, headers: version ? { [API_VERSION]: String(version) } : {} });
  } catch {
    return undefined; // Not one this package wrote.
  }
}
