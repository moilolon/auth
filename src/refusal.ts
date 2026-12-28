// What `proxy.ts` tells the clients after it, in the same request, of a renewal Supabase refused for no reason of
// the session: the answer, as it came, so that each one goes on as if it had asked.
import { hashOf } from "./stored-session.ts";

/** An answer to a renewal that says nothing of the session, and the refresh token it is of. */
export interface Refusal {
  refreshToken: string;
  answer: Response;
}

// supabase-js reads the code of an error only with it.
const API_VERSION = "x-supabase-api-version";
/** How long the header may be. A longer answer is of a gateway, and it goes unsaid: whoever needs it asks again. */
const MAX_LENGTH = 1_000;

/** The value of the header, or nothing when it does not fit. */
export async function refusalHeader({ refreshToken, answer }: Refusal): Promise<string | undefined> {
  const said = [await hashOf(refreshToken), answer.status, answer.headers.get(API_VERSION), await answer.text()];
  const value = encodeURIComponent(JSON.stringify(said));
  return value.length <= MAX_LENGTH ? value : undefined;
}

/**
 * The answer a header has about a refresh token, or nothing when it is of another one. Only a refusal: where no
 * `proxy.ts` runs the visitor may have written it, and no session is taken from here.
 */
export async function refusalOf(header: string, refreshToken: string): Promise<Response | undefined> {
  try {
    const [hash, status, version, body] = JSON.parse(decodeURIComponent(header));
    if (hash !== (await hashOf(refreshToken)) || !(status >= 400 && status < 500)) return undefined;
    return new Response(String(body), { status, headers: version ? { [API_VERSION]: String(version) } : {} });
  } catch {
    return undefined; // Not one this package wrote.
  }
}
