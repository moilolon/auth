// An older copy that says who is visiting while the renewal hangs in `proxy.ts`: nobody was verified for the page.
import { inRoute, supabase } from "./sign-out-harness.ts"; // First: it sets Next.js up.
import assert from "node:assert/strict";
import { it } from "node:test";
import { NextRequest } from "next/server.js";
import { createRouteClient, getSession, SKIP_RENEWAL_HEADER, UNREACHABLE_HEADER, updateSession } from "../src/next.ts";
import { forwarded, hang, timed } from "./helpers.ts";

it("an older copy answers in proxy.ts while the renewal hangs: the page is told that nobody was verified, and its sign-out of the others renews first", async () => {
  const PAGE = "https://moilolon.com/p/panel";
  const now = Math.floor(Date.now() / 1000);
  const [older, newest] = [await supabase.issue("a", "live", { life: 60, iat: now - 7200 }), await supabase.issue("a", "expired", { ago: 10, iat: now - 70 })];
  const elsewhere = await supabase.issue("elsewhere", "live");
  supabase.start([older, newest, elsewhere], "families");
  let isPage = false;
  globalThis.fetch = async (input, init) => (String(input).includes("grant_type=refresh_token") && !isPage ? hang() : supabase.fetch(input, init));
  const cookie = [...older.cookies, ...newest.cookies].map(({ name, value }) => `${name}=${value}`).join("; ");
  await timed(async () => {
    const request = forwarded(PAGE, await updateSession(new NextRequest(PAGE, { headers: { cookie } })));
    assert.deepEqual([request.headers.has(SKIP_RENEWAL_HEADER), request.headers.has(UNREACHABLE_HEADER)], [false, true]);
    isPage = true;
    await inRoute(request, async (response) => {
      assert.equal(await getSession(), null);
      assert.equal((await createRouteClient(request, response).auth.signOut({ scope: "others" })).error, null);
    });
  });
  assert.deepEqual([...supabase.valid.keys()], ["a"]);
});
