import { allowedOrigin, createClient, getVisitor, loginUrl, noAccessUrl, readVisitor, removeCookie, saysNobody, sharedCookieOptions, UNKNOWN } from "@moilolon/auth";
import { cookies } from "next/headers";
import { NextResponse } from "next/server";

// What a site does with the rules of the package, as home's `/api/session` and its sign-in routes: who is visiting,
// or that Supabase did not say; a cookie of its own, shared as the session is, and its removal; who may read the
// answer; and where the sign-in is. `write` also writes through `cookies()`, which Next.js merges with the response.
export async function GET(request) {
  const query = request.nextUrl.searchParams;
  const visitor = await getVisitor();
  const again = query.has("again") ? await readVisitor(await createClient()) : undefined;
  const response = NextResponse.json({
    visitor,
    again,
    unknown: visitor === UNKNOWN,
    options: sharedCookieOptions(),
    origin: allowedOrigin(request.headers.get("origin")),
    login: loginUrl(query.get("next")),
    noAccess: noAccessUrl(),
    nobody: [saysNobody({ code: "session_not_found" }), saysNobody({ status: 429, code: "over_request_rate_limit" })],
  });
  if (query.has("write")) (await cookies()).set("other", "1");
  if (query.has("set")) response.cookies.set("mark", "1", sharedCookieOptions());
  else removeCookie(response, "mark");
  removeCookie(response, "next", { path: "/auth", httpOnly: true });
  return response;
}
