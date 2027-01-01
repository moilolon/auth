import { loginUrl, noAccessUrl, sessionOf, updateSession } from "@moilolon/auth";
import { NextResponse } from "next/server";

// `/api/gate` is a private page whose `proxy.ts` sends away who may not enter, as dashboard's does.
export async function proxy(request) {
  const response = await updateSession(request);
  if (request.nextUrl.pathname !== "/api/gate") return response;
  const session = await sessionOf(request, response);
  if (session?.role === "owner") return response;
  const away = NextResponse.redirect(session ? noAccessUrl() : loginUrl(request.nextUrl.href));
  // What the renewal changed in the cookies goes along.
  for (const cookie of response.headers.getSetCookie()) away.headers.append("Set-Cookie", cookie);
  return away;
}

export const config = { matcher: ["/api/session", "/api/who", "/api/data", "/api/gate", "/api/rules"] };
