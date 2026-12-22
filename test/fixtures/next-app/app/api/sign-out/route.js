import { createClient, createRouteClient, getSession } from "@moilolon/auth";
import { cookies } from "next/headers";
import { NextResponse } from "next/server";

// `read` reads the session first, which renews it through `cookies()`, and `twice` through another
// client, which renews it onto the response; `write` writes a cookie of its own through
// `cookies()`, and `jar` signs out through it.
export async function POST(request) {
  const response = NextResponse.json(null);
  const query = request.nextUrl.searchParams;
  if (query.has("write")) (await cookies()).set("other", "1");
  if (query.has("read")) await getSession();
  if (query.has("twice")) await createRouteClient(request, response).auth.getSession();
  await (query.has("jar") ? await createClient() : createRouteClient(request, response)).auth.signOut();
  response.cookies.set("marker", "1");
  return response;
}
