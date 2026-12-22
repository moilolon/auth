import { createClient, createRouteClient, getSession } from "@moilolon/auth";
import { NextResponse } from "next/server";

// `read` reads the session first, which renews it through `cookies()`; `jar` signs out through it.
export async function POST(request) {
  const response = NextResponse.json(null);
  const query = request.nextUrl.searchParams;
  if (query.has("read")) await getSession();
  await (query.has("jar") ? await createClient() : createRouteClient(request, response)).auth.signOut();
  response.cookies.set("marker", "1");
  return response;
}
