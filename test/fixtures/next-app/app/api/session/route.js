import { createClient, createRouteClient, getSession, requireRole, safeNext } from "@moilolon/auth";
import { NextResponse } from "next/server";

export async function GET() {
  await requireRole("owner");
  await createClient();
  return NextResponse.json(await getSession());
}

export async function POST(request) {
  const response = NextResponse.redirect(safeNext(request.nextUrl.searchParams.get("next")));
  await createRouteClient(request, response).auth.signOut();
  return response;
}
