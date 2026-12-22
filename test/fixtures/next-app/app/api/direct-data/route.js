import { createClient, requireRole } from "@moilolon/auth";
import { NextResponse } from "next/server";

// Two clients, as a private page that reads data: the one of `requireRole` and its own.
export async function GET() {
  const { role } = await requireRole("owner");
  const { data } = await (await createClient()).from("messages").select();
  return NextResponse.json({ role, rows: data });
}
