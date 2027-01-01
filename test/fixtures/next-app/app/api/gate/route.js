import { getVisitor } from "@moilolon/auth";
import { NextResponse } from "next/server";

export async function GET() {
  return NextResponse.json({ visitor: await getVisitor() });
}
