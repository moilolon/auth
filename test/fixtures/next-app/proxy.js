import { updateSession } from "@moilolon/auth";

export function proxy(request) {
  return updateSession(request);
}

export const config = { matcher: ["/api/session", "/api/who", "/api/data"] };
