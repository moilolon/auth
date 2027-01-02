<div align="center">

# <img src="assets/icon.png" alt="" width="40" align="absmiddle"> Auth

**The session the moilolon.com sites share: one sign-in for every Next.js app under the domain**

![Next.js](https://img.shields.io/badge/Next.js-000000?style=for-the-badge&logo=nextdotjs&logoColor=white)
![Supabase](https://img.shields.io/badge/Supabase-3FCF8E?style=for-the-badge&logo=supabase&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white)
![npm](https://img.shields.io/badge/npm-CB3837?style=for-the-badge&logo=npm&logoColor=white)

<img src="assets/cover.png" alt="Cover: one session, and the moilolon.com sites it opens" width="820">

</div>

---

## ✨ What this is

`@moilolon/auth` tells a Next.js site under `moilolon.com` who is visiting. One sign-in is good on
every subdomain. I wrote it for my own sites; it is public so that they can install it without a
token.

| | |
| --- | --- |
| **Who signs in** | Whoever is on the list of the Supabase project, with GitHub |
| **Where** | Only at `moilolon.com/login`; the other sites send the visitor there |
| **What a site gets** | The session, its role, and a way to keep a page for one role or several |

---

## 📦 What it includes

| Export | What it does |
| --- | --- |
| `createClient` | Supabase client for pages, actions and routes that only read the session |
| `createRouteClient` | Supabase client for routes that sign in or out |
| `updateSession` | Renews the session from `proxy.ts` |
| `authMatcher` | Lists the routes `proxy.ts` should run on |
| `getSession` | The session read from a verified token, or `null` |
| `requireRole` | The session with that role; anyone else goes to the sign-in or to «no access» |
| `getVisitor`, `readVisitor` | As `getSession`, but tells «nobody» from «cannot tell» |
| `UNKNOWN`, `saysNobody` | The «cannot tell» answer, and whether a Supabase error means «nobody» |
| `sessionOf` | The session inside `proxy.ts`, after `updateSession` |
| `clearVerifiers` | Removes the temporary cookies of a sign-in, in its callback |
| `sharedCookieOptions`, `removeCookie` | A cookie of the site's own, for the same hosts as the session |
| `safeNext`, `allowedHosts`, `allowedOrigin` | Check a return address or an origin against the list of sites |
| `loginUrl`, `noAccessUrl` | The addresses of the sign-in and of «no access» |
| `NEXT_HEADER` | The request header where `updateSession` writes the address of the page asked for |

---

## 🧭 How it works

```mermaid
flowchart LR
  V[Visitor] -->|private page| S[A site under moilolon.com]
  S -->|no session| L[moilolon.com/login]
  L -->|GitHub| G[Supabase Auth]
  G -->|is on the list?| L
  L -->|cookie for .moilolon.com| S
  S -->|verified token, role| P[The page]
```

- The session is a cookie that JavaScript cannot read. It never holds the GitHub token.
- With `AUTH_COOKIE_DOMAIN`, the cookie is for the whole domain.
- Scripts in a page never call Supabase. Each site's server does.
- To sign in, `moilolon.com` sends the visitor to GitHub through Supabase. Its server finishes the
  sign-in when they come back.
- The role is the claim `user_role` of the session's token. The Supabase project writes it.
- A site reads the role only after checking the signature of the token.
- Public pages do not go through the renewal, so they stay static.
- Signing out removes the cookie and ends the person's sessions at Supabase, on every device.

### 🔐 What is public

All of it. The package holds no key and knows no table and no role by name. Each site gives it the
address and the publishable key of the Supabase project through its environment, and says in its
pages which roles may enter.

---

## ⚙️ Configuration

A site sets these variables:

| Variable | Where | What it is |
| --- | --- | --- |
| `SUPABASE_URL` | Preview and Production | The address of the Supabase project |
| `SUPABASE_PUBLISHABLE_KEY` | Preview and Production | Its publishable key |
| `AUTH_COOKIE_DOMAIN` | Production only | `.moilolon.com`. Without it the cookie belongs to the site's own host, which is what a preview and `localhost` need |
| `AUTH_LOGIN_URL` | Optional | Where the sign-in is. By default, `https://moilolon.com/login`; «no access» is `/no-access` on the same host |
| `AUTH_ALLOWED_HOSTS` | Optional | The sites the sign-in may send back to, comma separated and exact (`localhost:3000` for local work; never a wildcard). By default, `moilolon.com`, `portfolio.moilolon.com` and `dashboard.moilolon.com` |

**A new host.** `AUTH_ALLOWED_HOSTS` replaces the default list, so write every host you need in it.
Each site reads its own: set it in the new site and in the one that serves the sign-in.

---

## 🚀 Getting started

```bash
npm install @moilolon/auth @supabase/ssr @supabase/supabase-js
```

Set the variables, then add `proxy.ts`. Next.js needs the matcher written out, as here.
`authMatcher` gives a list to test yours against.

```ts
import type { NextRequest } from "next/server";
import { updateSession } from "@moilolon/auth";

export const proxy = (request: NextRequest) => updateSession(request);

export const config = { matcher: ["/p/panel/:path*", "/api/session"] };
```

A private page. A list of roles lets in any of them.

```ts
import { requireRole } from "@moilolon/auth";

export default async function Page() {
  const session = await requireRole("owner"); // or ["owner", "editor"]
  return <p>{session.email}</p>;
}
```

Sign out with `createRouteClient`. Build the response first and return that same one.

```ts
import { NextResponse, type NextRequest } from "next/server";
import { createRouteClient } from "@moilolon/auth";

export async function POST(request: NextRequest) {
  const response = NextResponse.redirect(new URL("/", request.url), 303);
  const { error } = await createRouteClient(request, response).auth.signOut();
  if (error) console.error(error);
  return response;
}
```

Rules for the site:

- Renew the session in `proxy.ts` only.
- A route handler that uses `createClient`, `getSession`, `getVisitor` or `requireRole` sets
  `Cache-Control: private, no-store` itself.
- A route that says who is signed in (`/api/session`) uses `getVisitor()`. It gives a session,
  `null` (nobody) or `UNKNOWN` (cannot tell).
- That route lets another site read its answer only when `allowedOrigin` accepts the `Origin`. It
  always sends `Vary: Origin`.
- `proxy.ts` may redirect by what `sessionOf(request, response)` gives. The page still calls
  `requireRole`.
- That redirect copies the `Set-Cookie` lines of `updateSession`'s response and is
  `private, no-store`.
- The sign-in callback always calls `clearVerifiers(request, response)`.
- A cookie of your own takes `sharedCookieOptions()`. You say whether it is `httpOnly`.
- Remove that cookie with `removeCookie`, giving the `path` it was written with.
- Call `loginUrl(next)` and `noAccessUrl()` on the server. `next` is an absolute URL.

In this repo:

```bash
npm install
npm test   # types, build and tests; no network
```

---

<div align="center">
<sub><a href="https://moilolon.com">moilolon.com</a> · <a href="https://github.com/moilolon">@moilolon</a></sub>
</div>
