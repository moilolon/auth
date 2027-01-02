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

`@moilolon/auth` is the piece every Next.js site under `moilolon.com` uses to know who is
visiting. The visitor signs in once, at `moilolon.com/login`, and the session is good on every
subdomain; each site only asks this package whether there is a session and which role it has.
It is written for my own sites, and it is public so that they can install it without a token.

| | |
| --- | --- |
| **Who signs in** | Whoever is on the list of the Supabase project, with GitHub |
| **Where** | Only at `moilolon.com/login`; the other sites send the visitor there |
| **What a site gets** | The session, its role, and a way to keep a page for one role or several |

---

## 📦 What it includes

| Piece | What it does |
| --- | --- |
| `createClient`, `createRouteClient` | The Supabase clients a site uses on the server (pages and actions; routes that sign in or out), with the session cookie set for the whole domain, `httpOnly`, and never the GitHub token. Under `x-moilolon-auth-skip-renewal` they use the token as it is, without renewing it; under `x-moilolon-auth-unreachable` too, unless it has expired: then they renew it, which is what a sign-out needs to revoke the session. Under `x-moilolon-auth-refused`, to say who is visiting, they go by the refusal it carries, for 10 s, without asking for that renewal again |
| `updateSession`, `authMatcher` | What a site calls from its `proxy.ts` to renew the session, and the routes it should run on: the private ones, the sign-in ones and `/api/session`, never a file or a public page. When Supabase does not answer it in time and it cannot verify the visitor, it tells the page with the request header `x-moilolon-auth-unreachable`; when only the renewal hung and the token is still valid, with `x-moilolon-auth-skip-renewal`; when Supabase refused the renewal without saying that the session is over, with `x-moilolon-auth-refused`. It removes the three from whatever the browser sent |
| `getSession`, `requireRole` | Who is visiting, read from a verified token (no session, with no call to Supabase, under `x-moilolon-auth-unreachable`); a page for one role, or for a list of them, sends anyone else to the sign-in (with `?next=`) or to «no access» |
| `getVisitor`, `readVisitor`, `saysNobody`, `UNKNOWN` | Who is visiting, for a site that has to tell «nobody» from «Supabase did not say», as one that answers the other sites who is signed in. `getVisitor()` gives the session; `null` when there is nobody for sure (no session, a token that is not the project's, or Supabase saying by its code that the session is over, that it will never take its refresh token or that the token is not good), and also, for that request, when a sign-out of this browser noted the session as ended, its token is still good and Supabase does not say whether it is over (or, when it is over, does not say of another session of the same person whose token is still good); or `UNKNOWN` (a 429, a 5xx, no answer in time, also under `x-moilolon-auth-unreachable`, a renewal that a hook or a ban refuses). `getSession` answers `null` to both. `readVisitor(client)` is the same for a client the site made, and `saysNobody(error)` says it of the error `getClaims()` or `getUser()` returned |
| `sessionOf` | For a `proxy.ts` that has to know who is visiting, as one that sends away who may not enter before the page runs: `sessionOf(request, response)`, with the response `updateSession` returned, gives the session or `null`. It reads what the page will read, the cookies `updateSession` renewed under the headers it set, so a renewal that hung or was refused there is not asked for again |
| `clearVerifiers` | What the sign-in callback calls, `clearVerifiers(request, response)`, to remove the PKCE verifier cookies however the sign-in ended: a cancelled or failed one leaves them in the browser. `signOut` removes them by itself. A visit that finds a session over leaves them, so a sign-in under way can still finish |
| `sharedCookieOptions`, `removeCookie` | For a cookie of the site's own that goes with the session (a marker its scripts read, where to go back after the sign-in). `sharedCookieOptions()` gives the `domain`, `secure`, `sameSite`, `path` and `maxAge` of the session cookie, and no `httpOnly`, which the site says. `removeCookie(response, name, { path, httpOnly })` removes it as the package removes its own: with `AUTH_COOKIE_DOMAIN`, the one of the site's own host too |
| `safeNext`, `allowedHosts`, `allowedOrigin` | Where the sign-in may send the visitor back: only the sites on the list. `allowedOrigin(origin)` gives an `Origin` header back when it is exactly one of those sites, and `null` when not: for a route that lets them read its answer, or takes a form only from them |
| `loginUrl`, `noAccessUrl` | Where the sign-in is (`loginUrl(next)` adds `?next=` when `next` is a place it may send back to) and the «no access» page beside it: the two addresses `requireRole` sends to. Both read the site's variables, so call them on the server. Give `next` as an absolute URL: the sign-in is on another host. |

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

The session lives in a cookie of the whole domain that JavaScript cannot read. The browser never
talks to Supabase: signing in, coming back and reading data all go through each site's server.
A site renews the session in its `proxy.ts`, never on a public page, so those stay
static. The role comes inside the token, as the claim `user_role`, written by the Supabase project and
never by the visitor, and it is checked against the token's signature, not against what the
cookie says.

A response on which `createRouteClient` or `updateSession` sets or removes a session cookie is
marked not to be cached (`Cache-Control` with `no-store`). `createClient`, and `getSession`,
`getVisitor` and `requireRole`, which use it, write through Next.js's `cookies()` and set no header: a
route handler that calls them sets `Cache-Control: private, no-store` on its own answer.

A renewal that fails because Supabase is busy (a 429) or unreachable, or because something other
than the session is wrong (a hook of the project, a publishable key that is refused), never closes
the session: the cookie stays as it was and the next request tries again. Only Supabase saying that
the session is over, or that it will never take that refresh token (one it did not give, or one from
after its database was put back), closes it. Signing out (`client.auth.signOut()`) always clears the
cookies, even when the token had expired and Supabase is busy or unreachable; only with the scope
`others`, which keeps this session, do they stay. What it clears depends on the client:

- **`createRouteClient`**, the one to sign out with: the session cookies the visitor sent, the ones
  already written on the response and the ones written through Next.js's `cookies()`.
- **`createClient`**: the ones the visitor sent and the ones written through `cookies()`. A session
  another client wrote on the response stays, and the visitor is still signed in.

With `AUTH_COOKIE_DOMAIN`, both also remove the cookies of the same names that belong to the site's
own host, from before the domain was set. Each name then gets two `Set-Cookie` lines, and the one of
the host alone has a space after the name (`sb-<ref>-auth-token =`). Next.js keeps one line per name
when it merges the cookies of a route, so without the space one of the two would be lost. For the
browser it is the same name: RFC 6265, section 5.2, tells it to remove the whitespace around it.
Chrome, Edge and Brave were tried and remove both cookies. For the others there is the web platform
test [`cookies/name/name.html`](https://wpt.fyi/results/cookies/name/name.html), which sets `test =3`
and expects `test=3` (results of December 2026): Firefox 162 passes it. Safari 27.3 fails every case
of that file, because cookies of other tests are still there, but the cookie it reports for this one
is `test=3`, without the space. It is not verified on a device with Safari.

A sign-out revokes at Supabase every session it finds in those same places, not only the one the
client reads: the two of a browser that holds a cookie of the host alone and another of the domain,
and one renewed earlier in the same route (`getSession`, `requireRole`, `createClient`). It asks for
them at the same time, inside the time limit below; only an older copy of a session waits for its
newest one, half that time at most. What a cookie says of itself is never a reason
to leave a session out: a forged one cannot pass for the renewal of the real one and keep it alive. A
sign-out ends the sessions one by one: the one the client reads and 32 more at most. When those Supabase signed are more
than 32, it signs the people the rest belong to out of every device, whatever the scope. What is still left out stays
valid, and `signOut()` returns an error.

When the browser holds several sessions, a page goes on with the one it reads, in its newest copy. When that
copy has run out and its renewal fails for no reason of the session, an older copy with a token still good, signed by
Supabase, says who is visiting to `getSession`, `requireRole`, `getVisitor` and `client.auth.getClaims()` (a data
query of that request has no session), and is neither written nor renewed. If
Supabase says that session is over, it goes on with another one of the same person, never with one of
somebody else. The page leaves the browser with that one session. Another of the same person, which
nobody could use any more, is revoked when its token is still good; the ones it cannot revoke go to
cookies of their own (`sb-<ref>-auth-token-kept-<id>`, with the same options as the session's), and so
does a copy of the one it goes on with, for its next two renewals. Only a sign-out revokes what those
cookies hold; a page removes one when Supabase has said that its session is over, the copy at its second
renewal, and the ones that no longer fit in the header, and then the next sign-out returns an error. A page that
renews the session, or finds it over, also asks about the ones kept with a token still good, eight at most, and removes
those that are over.

A refresh token that Supabase says it will never take is not asked about again for an hour at least: its mark,
and no token, goes to the cookie `sb-<ref>-auth-token-never`. A sign-out asks again and removes it.

With `AUTH_COOKIE_DOMAIN`, a sign-in leaves the id of its session, and no token, in a cookie of the domain,
`sb-<ref>-auth-token-signed-in`. Every site shows the session of the last sign-in while the browser has it,
also when a site holds another in a cookie of its own host, or a page that was loading writes the one before
over it. No clock decides which is the last: each sign-in writes its id over the one before. The next
sign-out removes it.

A site may hold a cookie of its own host from before `AUTH_COOKIE_DOMAIN`, of somebody else than the one
of the domain. Until somebody signs in, the page goes on with the person that site was showing: it leaves the
id of their session, and no token, in a cookie of that host alone, `sb-<ref>-auth-token-person`. It counts
until that session is signed out or over, or until somebody signs in on any of the sites.

A sign-out leaves one cookie, `sb-<ref>-auth-token-signed-out`, for as long as the access tokens it found
last, and an hour at least. The Supabase project says how long a token lasts, and the package reads it from the
token: ten minutes at `moilolon.com`, where the cookie then lasts an hour. It has the ids of the sessions it
signed out and no token: if a page that was still loading writes one of them back, the next one asks Supabase
before it believes it.

`signOut()` returns an error unless Supabase confirms, for every session the browser sent with that request (a
site is not sent the cookies of another site's own host), that it ended it or has no such session: a call
failed, Supabase refused one for something else (a hook, a ban, a gateway, a refresh token that had been
used, or one it will never take), or somebody other than Supabase answered it. The cookies are removed all the same. There is no
error when Supabase says that a session was already over or that it does not know its token, as with a
forged cookie, or when another of the calls ended it (one is enough for all the sessions of a person, unless the scope is
`local`; with `global` that call has to have signed the person out of every device). Two things it cannot tell: with
`global`, a sign-out from a session that was already over ends no other session of that person and returns no error; and
where the project deletes a refresh token a day after it was used, Supabase answers for one it has deleted as for a session
that is over, though that session may still be valid: another site of the domain may hold it renewed in a cookie of its
own, or its last renewal may never have reached the browser. It does not throw for what the cookies
hold. When Supabase refuses, for something else than the session, the renewal a sign-out needs to end one of those
sessions (the one the client reads, also when a page had already asked for it, or any other one the browser sent), the
sign-out asks for that session once more, after everything else it asks for and in the time that leaves (not with the
scope `others`, nor while another sign-out of the same client is on its way). Of several copies of one session refused
so, it asks again for the one it asked for first; of the session the client reads, for a newer copy the browser has
(or any other, when the one read is forged) before the one read, when Supabase signed that copy, or when the process has no signing keys to tell. So a sign-out that
would have failed at once may take some seconds more, inside the same time limit, and makes up to two more calls for
each session or copy it asks for again, and one for the signing keys. A call that fails after the renewal it needed, or
one that signs a person out of every device, is also made once more, with what that renewal gave. When the browser holds more than eight others, neither is done for
the ones whose token it cannot tell that Supabase signed, but for the first eight of them.

Supabase has 5 seconds to answer all that a page asks to know who is visiting (the signing keys, the
renewal of the token and the check of a token that cannot be verified with those keys). After that
it counts as unreachable and the cookie stays. The request then has no session (`requireRole`
sends the visitor to the sign-in, `updateSession` lets the page run), except when it was the
renewal of a token with less than 90 seconds left: that token is still verified and used. A
sign-out has 5 seconds too, and 5 more when a token had expired: one limit to renew it and one, from
there, for what ends the sessions, so a Supabase that is slow and does answer may hold it for about
10. It removes the cookies whether Supabase answers or not; without an answer only this browser is
sure to be signed out, as the session may stay valid at Supabase.

The 5 seconds are of each client. On the routes of `proxy.ts`, when `updateSession` runs out of time
and it cannot verify the visitor, the page does not ask again, so it is held for about 5 seconds
even when everything hangs. A sign-out adds its own 5: about 10 with everything hung. A network
error that fails at once says nothing: the page tries again by itself.

When Supabase refuses the renewal for something else than the session (a hook, too many requests, an
error of its own), `proxy.ts` passes that answer to the page, and the clients the page creates get it
without asking again, with the same result and the same error. The next request asks again, and so do a
sign-out and a sign-in in the same one.

When only the renewal hangs and the token is still valid, the visitor keeps the session and gets
the page after those same 5 seconds: `proxy.ts` tells it not to try the renewal again, and every
client the page creates (`requireRole`, `getSession`, a query through `createClient`) verifies
and uses the token it has. The next request tries the renewal again. A route without `proxy.ts`
waits for its own calls: 5 seconds for each client it creates.

| What hangs | With `proxy.ts` | Without it |
| --- | --- | --- |
| The renewal of an expired token | About 5 s, no session | About 5 s per client, no session |
| The renewal of a token still valid | About 5 s, with the session | About 5 s per client, with the session |
| The signing keys, when the server got them in the last ten minutes | With the session, at once. If that renewal hangs too, about 5 s | With the session, at once. If that renewal hangs too, about 5 s per client |
| The signing keys, when it did not | About 5 s, no session | About 5 s per client, no session |

Under either of the first two headers a sign-out uses the token it has, without renewing it first.
Only when the token has expired and Supabase did not answer `proxy.ts` does it try the renewal once
more, so that the session is revoked if Supabase answers again; if not, it only removes the cookies.

No header carries a session, user or role. Whoever forges `x-moilolon-auth-unreachable` can
only get «no session» for that request; whoever forges `x-moilolon-auth-skip-renewal`, a valid
token used without being renewed, or an expired one refused as always; whoever forges
`x-moilolon-auth-refused`, the same, and only for a refresh token they have.

### 🔐 What is public

All of it. The package holds no key and knows no table and no role by name: each site gives it the address
and the publishable key of the Supabase project through its own environment, and says in its pages
which roles may enter.

---

## ⚙️ Configuration

A site that uses the package sets these variables:

| Variable | Where | What it is |
| --- | --- | --- |
| `SUPABASE_URL` | Preview and Production | The address of the Supabase project |
| `SUPABASE_PUBLISHABLE_KEY` | Preview and Production | Its publishable key |
| `AUTH_COOKIE_DOMAIN` | Production only | `.moilolon.com`. Without it the cookie belongs to the site's own host, which is what a preview and `localhost` need |
| `AUTH_LOGIN_URL` | Optional | Where the sign-in is. By default, `https://moilolon.com/login`; «no access» is `/no-access` on the same host |
| `AUTH_ALLOWED_HOSTS` | Optional | The sites the sign-in may send back to, comma separated and exact (`localhost:3000` for local work; never a wildcard). By default, `moilolon.com`, `portfolio.moilolon.com` and `dashboard.moilolon.com` |

The cookie is always `secure`, except under `next dev` with no `AUTH_COOKIE_DOMAIN`, where the page
is plain `http` and Safari would drop it.

---

## 🚀 Getting started

In a site:

```bash
npm install @moilolon/auth @supabase/ssr @supabase/supabase-js
```

`proxy.ts` (Next.js reads the matcher as a literal, so it is written out; `authMatcher` gives a
list to check it against: the private routes and, unless told `{ authRoutes: false }`, `/api/session`
and the ones of a site that signs people in):

```ts
import type { NextRequest } from "next/server";
import { updateSession } from "@moilolon/auth";

export const proxy = (request: NextRequest) => updateSession(request);

export const config = { matcher: ["/p/panel/:path*", "/api/session"] };
```

A last path segment that ends in a dot and letters or digits (`/p/panel/a.b`) is taken for a file
and is not renewed. Where a route has no `proxy.ts`, `requireRole("owner", { next })` takes an
absolute `next` (`https://site/page`).

A private page:

```ts
import { requireRole } from "@moilolon/auth";

export default async function Page() {
  const session = await requireRole("owner"); // the sign-in with ?next=, or «no access»
  return <p>{session.email}</p>;
}
```

A page for several roles takes a list, and any one of them is enough. `session.role` says which one the
visitor has. An empty list lets nobody in:

```ts
const session = await requireRole(["owner", "editor"]);
```

A route that says who is signed in, as the one the other sites ask. «Supabase did not say» is not
«nobody»: the visitor may have a session, so nothing that depends on there being none is done.

```ts
import { allowedOrigin, getVisitor, UNKNOWN } from "@moilolon/auth";

export async function GET(request: Request) {
  const visitor = await getVisitor(); // a session, null or UNKNOWN
  const response = visitor === UNKNOWN
    ? Response.json({ error: "unavailable" }, { status: 503 })
    : Response.json({ user: visitor && { role: visitor.role } });
  response.headers.set("Cache-Control", "no-store");
  response.headers.set("Vary", "Origin");
  const origin = allowedOrigin(request.headers.get("origin")); // one of the sites, or null
  if (origin) {
    response.headers.set("Access-Control-Allow-Origin", origin);
    response.headers.set("Access-Control-Allow-Credentials", "true");
  }
  return response;
}
```

With a client of its own, `readVisitor(client)` gives the same three answers, and `saysNobody(error)` says
whether the error `client.auth.getClaims()` or `getUser()` returned means that there is nobody. `saysNobody` is
only for the first call of a client that has just been made: after a renewal that failed, supabase-js says to
the next one that there is no session. `readVisitor` is not misled by that. But once a renewal of a client has
failed, it says `UNKNOWN`, and not `null`, whenever that client has no session, for as long as it is used: also
after it signs out, and from the next call on when Supabase has said that the session is over.

A `proxy.ts` that sends away who may not enter, before the page runs. The page still calls
`requireRole`: the proxy lets nobody in by itself.

```ts
import { NextResponse, type NextRequest } from "next/server";
import { loginUrl, noAccessUrl, sessionOf, updateSession } from "@moilolon/auth";

export async function proxy(request: NextRequest) {
  const response = await updateSession(request);
  const session = await sessionOf(request, response);
  if (session?.role === "owner") return response;
  const away = NextResponse.redirect(session ? noAccessUrl() : loginUrl(request.nextUrl.href));
  away.headers.set("Cache-Control", "private, no-store"); // It may carry the session.
  // What the renewal changed in the cookies goes along.
  for (const cookie of response.headers.getSetCookie()) away.headers.append("Set-Cookie", cookie);
  return away;
}
```

A cookie of the site's own, for the same hosts as the session and for as long, and its removal. With
`AUTH_COOKIE_DOMAIN` the removal is two `Set-Cookie` lines, as for the session cookies: the one of the
site's own host, with the space after the name, and the one of the domain.

```ts
import { removeCookie, sharedCookieOptions } from "@moilolon/auth";

response.cookies.set("site-marker", "1", sharedCookieOptions()); // scripts can read it
response.cookies.set("site-next", next, { ...sharedCookieOptions(), httpOnly: true, path: "/auth", maxAge: 600 });

removeCookie(response, "site-marker");
removeCookie(response, "site-next", { path: "/auth", httpOnly: true });
```

In this repo:

```bash
npm install
npm test   # types, build and tests; no network
```

---

<div align="center">
<sub><a href="https://moilolon.com">moilolon.com</a> · <a href="https://github.com/moilolon">@moilolon</a></sub>
</div>
