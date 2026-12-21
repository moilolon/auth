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
| **What a site gets** | The session, its role, and a way to keep a page for one role |

---

## 📦 What it includes

| Piece | What it does |
| --- | --- |
| Server clients | The Supabase clients a site uses on the server, with the session cookie set for the whole domain |
| `updateSession` | What a site calls from its `proxy.ts` to renew the session on the routes that need it |
| `getSession`, `requireRole` | Who is visiting, read from a verified token; a page for one role sends anyone else to the sign-in or to «no access» |
| `safeNext` | Where the sign-in may send the visitor back: only the sites on the list |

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
A site renews the session in its `proxy.ts`, only on its private routes, so the public pages stay
static. The role comes inside the token, written by the Supabase project and never by the
visitor, and it is checked against the token's signature, not against what the cookie says.

### 🔐 What is public

All of it. The package holds no key and knows no table: each site gives it the address and the
publishable key of the Supabase project through its own environment.

---

## ⚙️ Configuration

A site that uses the package sets these variables:

| Variable | Where | What it is |
| --- | --- | --- |
| `SUPABASE_URL` | Preview and Production | The address of the Supabase project |
| `SUPABASE_PUBLISHABLE_KEY` | Preview and Production | Its publishable key |
| `AUTH_COOKIE_DOMAIN` | Production only | `.moilolon.com`. Without it the cookie belongs to the site's own host, which is what a preview and `localhost` need |
| `AUTH_LOGIN_URL` | Optional | Where the sign-in is. By default, the one of `moilolon.com` |
| `AUTH_ALLOWED_HOSTS` | Optional | The sites the sign-in may send back to. By default, the ones in production |

---

## 🚀 Getting started

In a site:

```bash
npm install @moilolon/auth
```

In this repo:

```bash
npm install
npm test
```

---

<div align="center">
<sub><a href="https://moilolon.com">moilolon.com</a> · <a href="https://github.com/moilolon">@moilolon</a></sub>
</div>
