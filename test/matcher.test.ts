import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { authMatcher, isRefreshable } from "../src/matcher.ts";

// Next.js turns a matcher into a regular expression with path-to-regexp; this is the same check
// for the two shapes used here: an exact path and a prefix with `/:path*`.
function matches(matcher: string[], pathname: string): boolean {
  return matcher.some((pattern) => {
    if (pattern.endsWith("/:path*")) {
      const base = pattern.slice(0, -"/:path*".length);
      return pathname === base || pathname.startsWith(`${base}/`);
    }
    return pathname === pattern;
  });
}

describe("authMatcher", () => {
  const matcher = authMatcher(["/p/panel"]);

  it("covers the private routes and what is under them", () => {
    assert.ok(matches(matcher, "/p/panel"));
    assert.ok(matches(matcher, "/p/panel/42"));
  });

  it("covers the sign-in routes and /api/session", () => {
    for (const path of ["/login", "/auth/callback", "/logout", "/api/session"]) {
      assert.ok(matches(matcher, path), path);
    }
  });

  it("never covers public pages nor files", () => {
    for (const path of ["/", "/nav.js", "/groceries", "/p/panel.json", "/p/panelx", "/_next/static/a.js", "/favicon.ico"]) {
      assert.ok(!matches(matcher, path), path);
    }
  });

  it("can leave the sign-in routes out", () => {
    assert.deepEqual(authMatcher(["/p/panel"], { authRoutes: false }), ["/p/panel/:path*"]);
  });

  it("keeps a pattern the site wrote itself", () => {
    assert.deepEqual(authMatcher(["/admin/:id"], { authRoutes: false }), ["/admin/:id"]);
  });

  it("refuses the root and a path that does not start with a slash", () => {
    assert.throws(() => authMatcher(["/"]));
    assert.throws(() => authMatcher(["p/panel"]));
  });
});

describe("isRefreshable", () => {
  it("is false for files and Next.js assets", () => {
    for (const path of ["/nav.js", "/a/b.css", "/_next/static/x", "/favicon.ico"]) assert.equal(isRefreshable(path), false, path);
  });

  it("is true for pages and routes", () => {
    for (const path of ["/", "/p/panel", "/p/panel/42", "/api/session", "/auth/callback"]) assert.equal(isRefreshable(path), true, path);
  });
});
