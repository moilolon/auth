import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { allowedHosts, safeNext } from "../src/safe-next.ts";

const hosts = ["moilolon.com", "portfolio.moilolon.com", "dashboard.moilolon.com"];
const ok = (url: string) => safeNext(url, { allowedHosts: hosts });

describe("safeNext lets through", () => {
  it("a page of a listed host", () => {
    assert.equal(ok("https://dashboard.moilolon.com/p/panel"), "https://dashboard.moilolon.com/p/panel");
    assert.equal(ok("https://moilolon.com/"), "https://moilolon.com/");
    assert.equal(ok("https://portfolio.moilolon.com/a?b=1#c"), "https://portfolio.moilolon.com/a?b=1#c");
  });

  it("the host in any case, and with the default port", () => {
    assert.equal(ok("https://Dashboard.MoiloLon.com:443/x"), "https://dashboard.moilolon.com/x");
  });

  it("a path of the same site", () => {
    assert.equal(ok("/p/panel?id=3"), "/p/panel?id=3");
    assert.equal(ok("/"), "/");
  });

  it("http only for localhost, and only when it is listed", () => {
    assert.equal(safeNext("http://localhost:3000/x", { allowedHosts: ["localhost:3000"] }), "http://localhost:3000/x");
    assert.equal(safeNext("http://localhost:3000/x", { allowedHosts: hosts }), null);
    assert.equal(ok("http://moilolon.com/"), null);
  });
});

describe("safeNext refuses", () => {
  const refused: [string, string][] = [
    ["a host outside the list", "https://evil.com/"],
    ["an empty string", ""],
    ["a protocol-relative URL", "//evil.com"],
    ["a protocol-relative URL to a listed host", "//moilolon.com/x"],
    ["triple slash", "///evil.com"],
    ["javascript:", "javascript:alert(1)"],
    ["JaVaScRiPt: in mixed case", "JaVaScRiPt:alert(1)"],
    ["data:", "data:text/html,<script>alert(1)</script>"],
    ["a lookalike that starts with a listed host", "https://moilolon.com.evil.com/"],
    ["a lookalike that ends with a listed host", "https://evilmoilolon.com/"],
    ["a listed host as the user of another", "https://moilolon.com@evil.com/"],
    ["a listed host in the credentials", "https://moilolon.com:pw@dashboard.moilolon.com/"],
    ["a listed host in the path", "https://evil.com/moilolon.com"],
    ["a listed host in the fragment", "https://evil.com#@moilolon.com"],
    ["a listed host in the query", "https://evil.com/?https://moilolon.com"],
    ["a subdomain that is not listed", "https://admin.moilolon.com/"],
    ["a deeper subdomain", "https://x.dashboard.moilolon.com/"],
    ["a listed host on another port", "https://moilolon.com:8443/"],
    ["a trailing dot", "https://moilolon.com./"],
    ["a backslash after the slash", "/\\evil.com"],
    ["a backslash instead of a slash", "\\\\evil.com"],
    ["a backslash in an absolute URL", "https://moilolon.com\\@evil.com/"],
    ["a tab inside the slashes", "/\t/evil.com"],
    ["a newline before the slashes", "\n//evil.com"],
    ["a leading space", " https://moilolon.com/"],
    ["a space in the host", "https://moilolon.com /"],
    ["a control character", "/\u0001/evil.com"],
    ["a bare host", "evil.com"],
    ["a bare listed host", "moilolon.com/x"],
    ["a relative path that does not start with a slash", "p/panel"],
    ["a scheme with no slashes", "https:evil.com"],
    ["an ftp URL", "ftp://moilolon.com/"],
    ["a host with a wildcard", "https://*.moilolon.com/"],
    ["a unicode lookalike of the host", "https://moilοlon.com/"],
    ["an encoded dot that makes another host", "https://moilolon%2Ecom.evil.com/"],
    ["an encoded @ to hide the real host", "https://moilolon.com%40evil.com/"],
    ["an encoded slash in the host", "https://evil.com%2F.moilolon.com/"],
  ];
  for (const [name, url] of refused) {
    it(name, () => assert.equal(ok(url), null, url));
  }

  it("a value that is not a string", () => {
    assert.equal(safeNext(null, { allowedHosts: hosts }), null);
    assert.equal(safeNext(undefined, { allowedHosts: hosts }), null);
    assert.equal(safeNext(42 as unknown as string, { allowedHosts: hosts }), null);
  });
});

describe("a path of the same site cannot leave it", () => {
  // Encoded characters stay inside the path: the browser does not decode them into slashes.
  for (const url of ["/%2F/evil.com", "/%2fevil.com", "/%5Cevil.com", "/%09/evil.com", "/..%2F..%2Fevil.com"]) {
    it(url, () => {
      const out = ok(url);
      assert.ok(out === null || (out.startsWith("/") && !out.startsWith("//")), String(out));
    });
  }
});

describe("dot segments cannot rebuild a protocol-relative URL", () => {
  const inputs = ["/.//evil.com", "/..//evil.com", "/%2e//evil.com", "/%2E%2E//evil.com", "/a/..//evil.com", "/.//evil.com/x?y#z"];
  for (const url of inputs) {
    it(url, () => {
      assert.equal(safeNext(url, { allowedHosts: ["moilolon.com"] }), null);
    });
  }
});

describe("the list", () => {
  it("is the production one by default", () => {
    assert.deepEqual(allowedHosts({}), hosts);
  });

  it("comes from AUTH_ALLOWED_HOSTS, exactly", () => {
    assert.deepEqual(allowedHosts({ AUTH_ALLOWED_HOSTS: " localhost:3000 , Moilolon.com " }), ["localhost:3000", "moilolon.com"]);
  });

  it("refuses a wildcard on the domain", () => {
    assert.throws(() => allowedHosts({ AUTH_ALLOWED_HOSTS: "*.moilolon.com" }));
    assert.throws(() => allowedHosts({ AUTH_ALLOWED_HOSTS: ".moilolon.com" }));
    assert.throws(() => allowedHosts({ AUTH_ALLOWED_HOSTS: "https://moilolon.com" }));
  });

  it("is read from the environment when no list is passed", () => {
    const before = process.env.AUTH_ALLOWED_HOSTS;
    process.env.AUTH_ALLOWED_HOSTS = "only.example.com";
    try {
      assert.equal(safeNext("https://only.example.com/x"), "https://only.example.com/x");
      assert.equal(safeNext("https://moilolon.com/x"), null);
    } finally {
      if (before === undefined) delete process.env.AUTH_ALLOWED_HOSTS;
      else process.env.AUTH_ALLOWED_HOSTS = before;
    }
  });
});
