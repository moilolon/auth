// A sign-out after ordinary visits: what a page or a route does with the cookies when it only reads
// who is visiting. A visit may write only what the answer to a renewal makes it write, and asks
// Supabase for nothing else. Of the sessions the browser held, however many visits later, the
// sign-out has to revoke every one. The states of two are in `sign-out-visits-proxy` and
// `sign-out-visits-routes`.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  check,
  DOMAIN,
  linesOf,
  signOut,
  signOuts,
  supabase,
  visitAndSignOut,
  visits,
  type Jar,
} from "./sign-out-harness.ts";
import { COOKIE_NAME } from "./helpers.ts";

it("getSession in a route removes the cookie of the domain of a session that is over, and no other", async () => {
  const over = await supabase.issue("a", "dead");
  let left: string[] = [];
  const before = async (jar: Jar) => {
    await visits["getSession in a route"]!(jar);
    left = jar.names();
  };
  const lines = [...linesOf(over.cookies, ""), ...linesOf(over.cookies, DOMAIN)];
  await signOut([over], lines, signOuts[0]!, { before });
  assert.deepEqual(left, [`${COOKIE_NAME} moilolon.com`]);
});

it("a visit with one session makes the calls and writes the cookies of its renewal, and a copy when they had no mark", (t) =>
  check(t, "states", async (add) => {
    const shapes = { whole: {}, chunks: { size: 3000 }, "long token": { size: 3000, pad: 2000 }, grows: { after: { size: 3000 } } };
    const [live, renewed, over] = [0, 1, 2];
    for (const [kind, what] of [["live", live], ["expired", renewed], ["dead", over]] as const) {
      for (const [shape, size] of Object.entries(shapes)) {
        const one = await supabase.issue("a", kind, size);
        for (const places of [[""], [DOMAIN], ["", DOMAIN]]) {
          for (const [how, visit] of Object.entries(visits)) {
            const wrong: string[] = [];
            const before = async (jar: Jar) => {
              const had = jar.entries().length;
              await visit(jar);
              const paths = supabase.calls.map(({ url }) => new URL(url).pathname.replace("/auth/v1/", ""));
              const renewals = paths.filter((path) => path === "token").length;
              if (paths.some((path) => path !== "token" && !path.includes("jwks"))) wrong.push(`called ${paths}`);
              // With both clients, or in both places, the second may find the first one's work undone.
              if (what === live ? renewals > 0 || jar.entries().length !== had : renewals === 0) wrong.push(`${renewals} renewals`);
              const names = jar.names().filter((name) => !/-auth-token(\.\d)? /.test(name));
              const copy = names.filter((name) => /-kept-\w+(\.\d)? \.moilolon\.com$/.test(name));
              // Two as long would not fit in the header: only one is left, and the id, as it may have been of this host alone.
              const person = names.filter((name) => name.endsWith("-person moilolon.com"));
              if (person.length !== (what === renewed && shape === "long token" ? 1 : 0) || names.length > copy.length + person.length || new Set(copy.map((name) => name.split(".")[0])).size !== (what === renewed ? 1 : 0)) wrong.push(`wrote ${names}`);
            };
            const result = await signOut([one], places.flatMap((place) => linesOf(one.cookies, place)), signOuts[0]!, { before });
            add(`${kind} ${shape}, ${places.join(" and ") || "host"}, ${how}`, { wrong: [...wrong, result.wrong].filter(Boolean).join("; ") });
          }
        }
      }
    }
  }));

for (const how of Object.keys(visits)) {
  // The last of each name are the third chunk of one and the first two of the other: together they
  // are no JSON.
  it(`revokes two chunked sessions after ${how}, when what it reads is a mix that is no JSON`, async () => {
    const [a, b] = [await supabase.issue("a", "live", { size: 5000 }), await supabase.issue("b", "live", { size: 3000 })];
    assert.deepEqual([a.cookies.length, b.cookies.length], [3, 2]);
    const lines = [...linesOf(a.cookies, ""), ...linesOf(b.cookies, DOMAIN)];
    assert.deepEqual(await visitAndSignOut({ sessions: [a, b], lines }, how, 1), { wrong: "" });
    assert.deepEqual(supabase.revoked.toSorted(), ["a", "b"]);
  });
}
