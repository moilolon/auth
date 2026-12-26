// A sign-out after ordinary visits to a route alone, from every state of two sessions (`sign-out-visits` says what a
// visit may do).
import { describeVisits, visits } from "./sign-out-harness.ts";

describeVisits(Object.keys(visits).filter((how) => !how.includes("proxy.ts")));
