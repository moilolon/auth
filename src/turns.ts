import type { SupabaseClient } from "@supabase/supabase-js";
import { enterWith, signingIn, type Running, type SharedState } from "./state.ts";
import { claimsOf } from "./stored-session.ts";
import { msUntil } from "./within.ts";

type Auth = SupabaseClient["auth"];
type Entered = ReturnType<Auth["setSession"]>;

// By their names, as the turn is given when they are called: what they ask (`authCall` in `auth-call.ts`) comes later,
// and nothing says then whose call it is of. A test calls all that supabase-js has, and goes by what they ask.
export const isSignIn = (name: string) => /^(signIn|signUp$|exchangeCodeForSession$|linkIdentity|setSession$|verify|challengeAndVerify$)/.test(name);

/**
 * The time limit and the turns of one client. It works on what the parts of that client share: what is taken from the
 * object here is set when the client is made and never again, and the rest is read from it at each call.
 */
export function turnsOf(shared: SharedState) {
  const { config, state, timeoutMs } = shared;

  const restart = () => void (shared.deadline = performance.now() + timeoutMs);
  const left = () => (shared.doing > 0 ? msUntil(shared.deadline) : timeoutMs);
  async function sharing<T>(work: () => Promise<T>, isNew = false): Promise<T> {
    if (shared.doing++ === 0 || isNew) restart();
    try {
      return await work();
    } finally {
      // No timer may have said it: a process that was busy finds the time gone when an answer comes.
      if (left() <= 0) state.timedOut = true;
      shared.doing--;
    }
  }
  // Of two timers that end together either may be the first, so the one that runs out says it too: whoever
  // reads the state then does not wait for the other.
  async function by<T>(answer: Promise<T>, until: number): Promise<T | undefined> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<undefined>((resolve) => {
      timer = setTimeout(() => {
        if (shared.doing > 0 && left() <= 0) state.timedOut = true;
        resolve(undefined);
      }, Math.ceil(Math.max(until - performance.now(), 0)));
    });
    try {
      return await Promise.race([answer, late]);
    } finally {
      clearTimeout(timer);
    }
  }
  function inTurn(run: () => Promise<void>): Promise<void> {
    shared.writing = shared.writing ? shared.writing.then(run, run) : run();
    return shared.writing;
  }
  // A sign-in returns once all that the client is writing is written (`saving`). And when Supabase refuses it, the
  // renewal, which waited for that answer, is written after: the route would answer without the token it gave.
  async function saved<T>(answer: Promise<T>): Promise<T> {
    const result = await answer;
    if (state.unwritten) await by(state.unwritten.done, performance.now() + timeoutMs);
    await shared.saving;
    return result;
  }
  // Whoever is given a session signs in with it. Supabase is asked first, by a client that holds nothing and
  // writes nowhere: until it says yes, nothing of what this one does, as a renewal supabase-js began by itself,
  // knows of that session, and when it says no the visitor is who it was.
  async function enter(ask: (auth: Auth) => Entered): Entered {
    const trial = shared.another(config, { getAll: () => [], setAll: () => {} },
      { ...shared.deps, skipRenewal: false, onlyItsSession: true, timeoutMs: left() });
    // The renewal of the one before waits for this, as for any sign-in: supabase-js would remove the new one when that
    // fails at the same time.
    const answer = await signingIn(state, ask(trial.client.auth as unknown as Auth).then((answer) => {
      const { session, user } = answer.data;
      if (answer.error || !session) return answer;
      enterWith(state, session);
      shared.closed = shared.closed.filter(({ id }) => id !== claimsOf(session.access_token).id);
      // supabase-js asks whose it is again or, where the clock of the host is ahead by the life of the token, for its
      // renewal: the answers are here, so nothing can fail by now.
      if (user) state.users.set(session.access_token, user);
      state.given = session;
      return answer;
    }));
    const { session } = answer.data;
    if (answer.error || !session) return answer;
    const isIt = ({ data }: Awaited<Entered>) => data.session && claimsOf(data.session.access_token).id === claimsOf(session.access_token).id;
    let entered = await shared.supabaseSetSession(session);
    // With a renewal of the one before on its way, supabase-js answers with what comes of that one.
    if (!isIt(entered)) entered = await shared.supabaseSetSession(session);
    state.given = undefined;
    // And on a host whose clock is that far ahead, with the one that somebody signs in with at the same time.
    return entered.error || isIt(entered) ? entered : answer;
  }
  // A sign-in and a sign-out of one client go one after the other, in the order they were called: at once, the
  // sign-out would remove the cookies of a session it had not seen, and nobody would end it. Each has its own time.
  // They wait no longer than what the other may take, from when its own turn came: a sign-in has no limit, so it has
  // the one of any other call, and a sign-out has two. Whoever hears of one from supabase-js may do the other there,
  // and be waited for. With `isNone` a call may turn out to be neither: then it waits for nobody, nor anybody for it.
  function after<T>(others: Running[], limit: number, own: Running[], call: () => Promise<T>, isNone?: Promise<boolean>): Promise<T> {
    const all = others.length > 0 ? Promise.all(others.map(async ({ began, done }) => by(done, (await began) + limit))) : undefined;
    const turn = isNone ? isNone.then((is) => (is ? undefined : all)) : all;
    const began = turn ? turn.then(() => performance.now()) : Promise.resolve(performance.now());
    const answer = turn ? began.then(call) : call();
    const done = answer.then(() => undefined, () => undefined);
    own.push({ began, done: isNone ? isNone.then((is) => (is ? undefined : done)) : done });
    return answer;
  }

  return { restart, left, sharing, by, inTurn, saved, enter, after };
}
