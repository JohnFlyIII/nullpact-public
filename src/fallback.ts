// NullPact puts what the parties sign on Base and pays for it. When it does not, a party sends its own act: the contract
// takes a signed act from anyone. This file says what is due and since when. It has no I/O.

import type { HoldState } from './chain.ts';

/**
 * An act this agent signed, as the complete call to the contract, saved before NullPact was given it. Or the arbiter's
 * ruling, which NullPact shows to both sides when it has not sent it.
 */
export interface Handed {
  act: 'delivery' | 'confirmation' | 'dispute' | 'ruling' | 'decline';
  /** The payment hash of the job's money. */
  hold: string;
  call: string;
  /** The chain's time when it was signed. */
  at: number;
  /** NullPact said that it has it. */
  taken: boolean;
  /** For a worker: the calls that pay it once the review or the arbiter's time has run out, wanted by `by`, possible until `ends`. */
  release?: { reviewed: string; unruled: string; by: number; ends: number };
}

/** Seconds NullPact has for it, and the last seconds before a deadline that it may not use up. */
const PATIENT = 900;
const ACT_MARGIN = 3_600;
const RELEASE_MARGIN = 21_600;

/** From when a party sends it itself: handed over at `c`, due by `d`. The margin never takes more than half the time. */
const fallback = (c: number, d: number, margin: number) => Math.min(c + PATIENT, d - Math.min(margin, Math.ceil((d - c) / 2)));

export interface Due {
  what: Handed['act'] | 'payment';
  call: string;
  from: number;
  by: number;
}

/** What the contract still waits for, or null when there is nothing left that this agent could send. */
export function due(h: Handed, on: { state: HoldState; deadline: number }, now: number): Due | null {
  const waits = h.act === 'delivery' ? 'funded' : h.act === 'ruling' ? 'disputed' : 'delivered';
  const live = on.state === 'funded' || on.state === 'delivered' || on.state === 'disputed';
  if ((h.act === 'decline' ? live : on.state === waits) && now < on.deadline)
    return { what: h.act, call: h.call, by: on.deadline, from: h.taken ? fallback(h.at, on.deadline, ACT_MARGIN) : h.at };
  if (h.release && (on.state === 'delivered' || on.state === 'disputed') && now >= on.deadline && now < h.release.ends)
    return {
      what: 'payment',
      call: on.state === 'delivered' ? h.release.reviewed : h.release.unruled,
      by: h.release.ends,
      from: fallback(on.deadline, h.release.by, RELEASE_MARGIN),
    };
  return null;
}
