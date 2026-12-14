// exposure.mjs — what the most a stolen or misbehaving agent can do with NO human in the loop, from the manifest's own limits.
// Pure and total. The unattended cap (limits.period.solo) holds in every rolling period, so across a span of S seconds an agent
// can spend at most solo × ceil(S / period) alone. Three things can only lower that, and each is optional:
//   burstSolo, burstSeconds  a shorter cap (limits.burst): at most burstSolo in any burstSeconds, so solo-per-day does not
//                            hand a thief the whole day's allowance in the first minutes
//   leaseSeconds             how long the cert lasts: authority ends then, whatever anyone has noticed
//   lifetime                 the lifetime cap
// A fleet is the per-agent figure times the agents. This is the bound the kernel enforces, not a forecast: it says nothing
// about what is likely, only what cannot be exceeded.
//   exposure({ agents, solo, periodSeconds, spanSeconds, lifetime, burstSolo?, burstSeconds?, leaseSeconds? })
//     → { ok, windows, perAgent, fleet, capped, binding } | { ok:false, why }       binding: 'period' | 'burst' | 'lifetime'
import { isInt } from './wire.mjs';

export function exposure(o) {
  try {
    if (o === null || typeof o !== 'object') return { ok: false, why: 'give the five figures' };
    const { agents, solo, periodSeconds, spanSeconds, lifetime, burstSolo, burstSeconds, leaseSeconds } = o;
    if (![agents, solo, periodSeconds, spanSeconds, lifetime].every(isInt)) return { ok: false, why: 'every figure is a whole number, zero or more' };
    if (periodSeconds < 1) return { ok: false, why: 'a period is at least one second' };
    if (leaseSeconds !== undefined && !isInt(leaseSeconds)) return { ok: false, why: 'the cert lifetime is a whole number of seconds' };
    const burst = burstSolo !== undefined || burstSeconds !== undefined;
    if (burst && !(isInt(burstSolo) && isInt(burstSeconds))) return { ok: false, why: 'a burst limit is two whole numbers: the amount and the seconds' };
    if (burst && burstSeconds < 1) return { ok: false, why: 'a burst window is at least one second' };
    const span = leaseSeconds === undefined ? spanSeconds : Math.min(spanSeconds, leaseSeconds);
    const windows = Math.max(1, Math.ceil(span / periodSeconds));
    const byPeriod = solo * windows, byBurst = burst ? burstSolo * Math.max(1, Math.ceil(span / burstSeconds)) : Infinity;
    const raw = Math.min(byPeriod, byBurst), perAgent = Math.min(raw, lifetime);
    return { ok: true, windows, perAgent, fleet: perAgent * agents, capped: raw > lifetime, binding: raw > lifetime ? 'lifetime' : byBurst < byPeriod ? 'burst' : 'period' };
  } catch { return { ok: false, why: 'the figures could not be read' }; }
}
