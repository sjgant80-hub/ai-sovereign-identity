// exposure.mjs — what the most a stolen or misbehaving agent can do with NO human in the loop, from the manifest's own limits.
// Pure and total. The unattended cap (limits.period.solo) holds in every rolling period, so across a span of S seconds an agent
// can spend at most solo × ceil(S / period) alone — and never more than the lifetime cap. A fleet is that, times the agents.
// This is the bound the kernel enforces, not a forecast: it says nothing about what is likely, only what cannot be exceeded.
//   exposure({ agents, solo, periodSeconds, spanSeconds, lifetime }) → { ok, windows, perAgent, fleet, capped } | { ok:false, why }
import { isInt } from './wire.mjs';

export function exposure(o) {
  try {
    if (o === null || typeof o !== 'object') return { ok: false, why: 'give the five figures' };
    const { agents, solo, periodSeconds, spanSeconds, lifetime } = o;
    if (![agents, solo, periodSeconds, spanSeconds, lifetime].every(isInt)) return { ok: false, why: 'every figure is a whole number, zero or more' };
    if (periodSeconds < 1) return { ok: false, why: 'a period is at least one second' };
    const windows = Math.max(1, Math.ceil(spanSeconds / periodSeconds));
    const raw = solo * windows, perAgent = Math.min(raw, lifetime);
    return { ok: true, windows, perAgent, fleet: perAgent * agents, capped: raw > lifetime };
  } catch { return { ok: false, why: 'the figures could not be read' }; }
}
