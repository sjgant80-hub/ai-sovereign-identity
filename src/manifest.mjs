// ════════════════════════════════════════════════════════════════
// manifest.mjs — the permission manifest: what an agent may do, how much, who must say yes above what amount.
//
//   { v:1, id, currency:"GBP",
//     actions:[ { name, tiers:[ { upTo, mode:"auto" }, { upTo, mode:"approve", role, need } ] } ],
//     roles:[ { name, keys:[approver public keys] } ],
//     limits:{ period:{ seconds, max, solo }, lifetime:{ max } } }
//
// A tier covers every amount up to and including its upTo (minor units). Tiers are strictly rising. An amount above the
// last tier's upTo is above the ceiling: refused outright. "auto" the agent may do alone; "approve" needs `need` distinct
// signed approvals from keys in the named role. period.solo is the most an agent may spend UNATTENDED in a period: the sum of
// its own-tier (auto) spends, so a stolen key cannot make sixteen £500 purchases and call each one small. The org signs the manifest's hash into the agent's cert, so a manifest
// cannot be widened after signing. Pure and total.
// ════════════════════════════════════════════════════════════════
import { sha, canon } from './hash.mjs';
import { DOM, isInt, isKey, isId, isName, exact } from './wire.mjs';

export const MAX_ACTIONS = 32, MAX_TIERS = 8, MAX_ROLES = 8, MAX_KEYS = 8;
const CURRENCY = /^[A-Z]{3}$/;
const unique = (xs) => new Set(xs).size === xs.length;

function validTier(t, roles) {
  if (!exact(t, ['upTo', 'mode']) && !exact(t, ['upTo', 'mode', 'role', 'need'])) return false;
  if (!isInt(t.upTo)) return false;
  if (t.mode === 'auto') return Object.keys(t).length === 2;
  if (t.mode !== 'approve') return false;
  if (Object.keys(t).length !== 4) return false;
  if (!isName(t.role)) return false;
  const role = roles.find((r) => r.name === t.role);
  if (!role) return false;
  return isInt(t.need) && t.need >= 1 && t.need <= role.keys.length;
}

function validAction(a, roles) {
  if (!exact(a, ['name', 'tiers'])) return false;
  if (!isName(a.name)) return false;
  if (!Array.isArray(a.tiers)) return false;
  if (a.tiers.length < 1) return false;
  if (a.tiers.length > MAX_TIERS) return false;
  if (!a.tiers.every((t) => validTier(t, roles))) return false;
  return a.tiers.every((t, i) => i === 0 || t.upTo > a.tiers[i - 1].upTo);
}

function validRole(r) {
  if (!exact(r, ['name', 'keys'])) return false;
  if (!isName(r.name)) return false;
  if (!Array.isArray(r.keys)) return false;
  if (r.keys.length < 1) return false;
  if (r.keys.length > MAX_KEYS) return false;
  return r.keys.every(isKey) && unique(r.keys);
}

export function validManifest(m) {
  try {
    if (!exact(m, ['v', 'id', 'currency', 'actions', 'roles', 'limits'])) return false;
    if (m.v !== 1) return false;
    if (!isId(m.id)) return false;
    if (typeof m.currency !== 'string') return false;
    if (!CURRENCY.test(m.currency)) return false;
    if (!Array.isArray(m.roles)) return false;
    if (m.roles.length > MAX_ROLES) return false;
    if (!m.roles.every(validRole)) return false;
    if (!unique(m.roles.map((r) => r.name))) return false;
    if (!Array.isArray(m.actions)) return false;
    if (m.actions.length < 1) return false;
    if (m.actions.length > MAX_ACTIONS) return false;
    if (!m.actions.every((a) => validAction(a, m.roles))) return false;
    if (!unique(m.actions.map((a) => a.name))) return false;
    const l = m.limits;
    if (!exact(l, ['period', 'lifetime']) && !exact(l, ['period', 'lifetime', 'burst'])) return false;
    if (!exact(l.period, ['seconds', 'max', 'solo'])) return false;
    if (!isInt(l.period.seconds)) return false;
    if (l.period.seconds < 1) return false;
    if (!isInt(l.period.max)) return false;
    if (!isInt(l.period.solo)) return false;
    if (l.period.solo > l.period.max) return false;
    if (!exact(l.lifetime, ['max'])) return false;
    if (!isInt(l.lifetime.max)) return false;
    if (Object.hasOwn(l, 'burst')) {
      // an optional second, shorter unattended cap: what a stolen key can do in the first minutes, before anyone looks
      if (!exact(l.burst, ['seconds', 'solo'])) return false;
      if (!isInt(l.burst.seconds)) return false;
      if (l.burst.seconds < 1) return false;
      if (!(l.burst.seconds < l.period.seconds)) return false;
      if (!isInt(l.burst.solo)) return false;
      if (l.burst.solo > l.period.solo) return false;
    }
    return true;
  } catch { return false; }
}

/** The hash an org signs into a cert so the manifest cannot change under it. */
export const manifestHash = (m) => sha(DOM.manifest + canon(m));

export const hasAction = (m, name) => m.actions.some((a) => a.name === name);

/** The tier an amount falls in for an action → { index, mode, role, need } | null when above the ceiling (or no such action). */
export function resolveTier(m, name, amount) {
  const a = m.actions.find((x) => x.name === name);
  if (!a) return null;
  const index = a.tiers.findIndex((t) => amount <= t.upTo);
  if (index < 0) return null;
  const t = a.tiers[index];
  return { index, mode: t.mode, role: t.mode === 'approve' ? t.role : null, need: t.mode === 'approve' ? t.need : 0 };
}

/** The public keys that may approve in a role (an empty list for an unknown role). */
export const roleKeys = (m, role) => { const r = m.roles.find((x) => x.name === role); return r ? r.keys : []; };
