// did.mjs — an agent's name is its public key. did:key (the W3C-community method) for an Ed25519 key is the multicodec
// prefix 0xed01 plus the 32 raw bytes, base58btc-encoded, behind "did:key:z". Pure and total: a bad input is null.
//   didKey(pubHex) → "did:key:z6Mk…" | null        parseDidKey(did) → pubHex | null
import { edPart } from './hybrid.mjs';
export const HEX64 = /^[0-9a-f]{64}$/;
const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export const PREFIX = 'did:key:z';

export function toHex(bytes) {
  let s = '';
  for (const b of bytes) s += (b < 16 ? '0' : '') + b.toString(16);
  return s;
}

/** Hex text → bytes, or null when it is not an even run of lowercase hex. */
export function fromHex(h) {
  if (typeof h !== 'string') return null;
  if (!/^(?:[0-9a-f]{2})*$/.test(h)) return null;
  return Uint8Array.from(h.match(/../g) || [], (pair) => parseInt(pair, 16));
}

/** Bitcoin-alphabet base58 of bytes (a leading zero byte is a leading "1"). */
export function base58(bytes) {
  let zeros = 0;
  while (bytes[zeros] === 0) zeros++;
  const digits = [];                                  // little-endian base-58 digits
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) { carry += digits[j] * 256; digits[j] = carry % 58; carry = Math.floor(carry / 58); }
    for (; carry; carry = Math.floor(carry / 58)) digits.push(carry % 58);
  }
  let out = '1'.repeat(zeros);
  for (let k = digits.length - 1; k >= 0; k--) out += ALPHABET[digits[k]];
  return out;
}

/** The inverse of base58, or null when the text holds a character outside the alphabet. */
export function unbase58(text) {
  if (typeof text !== 'string') return null;
  let zeros = 0;
  while (text[zeros] === '1') zeros++;
  const bytes = [];                                   // little-endian
  for (let i = zeros; i < text.length; i++) {
    let carry = ALPHABET.indexOf(text[i]);
    if (carry < 0) return null;
    for (let j = 0; j < bytes.length; j++) { carry += bytes[j] * 58; bytes[j] = carry % 256; carry = Math.floor(carry / 256); }
    for (; carry; carry = Math.floor(carry / 256)) bytes.push(carry % 256);
  }
  return Uint8Array.from([...new Array(zeros).fill(0), ...bytes.reverse()]);
}

/** The did:key of an Ed25519 key; a hybrid key is named by its Ed25519 half (the post-quantum half is bound by the cert). */
export function didKey(pubHex) {
  const ed = edPart(pubHex);
  if (ed === null) return null;
  return PREFIX + base58(Uint8Array.from([0xed, 0x01, ...fromHex(ed)]));
}

export function parseDidKey(did) {
  if (typeof did !== 'string') return null;
  if (!did.startsWith(PREFIX)) return null;
  const b = unbase58(did.slice(PREFIX.length));
  if (b === null) return null;
  if (b.length !== 34) return null;
  if (b[0] !== 0xed) return null;
  if (b[1] !== 0x01) return null;
  return toHex(b.slice(2));
}
