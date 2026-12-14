// hash.mjs — the two things every other kernel needs: a SHA-256 of text, and one canonical text for one value.
//   sha(text)  → 64 lowercase hex (SHA-256 of the UTF-8 bytes; the estate's pure, synchronous sha256, so Node and a
//                browser tab give the same bytes)
//   canon(x)   → deterministic JSON with sorted keys (perimeter-post's own canonical form, reused in place). Total.
// Every signature in this repository covers a domain tag plus canon(...) of the exact fields, nothing else.
import { sha256, hex } from '../vendor/light/sha256.mjs';
import { canonical } from './token.mjs';

export const utf8 = (s) => new TextEncoder().encode(String(s));
export const sha = (s) => hex(sha256(utf8(s)));
export const canon = (x) => canonical(x);
