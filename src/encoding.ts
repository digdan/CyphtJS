/**
 * Small, dependency-free encoding helpers. Everything in Cypht speaks
 * `Uint8Array`; these helpers turn bytes into something you can put in JSON,
 * a URL, or across the React Native bridge.
 */
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_LOOKUP: Record<string, number> = {};
for (let i = 0; i < B64.length; i++) B64_LOOKUP[B64[i]!] = i;
// Accept the URL-safe alphabet on input as well.
B64_LOOKUP['-'] = 62;
B64_LOOKUP['_'] = 63;

/** Encode bytes as standard, padded base64. */
export function toBase64(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + B64[(n >> 6) & 63]! + B64[n & 63]!;
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i]! << 16;
    out += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + '==';
  } else if (rest === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + B64[(n >> 6) & 63]! + '=';
  }
  return out;
}

/** Decode standard or URL-safe base64 (padding optional, whitespace ignored). */
export function fromBase64(str: string): Uint8Array {
  if (typeof str !== 'string') throw new TypeError('fromBase64: expected a string');
  const clean = str.replace(/\s+/g, '').replace(/=+$/, '');
  if (clean.length % 4 === 1) throw new Error('fromBase64: invalid length');
  const out = new Uint8Array(Math.floor((clean.length * 3) / 4));
  let buffer = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < clean.length; i++) {
    const v = B64_LOOKUP[clean[i]!];
    if (v === undefined) throw new Error(`fromBase64: invalid character at position ${i}`);
    buffer = (buffer << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (buffer >> bits) & 0xff;
    }
  }
  // Leftover bits must be zero, otherwise the input was not canonical.
  if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) {
    throw new Error('fromBase64: non-canonical encoding');
  }
  return out;
}

/** Encode bytes as lowercase hex. */
export const toHex = (bytes: Uint8Array): string => bytesToHex(bytes);

/** Decode a hex string to bytes. */
export const fromHex = (hex: string): Uint8Array => hexToBytes(hex);

/**
 * Encode a string as UTF-8 bytes. Lone surrogates are encoded as U+FFFD, the
 * same as `TextEncoder`. Implemented by hand so it works on runtimes without
 * `TextEncoder` (older React Native / Hermes).
 */
export function fromUtf8(str: string): Uint8Array {
  if (typeof str !== 'string') throw new TypeError('fromUtf8: expected a string');
  const out = new Uint8Array(str.length * 3); // worst case: 3 bytes per UTF-16 unit
  let o = 0;
  for (let i = 0; i < str.length; i++) {
    let c = str.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
      const d = str.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) {
        c = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00);
        i++;
      }
    }
    if (c >= 0xd800 && c <= 0xdfff) c = 0xfffd; // unpaired surrogate
    if (c < 0x80) {
      out[o++] = c;
    } else if (c < 0x800) {
      out[o++] = 0xc0 | (c >> 6);
      out[o++] = 0x80 | (c & 63);
    } else if (c < 0x10000) {
      out[o++] = 0xe0 | (c >> 12);
      out[o++] = 0x80 | ((c >> 6) & 63);
      out[o++] = 0x80 | (c & 63);
    } else {
      out[o++] = 0xf0 | (c >> 18);
      out[o++] = 0x80 | ((c >> 12) & 63);
      out[o++] = 0x80 | ((c >> 6) & 63);
      out[o++] = 0x80 | (c & 63);
    }
  }
  return out.slice(0, o);
}

/**
 * Decode UTF-8 bytes to a string. Malformed input (overlong forms, surrogates,
 * truncated sequences, code points above U+10FFFF) throws instead of being
 * silently replaced.
 */
export function toUtf8(bytes: Uint8Array): string {
  const invalid = (i: number) => new Error(`toUtf8: invalid UTF-8 at byte ${i}`);
  let out = '';
  let chunk: number[] = [];
  for (let i = 0; i < bytes.length; ) {
    const b0 = bytes[i]!;
    let cp: number;
    let len: number;
    if (b0 < 0x80) { cp = b0; len = 1; }
    else if (b0 >= 0xc2 && b0 <= 0xdf) { cp = b0 & 0x1f; len = 2; }
    else if (b0 >= 0xe0 && b0 <= 0xef) { cp = b0 & 0x0f; len = 3; }
    else if (b0 >= 0xf0 && b0 <= 0xf4) { cp = b0 & 0x07; len = 4; }
    else throw invalid(i);
    if (i + len > bytes.length) throw invalid(i);
    for (let k = 1; k < len; k++) {
      const b = bytes[i + k]!;
      if ((b & 0xc0) !== 0x80) throw invalid(i + k);
      cp = (cp << 6) | (b & 0x3f);
    }
    if (
      (len === 3 && (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff))) ||
      (len === 4 && (cp < 0x10000 || cp > 0x10ffff))
    ) {
      throw invalid(i);
    }
    if (cp >= 0x10000) {
      cp -= 0x10000;
      chunk.push(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    } else {
      chunk.push(cp);
    }
    if (chunk.length >= 8192) {
      out += String.fromCharCode.apply(null, chunk);
      chunk = [];
    }
    i += len;
  }
  return out + String.fromCharCode.apply(null, chunk);
}
