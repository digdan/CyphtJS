import { fromUtf8 } from './encoding.js';

/** Input accepted wherever Cypht takes a message: text (UTF-8 encoded) or raw bytes. */
export type BytesLike = string | Uint8Array;

/** Every error Cypht throws on purpose is a `CyphtError`. */
export class CyphtError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CyphtError';
  }
}

export function toBytes(input: BytesLike): Uint8Array {
  if (typeof input === 'string') return fromUtf8(input);
  if (input instanceof Uint8Array) return input; // Node Buffers are Uint8Arrays too
  throw new TypeError('Expected a string or Uint8Array');
}
