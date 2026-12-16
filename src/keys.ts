import { ed25519, ed25519ctx, x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { equalBytes } from '@noble/ciphers/utils.js';
import { fromUtf8, toHex } from './encoding.js';
import { CyphtError, toBytes, type BytesLike } from './util.js';

/** Length of a private key's master seed, in bytes. */
export const PRIVATE_KEY_LENGTH = 32;
/** Length of an exported public key (X25519 key || Ed25519 key), in bytes. */
export const PUBLIC_KEY_LENGTH = 64;
/** Length of an Ed25519 signature, in bytes. */
export const SIGNATURE_LENGTH = 64;

const INFO_X25519 = fromUtf8('cypht/v2/key/x25519');
const INFO_ED25519 = fromUtf8('cypht/v2/key/ed25519');

/**
 * A Cypht public key. It is safe to share.
 *
 * Internally it is two 32-byte keys: an X25519 key that other people use to
 * encrypt to you, and an Ed25519 key that other people use to check your
 * signatures.
 */
export class CyphtPublicKey {
  readonly #x25519: Uint8Array;
  readonly #ed25519: Uint8Array;

  /** Prefer {@link CyphtPublicKey.importRaw} or {@link CyphtPrivateKey.publicKey}. */
  constructor(x25519Public: Uint8Array, ed25519Public: Uint8Array) {
    if (x25519Public.length !== 32 || ed25519Public.length !== 32) {
      throw new CyphtError('Invalid public key length');
    }
    if (!ed25519.utils.isValidPublicKey(ed25519Public, false)) {
      throw new CyphtError('Invalid public key: Ed25519 component is not a valid point');
    }
    this.#x25519 = Uint8Array.from(x25519Public);
    this.#ed25519 = Uint8Array.from(ed25519Public);
  }

  /** Rebuild a public key from the 64 bytes produced by {@link exportRaw}. */
  static importRaw(bytes: Uint8Array): CyphtPublicKey {
    if (!(bytes instanceof Uint8Array) || bytes.length !== PUBLIC_KEY_LENGTH) {
      throw new CyphtError(`Public key must be ${PUBLIC_KEY_LENGTH} bytes`);
    }
    return new CyphtPublicKey(bytes.subarray(0, 32), bytes.subarray(32, 64));
  }

  /** Export as 64 bytes: X25519 public key followed by Ed25519 public key. */
  exportRaw(): Uint8Array {
    const out = new Uint8Array(PUBLIC_KEY_LENGTH);
    out.set(this.#x25519, 0);
    out.set(this.#ed25519, 32);
    return out;
  }

  /** @internal X25519 key used as the encryption target. */
  get encryptionKey(): Uint8Array {
    return Uint8Array.from(this.#x25519);
  }

  /**
   * Check an Ed25519 signature made by {@link CyphtPrivateKey.sign}.
   * Returns `false` for wrong or malformed signatures; it never throws on bad input.
   */
  verify(signature: Uint8Array, message: BytesLike): boolean {
    try {
      if (!(signature instanceof Uint8Array) || signature.length !== SIGNATURE_LENGTH) return false;
      // zip215: false = strict RFC 8032 rules (no malleable or non-canonical encodings).
      return ed25519.verify(signature, toBytes(message), this.#ed25519, { zip215: false });
    } catch {
      return false;
    }
  }

  /** @internal Check an Ed25519ctx signature (see {@link CyphtPrivateKey.signWithContext}). */
  verifyWithContext(signature: Uint8Array, message: Uint8Array, context: Uint8Array): boolean {
    try {
      return ed25519ctx.verify(signature, message, this.#ed25519, { context, zip215: false });
    } catch {
      return false;
    }
  }

  /** Short, stable identifier for this key (hex of the first 16 bytes of SHA-256 of the export). */
  fingerprint(): string {
    return toHex(sha256(this.exportRaw()).subarray(0, 16));
  }

  /** Constant-time comparison with another public key. */
  equals(other: CyphtPublicKey): boolean {
    return other instanceof CyphtPublicKey && equalBytes(this.exportRaw(), other.exportRaw());
  }

  isPublic(): true {
    return true;
  }

  isPrivate(): false {
    return false;
  }
}

/**
 * A Cypht private key. Keep it secret.
 *
 * The whole key comes from one 32-byte random seed. Two independent keys are
 * derived from it with HKDF-SHA256: an X25519 key for decryption and an
 * Ed25519 key for signing.
 */
export class CyphtPrivateKey {
  readonly #seed: Uint8Array;
  readonly #x25519: Uint8Array;
  readonly #ed25519: Uint8Array;
  readonly #public: CyphtPublicKey;

  /** Prefer {@link CyphtPrivateKey.generate}, {@link CyphtPrivateKey.fromSeed} or {@link CyphtPrivateKey.importRaw}. */
  constructor(seed: Uint8Array) {
    if (!(seed instanceof Uint8Array) || seed.length !== PRIVATE_KEY_LENGTH) {
      throw new CyphtError(`Private key seed must be ${PRIVATE_KEY_LENGTH} bytes`);
    }
    this.#seed = Uint8Array.from(seed);
    this.#x25519 = hkdf(sha256, this.#seed, undefined, INFO_X25519, 32);
    this.#ed25519 = hkdf(sha256, this.#seed, undefined, INFO_ED25519, 32);
    this.#public = new CyphtPublicKey(
      x25519.getPublicKey(this.#x25519),
      ed25519.getPublicKey(this.#ed25519),
    );
  }

  /** Make a new random private key from the platform's secure random number generator. */
  static generate(): CyphtPrivateKey {
    return new CyphtPrivateKey(randomBytes(PRIVATE_KEY_LENGTH));
  }

  /**
   * Build a private key from 32 bytes of high-entropy secret material. The same
   * seed always gives the same key. To derive a key from a human passphrase, use
   * `deriveKeys()`, which runs the passphrase through a slow, memory-hard KDF first.
   */
  static fromSeed(seed: Uint8Array): CyphtPrivateKey {
    return new CyphtPrivateKey(seed);
  }

  /** Rebuild a private key from the 32 bytes produced by {@link exportRaw}. */
  static importRaw(bytes: Uint8Array): CyphtPrivateKey {
    return new CyphtPrivateKey(bytes);
  }

  /** Export the 32-byte master seed. Anyone holding it holds the key. */
  exportRaw(): Uint8Array {
    return Uint8Array.from(this.#seed);
  }

  /** The matching public key. */
  publicKey(): CyphtPublicKey {
    return this.#public;
  }

  /** Make a 64-byte Ed25519 signature over `message`. */
  sign(message: BytesLike): Uint8Array {
    return ed25519.sign(toBytes(message), this.#ed25519);
  }

  /**
   * @internal Ed25519ctx signature (RFC 8032 with a context string). Signed cypht
   * messages use this, so a signature from {@link sign} can never be passed off
   * as a signed cypht, and the reverse.
   */
  signWithContext(message: Uint8Array, context: Uint8Array): Uint8Array {
    return ed25519ctx.sign(message, this.#ed25519, { context });
  }

  /** @internal X25519 Diffie-Hellman with a peer's X25519 public key. */
  sharedSecret(peerX25519Public: Uint8Array): Uint8Array {
    // noble rejects low-order points, so an all-zero shared secret cannot come back.
    return x25519.getSharedSecret(this.#x25519, peerX25519Public);
  }

  isPublic(): false {
    return false;
  }

  isPrivate(): true {
    return true;
  }
}
