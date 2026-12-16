import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { scryptAsync } from '@noble/hashes/scrypt.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { fromUtf8 } from './encoding.js';
import { CyphtPrivateKey, CyphtPublicKey, PRIVATE_KEY_LENGTH, SIGNATURE_LENGTH } from './keys.js';
import { CyphtError, toBytes, type BytesLike } from './util.js';

/*
 * Cypht v2 wire format
 *
 *   offset  size  field
 *   0       1     version (0x02)
 *   1       1     flags   (bit 0 = signed by the sender; all other bits must be 0)
 *   2       32    ephemeral X25519 public key
 *   34      n+16  ChaCha20-Poly1305 ciphertext of the body, followed by the 16-byte tag
 *
 *   body = message                    (unsigned)
 *   body = signature(64) || message   (signed)
 *
 * The sender makes a new ephemeral X25519 key pair for every message and runs
 * Diffie-Hellman with the recipient's X25519 key. HKDF-SHA256 turns the shared
 * secret into a one-time 256-bit key and nonce. The 34-byte header is the
 * AEAD's associated data, so it cannot be changed without the tag failing.
 * This is the same "encrypt a random token with the public key, then cipher
 * the payload with that token" design as Cypht v1, built from modern parts.
 */

/** Current wire-format version byte. */
export const CYPHT_VERSION = 0x02;
const FLAG_SIGNED = 0x01;
const HEADER_LENGTH = 2 + 32;
const TAG_LENGTH = 16;
/** Bytes a cypht adds to the message: 50 unsigned, 114 signed. */
export const CYPHT_OVERHEAD = HEADER_LENGTH + TAG_LENGTH;

const INFO_ENCRYPT = fromUtf8('cypht/v2/encrypt');
const SIGNATURE_CONTEXT = fromUtf8('cypht/v2/signed-message');
const DERIVE_SALT_PREFIX = fromUtf8('cypht/v2/derive\u0000');

export interface EncyphtOptions {
  /**
   * Sign the message with this private key. The recipient then checks it with
   * `decypht(cypht, theirKey, { sender: yourPublicKey })`. This replaces v1's
   * "encrypt with the private key" mode, which only gave authenticity anyway.
   */
  signer?: CyphtPrivateKey;
}

export interface DecyphtOptions {
  /**
   * The expected sender's public key. Required when the cypht is signed, and
   * an error when it is not, so a signed message is never read unchecked.
   */
  sender?: CyphtPublicKey;
}

function deriveMessageKey(shared: Uint8Array, ephemeralPublic: Uint8Array, recipientX25519: Uint8Array, header: Uint8Array) {
  const okm = hkdf(
    sha256,
    shared,
    concatBytes(ephemeralPublic, recipientX25519),
    concatBytes(INFO_ENCRYPT, header.subarray(0, 2)),
    32 + 12,
  );
  return { key: okm.subarray(0, 32), nonce: okm.subarray(32, 44) };
}

function signedPayload(header: Uint8Array, recipient: CyphtPublicKey, message: Uint8Array): Uint8Array {
  // Binding the header (with the ephemeral key) and the recipient stops a
  // recipient from re-encrypting a signed message to someone else and passing
  // it off as sent to them.
  return concatBytes(header, recipient.exportRaw(), message);
}

function asPublicKey(key: CyphtPublicKey | CyphtPrivateKey, what: string): CyphtPublicKey {
  if (key instanceof CyphtPublicKey) return key;
  if (key instanceof CyphtPrivateKey) return key.publicKey();
  throw new TypeError(`${what} must be a CyphtPublicKey or CyphtPrivateKey`);
}

/**
 * Encrypt `message` so only the holder of `recipient`'s private key can read it.
 * If you pass a private key as `recipient`, the message is encrypted to its
 * public key (handy for encrypting to yourself).
 *
 * The result is one `Uint8Array` (the "cypht"). Use `utils.toBase64` if you
 * need text, for example across the React Native bridge.
 */
export async function encypht(
  message: BytesLike,
  recipient: CyphtPublicKey | CyphtPrivateKey,
  options: EncyphtOptions = {},
): Promise<Uint8Array> {
  const to = asPublicKey(recipient, 'recipient');
  const plaintext = toBytes(message);
  const { signer } = options;
  if (signer !== undefined && !(signer instanceof CyphtPrivateKey)) {
    throw new TypeError('options.signer must be a CyphtPrivateKey');
  }

  const recipientX25519 = to.encryptionKey;
  const { secretKey: ephemeralSecret, publicKey: ephemeralPublic } = x25519.keygen();
  let shared: Uint8Array;
  try {
    shared = x25519.getSharedSecret(ephemeralSecret, recipientX25519);
  } catch {
    throw new CyphtError('Invalid recipient public key');
  } finally {
    ephemeralSecret.fill(0);
  }

  const header = new Uint8Array(HEADER_LENGTH);
  header[0] = CYPHT_VERSION;
  header[1] = signer ? FLAG_SIGNED : 0;
  header.set(ephemeralPublic, 2);

  const body = signer
    ? concatBytes(signer.signWithContext(signedPayload(header, to, plaintext), SIGNATURE_CONTEXT), plaintext)
    : plaintext;

  const { key, nonce } = deriveMessageKey(shared, ephemeralPublic, recipientX25519, header);
  shared.fill(0);
  const sealed = chacha20poly1305(key, nonce, header).encrypt(body);
  key.fill(0);
  return concatBytes(header, sealed);
}

/**
 * Decrypt a cypht made by {@link encypht}. Throws a `CyphtError` if the key is
 * wrong, the data was changed, or a signature check fails. Returns the
 * original message bytes; use `utils.toUtf8` to get a string back.
 */
export async function decypht(
  cypht: Uint8Array,
  privateKey: CyphtPrivateKey,
  options: DecyphtOptions = {},
): Promise<Uint8Array> {
  if (!(cypht instanceof Uint8Array)) throw new TypeError('cypht must be a Uint8Array');
  if (!(privateKey instanceof CyphtPrivateKey)) {
    throw new TypeError('A CyphtPrivateKey is required to decypht');
  }
  const { sender } = options;
  if (sender !== undefined && !(sender instanceof CyphtPublicKey)) {
    throw new TypeError('options.sender must be a CyphtPublicKey');
  }
  if (cypht.length < CYPHT_OVERHEAD) throw new CyphtError('Cypht is too short');
  if (cypht[0] !== CYPHT_VERSION) {
    throw new CyphtError(`Unsupported cypht version ${cypht[0]} (this library reads version ${CYPHT_VERSION})`);
  }
  const flags = cypht[1]!;
  if ((flags & ~FLAG_SIGNED) !== 0) throw new CyphtError('Unknown cypht flags');
  const signed = (flags & FLAG_SIGNED) !== 0;
  if (signed && !sender) {
    throw new CyphtError('This cypht is signed: pass { sender } with the expected public key to verify it');
  }
  if (!signed && sender) {
    throw new CyphtError('This cypht is not signed, so it cannot be verified as coming from sender');
  }

  const header = cypht.subarray(0, HEADER_LENGTH);
  const ephemeralPublic = header.subarray(2, HEADER_LENGTH);
  const me = privateKey.publicKey();

  let body: Uint8Array;
  try {
    const shared = privateKey.sharedSecret(ephemeralPublic);
    const { key, nonce } = deriveMessageKey(shared, ephemeralPublic, me.encryptionKey, header);
    shared.fill(0);
    body = chacha20poly1305(key, nonce, header).decrypt(cypht.subarray(HEADER_LENGTH));
    key.fill(0);
  } catch {
    // One message for every failure, so callers can't learn which check failed.
    throw new CyphtError('Unable to decypht: wrong key or the cypht was modified');
  }

  if (!signed) return body;

  if (body.length < SIGNATURE_LENGTH) throw new CyphtError('Signed cypht is malformed');
  const signature = body.subarray(0, SIGNATURE_LENGTH);
  const message = body.subarray(SIGNATURE_LENGTH);
  if (!sender!.verifyWithContext(signature, signedPayload(Uint8Array.from(header), me, message), SIGNATURE_CONTEXT)) {
    throw new CyphtError('Sender signature is invalid');
  }
  return message.slice();
}

export interface KeyPair {
  privateKey: CyphtPrivateKey;
  publicKey: CyphtPublicKey;
}

export interface ScryptParams {
  /** CPU/memory cost, a power of two. Default 2^17 (128 MiB with r = 8). Minimum 2^14. */
  N?: number;
  /** Block size. Default 8. */
  r?: number;
  /** Parallelism. Default 1. */
  p?: number;
}

export interface DeriveOptions extends ScryptParams {
  /** Called with 0..1 while the KDF runs, for progress bars. */
  onProgress?: (progress: number) => void;
}

export const DEFAULT_SCRYPT: Required<ScryptParams> = { N: 2 ** 17, r: 8, p: 1 };
const MIN_SCRYPT_N = 2 ** 14;

function normalizePassphrase(passphrase: string): string {
  // NFKC means the same passphrase typed on different keyboards or OSes gives
  // the same key. ASCII is already normalized, so only check the method otherwise.
  // eslint-disable-next-line no-control-regex
  if (/^[\x00-\x7f]*$/.test(passphrase)) return passphrase;
  if (typeof passphrase.normalize !== 'function') {
    throw new CyphtError('String.prototype.normalize is required for non-ASCII passphrases on this platform');
  }
  return passphrase.normalize('NFKC');
}

/**
 * Derive a key pair from a passphrase, always the same pair for the same input.
 * This replaces v1's `generateKeys({ seed })`.
 *
 * The passphrase goes through scrypt, a slow, memory-hard KDF, so each guess
 * costs an attacker real time and memory. The key is still only as strong as
 * the passphrase: use a long, random one (for example 6+ diceware words).
 *
 * @param salt - Unique per identity, e.g. a username or email address. It does
 *   not need to be secret, but it must not be blank. The salt and scrypt
 *   parameters are part of the identity: changing either gives different keys.
 */
export async function deriveKeys(passphrase: string, salt: BytesLike, options: DeriveOptions = {}): Promise<KeyPair> {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new CyphtError('A non-empty passphrase is required');
  }
  const saltBytes = toBytes(salt);
  if (saltBytes.length === 0) throw new CyphtError('A non-empty salt is required');
  const N = options.N ?? DEFAULT_SCRYPT.N;
  const r = options.r ?? DEFAULT_SCRYPT.r;
  const p = options.p ?? DEFAULT_SCRYPT.p;
  if (!Number.isInteger(N) || N < MIN_SCRYPT_N || (N & (N - 1)) !== 0) {
    throw new CyphtError(`scrypt N must be a power of two of at least ${MIN_SCRYPT_N}`);
  }

  const seed = await scryptAsync(fromUtf8(normalizePassphrase(passphrase)), concatBytes(DERIVE_SALT_PREFIX, saltBytes), {
    N,
    r,
    p,
    dkLen: PRIVATE_KEY_LENGTH,
    ...(options.onProgress ? { onProgress: options.onProgress } : {}),
  });
  const privateKey = CyphtPrivateKey.fromSeed(seed);
  seed.fill(0);
  return { privateKey, publicKey: privateKey.publicKey() };
}

export interface GenerateKeysOptions extends DeriveOptions {
  /** 32 bytes of high-entropy secret material: the same seed gives the same keys. */
  seed?: Uint8Array;
  /** Derive the keys from a passphrase instead (needs `salt`). See {@link deriveKeys}. */
  passphrase?: string;
  /** Salt for `passphrase`. See {@link deriveKeys}. */
  salt?: BytesLike;
}

const V1_OPTIONS = ['keySize', 'expon', 'primeCheck'];

/**
 * Make a key pair. With no options it is random; with `seed`, or with
 * `passphrase` and `salt`, the result is always the same for the same input.
 */
export async function generateKeys(options: GenerateKeysOptions = {}): Promise<KeyPair> {
  for (const legacy of V1_OPTIONS) {
    if (legacy in options) {
      throw new CyphtError(
        `generateKeys: "${legacy}" is a Cypht v1 RSA option and has no effect in v2. ` +
          'Keys are now X25519/Ed25519 (about 128-bit security, comparable to RSA-3072).',
      );
    }
  }
  const { seed, passphrase, salt } = options;
  if (typeof seed === 'string') {
    throw new CyphtError(
      'generateKeys: a string seed is no longer accepted because it is too easy to brute-force. ' +
        'Use generateKeys({ passphrase, salt }) or deriveKeys(passphrase, salt).',
    );
  }
  if (seed !== undefined && passphrase !== undefined) {
    throw new CyphtError('generateKeys: pass either seed or passphrase, not both');
  }
  if (passphrase !== undefined) {
    if (salt === undefined) throw new CyphtError('generateKeys: passphrase requires a salt');
    return deriveKeys(passphrase, salt, options);
  }
  const privateKey = seed !== undefined ? CyphtPrivateKey.fromSeed(seed) : CyphtPrivateKey.generate();
  return { privateKey, publicKey: privateKey.publicKey() };
}
