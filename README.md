# CyphtJS

Portable public-key encryption and signing for JavaScript. It runs unchanged on
**Node.js, browsers and React Native**: pure JavaScript, no native modules, no
Node built-ins, no `Buffer`.

A **cypht** (crypt + cipher) is one binary blob that holds everything the
recipient needs: a one-time key-exchange value and the authenticated, encrypted
payload. Encrypt with someone's public key; only their private key can open it.

```
cypht = [version][flags][ephemeral X25519 key (32)][ChaCha20-Poly1305 ciphertext + tag (16)]
```

| | |
|---|---|
| Key exchange | X25519 (ephemeral-static ECDH, new key per message) |
| Key derivation | HKDF-SHA256 |
| Payload cipher | ChaCha20-Poly1305 (authenticated; tampering is detected) |
| Signatures | Ed25519 (RFC 8032, strict verification) |
| Passphrase keys | scrypt (N=2¹⁷, r=8, p=1 by default) |
| Security level | ~128-bit, about the same as RSA-3072 |
| Overhead | 50 bytes per message (114 if signed) |
| Key sizes | private 32 bytes, public 64 bytes |

The primitives come from [`@noble/curves`](https://github.com/paulmillr/noble-curves),
[`@noble/ciphers`](https://github.com/paulmillr/noble-ciphers) and
[`@noble/hashes`](https://github.com/paulmillr/noble-hashes): audited,
dependency-free, pure-JS implementations.

## Install

```sh
npm install cyphtjs
```

The package is ESM with TypeScript types. On Node 20.19+ `require('cyphtjs')`
also works.

### Platform requirements

Cypht needs two standard host APIs: `crypto.getRandomValues` and `TextEncoder`.

- **Node.js 20.19+, modern browsers:** nothing to do.
- **React Native:** Hermes has `TextEncoder` from React Native 0.74 on. For
  secure random numbers, install
  [`react-native-get-random-values`](https://github.com/LinusU/react-native-get-random-values)
  and import it **once, before anything else**:

  ```js
  import 'react-native-get-random-values';
  import cypht from 'cyphtjs';
  ```

  If no secure random number generator is present, Cypht throws. It never
  falls back to `Math.random`.

## Usage

### Encrypt and decrypt

```js
import { generateKeys, encypht, decypht, utils } from 'cyphtjs';

const { privateKey, publicKey } = await generateKeys();

const sealed = await encypht('We attack at dawn', publicKey); // Uint8Array
const opened = await decypht(sealed, privateKey);             // Uint8Array
console.log(utils.toUtf8(opened));                            // 'We attack at dawn'
```

`encypht` takes a `string` (encoded as UTF-8) or a `Uint8Array` (Node `Buffer`s
work too). `decypht` returns a `Uint8Array`; use `utils.toUtf8` for text. A
wrong key or any change to the cypht makes `decypht` throw a `CyphtError`.

### Signed messages (sender authentication)

Sign the message while encrypting it, so the recipient knows who sent it:

```js
const alice = await generateKeys();
const bob = await generateKeys();

const sealed = await encypht('Meet at noon', bob.publicKey, { signer: alice.privateKey });
const opened = await decypht(sealed, bob.privateKey, { sender: alice.publicKey });
```

`decypht` throws if the signature doesn't match `sender`. It also throws if a
signed cypht is opened without `sender`, so a signed message is never read
without being checked. The signature covers the recipient's key, so Bob can't
re-encrypt Alice's message to Carol and pass it off as sent to Carol.

### Sign and verify

```js
const signature = privateKey.sign('testing');      // 64-byte Ed25519 signature
publicKey.verify(signature, 'testing');            // true
```

These are standard Ed25519 signatures that any Ed25519 library can check.

### Export and import keys

```js
import { CyphtPublicKey, CyphtPrivateKey, utils } from 'cyphtjs';

const pubText = utils.toBase64(publicKey.exportRaw());            // 64 bytes -> share this
const pub = CyphtPublicKey.importRaw(utils.fromBase64(pubText));

const secret = privateKey.exportRaw();                             // 32 bytes -> keep secret
const priv = CyphtPrivateKey.importRaw(secret);

publicKey.fingerprint();   // '3f1c…' short stable ID, for comparing keys by eye
publicKey.equals(pub);     // true
```

### Keys from a passphrase (deterministic identities)

Rebuild the same key pair anywhere from a passphrase and a salt:

```js
import { deriveKeys } from 'cyphtjs';

const { privateKey, publicKey } = await deriveKeys(
  'correct horse battery staple tortoise lamp',  // passphrase
  'alice@example.com',                           // salt: unique per identity, not secret
  { onProgress: (p) => console.log(Math.round(p * 100) + '%') },
);
// same as: generateKeys({ passphrase, salt })
```

The passphrase goes through scrypt, which deliberately takes around a second and
128 MiB of memory on a laptop, so guessing is expensive. **The key is still only
as strong as the passphrase**: use a long random one, such as six or more
diceware words. On low-memory phones you may pass `{ N: 2 ** 15 }` (32 MiB).
The minimum is `2 ** 14`.

The salt and the scrypt parameters are part of the identity: if you change
either, you get different keys. Passphrases are NFKC-normalized, so the same
text typed on different platforms gives the same key.

To use 32 bytes of real random secret material instead of a passphrase, pass it
directly: `generateKeys({ seed })` or `CyphtPrivateKey.fromSeed(seed)`.

### Encoding helpers

`utils.toBase64 / fromBase64`, `utils.toHex / fromHex` and
`utils.toUtf8 / fromUtf8`. They work without `Buffer`, `btoa` or
`TextDecoder`. For React Native, send cyphts across the bridge as base64.

## API

| Function | Returns |
|---|---|
| `generateKeys(options?)` | `Promise<{ privateKey, publicKey }>`: random, or from `{ seed }` or `{ passphrase, salt }` |
| `deriveKeys(passphrase, salt, options?)` | `Promise<{ privateKey, publicKey }>` |
| `encypht(message, recipient, { signer? })` | `Promise<Uint8Array>` |
| `decypht(cypht, privateKey, { sender? })` | `Promise<Uint8Array>` |
| `privateKey.sign(message)` / `publicKey.verify(sig, message)` | `Uint8Array` / `boolean` |
| `CyphtPrivateKey.generate() / fromSeed() / importRaw()`, `.exportRaw()`, `.publicKey()` | |
| `CyphtPublicKey.importRaw()`, `.exportRaw()`, `.fingerprint()`, `.equals()` | |
| `CyphtError` | Class of every error Cypht throws on purpose |
| `utils` | `toBase64`, `fromBase64`, `toHex`, `fromHex`, `toUtf8`, `fromUtf8` (also exported by name) |

Constants: `CYPHT_VERSION` (`2`), `CYPHT_OVERHEAD` (`50`), `PRIVATE_KEY_LENGTH`
(`32`), `PUBLIC_KEY_LENGTH` (`64`), `SIGNATURE_LENGTH` (`64`) and
`DEFAULT_SCRYPT` (`{ N: 131072, r: 8, p: 1 }`).

The default export (`import cypht from 'cyphtjs'`) has the same shape as v1:
`cypht.generateKeys`, `cypht.encypht`, `cypht.decypht`, and so on.

## Wire format

This section is enough to write a compatible implementation in another
language. All strings are ASCII, `||` means concatenation, and HKDF is
HKDF-SHA256 (RFC 5869).

**Keys.** A private key is a 32-byte random `seed`. Two independent keys are
derived from it:

```
x25519_secret  = HKDF(ikm = seed, salt = none, info = "cypht/v2/key/x25519",  L = 32)
ed25519_secret = HKDF(ikm = seed, salt = none, info = "cypht/v2/key/ed25519", L = 32)
public key     = X25519_public(x25519_secret) || Ed25519_public(ed25519_secret)   // 64 bytes
```

**Cypht.**

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version, `0x02` |
| 1 | 1 | flags: bit 0 = signed; other bits must be 0 |
| 2 | 32 | ephemeral X25519 public key `epk` |
| 34 | n + 16 | ChaCha20-Poly1305 ciphertext of `body`, then the 16-byte tag |

```
header     = bytes 0..33 (version || flags || epk)
shared     = X25519(ephemeral_secret, recipient_x25519)
okm        = HKDF(ikm = shared, salt = epk || recipient_x25519,
                  info = "cypht/v2/encrypt" || version || flags, L = 44)
key, nonce = okm[0..31], okm[32..43]
ciphertext = ChaCha20-Poly1305(key, nonce, aad = header, plaintext = body)
```

`body` is the message, or for a signed cypht `signature (64) || message`, where

```
signature = Ed25519ctx(ed25519_secret, context = "cypht/v2/signed-message",
                       message = header || recipient_public_key (64) || message)
```

Signed cyphts use Ed25519ctx (RFC 8032), so a plain `sign()` signature can never
be passed off as a signed cypht.

**Passphrase keys.**
`seed = scrypt(NFKC(passphrase), "cypht/v2/derive" || 0x00 || salt, N, r, p, dkLen = 32)`.

## Upgrading from v1

v2 keeps the API shape but replaces all the cryptography underneath. **v1 keys
and cyphts can't be read by v2.** Generate new keys, and re-encrypt any stored
data with v1 before you upgrade.

| v1 | v2 |
|---|---|
| RSA, 512-bit default (factorable on commodity hardware) | X25519 / Ed25519, ~128-bit security |
| `Math.random()` for keys and tokens | `crypto.getRandomValues` only |
| Unpadded "textbook" RSA | Ephemeral ECDH + HKDF |
| AES-CTR with no integrity check | ChaCha20-Poly1305 AEAD |
| `generateKeys({ seed: 'Password\|email' })`: 32-bit hash, about 4 billion possible keys | `generateKeys({ passphrase, salt })` with scrypt |
| `generateKeys({ keySize })` | Removed: there's one strong key size. Passing it throws. |
| `encypht(msg, privateKey)` → `decypht(c, publicKey)` | `encypht(msg, to, { signer })` → `decypht(c, key, { sender })` |
| Returns `Buffer` | Returns `Uint8Array` (`Buffer.from(x)` if you need a Buffer) |
| `new CyphtPublicKey().importRaw(b)` | `CyphtPublicKey.importRaw(b)` |
| `decrypted.toString()` | `utils.toUtf8(decrypted)` |

## Security notes

- The primitives are standard and audited; the way Cypht combines them is
  small and documented in [src/cypht.ts](src/cypht.ts), but has not had an
  independent audit. The tests check the format against Node's OpenSSL
  implementation ([test/interop.test.js](test/interop.test.js)).
- Cyphts don't hide message length. Pad messages yourself if length matters.
- Encryption alone doesn't tell the recipient who sent a message. Use
  `{ signer }` / `{ sender }` when that matters.
- Cyphts have no forward secrecy for the recipient: if a private key leaks,
  every message ever sent to it can be read.
- JavaScript can't reliably wipe memory. Cypht zeroes the temporary buffers it
  owns, but copies made by the engine may remain.

## Development

```sh
npm install
npm test        # builds with tsc, then runs node --test
```

Requires Node.js 20.19 or newer. Sources are TypeScript in `src/`; `npm run
build` compiles them to `dist/`, which is not committed (the `prepare` script
builds it on install from git).

| File | What it covers |
|---|---|
| `test/cypht.test.js` | Round trips, tampering with every byte, wrong keys, signed-message forgery, key import/export, passphrase keys, fixed regression vectors |
| `test/interop.test.js` | The wire format, rebuilt with Node's built-in OpenSSL crypto, in both directions |
| `test/portability.test.js` | Runs without `Buffer` or `TextDecoder` (like React Native), and refuses to run without a secure random source |
| `test/encoding.test.js` | Base64, hex and UTF-8 helpers against Node's own implementations |

The fixed vectors in `test/cypht.test.js` pin the key derivation. If they
change, existing passphrase-derived identities change with them, so treat that
as a breaking change.

## License

ISC
