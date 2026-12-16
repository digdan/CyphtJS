import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import cypht, {
  CYPHT_OVERHEAD,
  CyphtError,
  CyphtPrivateKey,
  CyphtPublicKey,
  decypht,
  deriveKeys,
  encypht,
  generateKeys,
  utils,
} from '../dist/index.js';

const FAST_SCRYPT = { N: 2 ** 14 }; // the minimum the library allows; keeps tests quick
const text = (bytes) => utils.toUtf8(bytes);

describe('encypht / decypht', () => {
  test('round-trips text and bytes', async () => {
    const { privateKey, publicKey } = await generateKeys();
    const c = await encypht('We attack at dawn', publicKey);
    assert.equal(text(await decypht(c, privateKey)), 'We attack at dawn');

    const bytes = new Uint8Array([0, 1, 2, 255, 254]);
    assert.deepEqual(await decypht(await encypht(bytes, publicKey), privateKey), bytes);
  });

  test('handles empty, unicode and large messages', async () => {
    const { privateKey, publicKey } = await generateKeys();
    assert.equal(text(await decypht(await encypht('', publicKey), privateKey)), '');
    const uni = 'héllo wörld · 日本語 · 🔐🚀';
    assert.equal(text(await decypht(await encypht(uni, publicKey), privateKey)), uni);
    const big = new Uint8Array(1 << 20).map((_, i) => (i * 31) & 0xff);
    assert.deepEqual(await decypht(await encypht(big, publicKey), privateKey), big);
  });

  test('accepts Node Buffers', async () => {
    const { privateKey, publicKey } = await generateKeys();
    const c = await encypht(Buffer.from('buffer in'), publicKey);
    assert.equal(Buffer.from(await decypht(Buffer.from(c), privateKey)).toString(), 'buffer in');
  });

  test('overhead is fixed regardless of message size', async () => {
    const { publicKey } = await generateKeys();
    for (const m of ['', 'We strike at dawn', 'x'.repeat(5000)]) {
      const c = await encypht(m, publicKey);
      assert.equal(c.length - utils.fromUtf8(m).length, CYPHT_OVERHEAD);
    }
    assert.equal(CYPHT_OVERHEAD, 50);
  });

  test('encrypting the same message twice gives different cyphts', async () => {
    const { publicKey } = await generateKeys();
    const a = await encypht('same', publicKey);
    const b = await encypht('same', publicKey);
    assert.notDeepEqual(a, b);
  });

  test('a private key passed as recipient encrypts to its own public key', async () => {
    const { privateKey } = await generateKeys();
    const c = await encypht('note to self', privateKey);
    assert.equal(text(await decypht(c, privateKey)), 'note to self');
  });

  test('wrong private key is rejected', async () => {
    const alice = await generateKeys();
    const eve = await generateKeys();
    const c = await encypht('secret', alice.publicKey);
    await assert.rejects(decypht(c, eve.privateKey), CyphtError);
  });

  test('a change to any single byte is detected', async () => {
    const { privateKey, publicKey } = await generateKeys();
    const c = await encypht('integrity matters', publicKey);
    for (let i = 0; i < c.length; i++) {
      const t = Uint8Array.from(c);
      t[i] ^= 0x01;
      await assert.rejects(decypht(t, privateKey), CyphtError, `byte ${i} tamper went unnoticed`);
    }
  });

  test('truncated and malformed cyphts are rejected', async () => {
    const { privateKey, publicKey } = await generateKeys();
    const c = await encypht('hello', publicKey);
    await assert.rejects(decypht(c.subarray(0, c.length - 1), privateKey), CyphtError);
    await assert.rejects(decypht(c.subarray(0, 10), privateKey), CyphtError);
    await assert.rejects(decypht(new Uint8Array(0), privateKey), CyphtError);
    const v1 = Uint8Array.from(c);
    v1[0] = 0x40; // what a v1 RSA cypht started with
    await assert.rejects(decypht(v1, privateKey), /Unsupported cypht version/);
    const badFlags = Uint8Array.from(c);
    badFlags[1] = 0x80;
    await assert.rejects(decypht(badFlags, privateKey), /Unknown cypht flags/);
  });

  test('a low-order ephemeral key is rejected', async () => {
    const { privateKey, publicKey } = await generateKeys();
    const c = await encypht('hello', publicKey);
    c.fill(0, 2, 34); // u = 0 is a low-order point
    await assert.rejects(decypht(c, privateKey), CyphtError);
  });

  test('argument types are checked', async () => {
    const { privateKey, publicKey } = await generateKeys();
    await assert.rejects(encypht('x', {}), TypeError);
    await assert.rejects(encypht(42, publicKey), TypeError);
    await assert.rejects(decypht('nope', privateKey), TypeError);
    await assert.rejects(decypht(await encypht('x', publicKey), publicKey), TypeError);
  });
});

describe('signed cyphts', () => {
  test('round-trip with the right sender', async () => {
    const alice = await generateKeys();
    const bob = await generateKeys();
    const c = await encypht('from alice', bob.publicKey, { signer: alice.privateKey });
    assert.equal(c.length, 'from alice'.length + CYPHT_OVERHEAD + 64);
    const m = await decypht(c, bob.privateKey, { sender: alice.publicKey });
    assert.equal(text(m), 'from alice');
  });

  test('wrong sender is rejected', async () => {
    const alice = await generateKeys();
    const bob = await generateKeys();
    const mallory = await generateKeys();
    const c = await encypht('from alice', bob.publicKey, { signer: mallory.privateKey });
    await assert.rejects(decypht(c, bob.privateKey, { sender: alice.publicKey }), /signature is invalid/);
  });

  test('signed requires sender, unsigned refuses sender', async () => {
    const alice = await generateKeys();
    const bob = await generateKeys();
    const signed = await encypht('s', bob.publicKey, { signer: alice.privateKey });
    await assert.rejects(decypht(signed, bob.privateKey), /pass \{ sender \}/);
    const unsigned = await encypht('u', bob.publicKey);
    await assert.rejects(decypht(unsigned, bob.privateKey, { sender: alice.publicKey }), /not signed/);
  });

  test('a recipient cannot forward a signed message as if it were sent to someone else', async () => {
    const alice = await generateKeys();
    const bob = await generateKeys();
    const carol = await generateKeys();
    const toBob = await encypht('I owe you $5', bob.publicKey, { signer: alice.privateKey });

    // Bob can see the plaintext body (signature || message) because he decrypts it.
    // Rebuild that decryption by hand to get the raw body, then seal it to Carol.
    const body = await rawOpen(toBob, bob.privateKey);
    const forged = rawSeal(body, carol.publicKey, 0x01);
    await assert.rejects(decypht(forged, carol.privateKey, { sender: alice.publicKey }), /signature is invalid/);
  });

  test('a plain signature cannot be turned into a signed cypht (domain separation)', async () => {
    const alice = await generateKeys();
    const bob = await generateKeys();
    const msg = utils.fromUtf8('hi');
    const plainSig = alice.privateKey.sign(msg);
    const forged = rawSeal(concatBytes(plainSig, msg), bob.publicKey, 0x01);
    await assert.rejects(decypht(forged, bob.privateKey, { sender: alice.publicKey }), /signature is invalid/);
  });
});

describe('sign / verify', () => {
  test('verifies good signatures and rejects bad ones', async () => {
    const { privateKey, publicKey } = await generateKeys();
    const other = await generateKeys();
    const sig = privateKey.sign('testing');
    assert.equal(sig.length, 64);
    assert.equal(publicKey.verify(sig, 'testing'), true);
    assert.equal(publicKey.verify(sig, 'testinG'), false);
    assert.equal(other.publicKey.verify(sig, 'testing'), false);
    const bad = Uint8Array.from(sig);
    bad[10] ^= 1;
    assert.equal(publicKey.verify(bad, 'testing'), false);
    assert.equal(publicKey.verify(new Uint8Array(3), 'testing'), false);
    assert.equal(publicKey.verify('not bytes', 'testing'), false);
  });

  test('signatures are standard Ed25519 and deterministic', async () => {
    const key = CyphtPrivateKey.fromSeed(new Uint8Array(32).fill(7));
    assert.deepEqual(key.sign('abc'), key.sign(utils.fromUtf8('abc')));
  });
});

describe('keys', () => {
  test('public key export/import round-trips', async () => {
    const { privateKey, publicKey } = await generateKeys();
    const raw = publicKey.exportRaw();
    assert.equal(raw.length, 64);
    const imported = CyphtPublicKey.importRaw(raw);
    assert.ok(imported.equals(publicKey));
    assert.equal(imported.fingerprint(), publicKey.fingerprint());
    const c = await encypht('via imported key', imported);
    assert.equal(text(await decypht(c, privateKey)), 'via imported key');
    assert.equal(imported.verify(privateKey.sign('m'), 'm'), true);
  });

  test('private key export/import round-trips', async () => {
    const { privateKey, publicKey } = await generateKeys();
    const raw = privateKey.exportRaw();
    assert.equal(raw.length, 32);
    const imported = CyphtPrivateKey.importRaw(raw);
    assert.ok(imported.publicKey().equals(publicKey));
    const c = await encypht('x', publicKey);
    assert.equal(text(await decypht(c, imported)), 'x');
  });

  test('exports are copies, not views of the key', async () => {
    const { privateKey, publicKey } = await generateKeys();
    const a = privateKey.exportRaw();
    a.fill(0);
    assert.notDeepEqual(privateKey.exportRaw(), a);
    const b = publicKey.exportRaw();
    b.fill(0);
    assert.notDeepEqual(publicKey.exportRaw(), b);
  });

  test('bad key material is rejected', () => {
    assert.throws(() => CyphtPublicKey.importRaw(new Uint8Array(63)), CyphtError);
    assert.throws(() => CyphtPrivateKey.importRaw(new Uint8Array(31)), CyphtError);
    // y = 2 is not on the Ed25519 curve.
    const notOnCurve = new Uint8Array(64);
    notOnCurve[32] = 2;
    assert.throws(() => CyphtPublicKey.importRaw(notOnCurve), CyphtError);
  });

  test('a recipient key with a low-order X25519 part is refused', async () => {
    const { publicKey } = await generateKeys();
    const raw = publicKey.exportRaw();
    raw.fill(0, 0, 32);
    await assert.rejects(encypht('x', CyphtPublicKey.importRaw(raw)), /Invalid recipient public key/);
  });

  test('random keys are unique', async () => {
    const a = await generateKeys();
    const b = await generateKeys();
    assert.ok(!a.publicKey.equals(b.publicKey));
  });

  test('seeded keys are deterministic, and match fixed vectors', async () => {
    const seed = Uint8Array.from({ length: 32 }, (_, i) => i);
    const a = await generateKeys({ seed });
    const b = CyphtPrivateKey.fromSeed(seed);
    assert.ok(a.publicKey.equals(b.publicKey()));
    // Locks the key-derivation scheme: if this changes, existing identities break.
    assert.equal(
      utils.toHex(a.publicKey.exportRaw()),
      VECTOR_PUBLIC_FROM_SEED,
    );
  });
});

describe('passphrase-derived keys', () => {
  test('same passphrase and salt give the same keys', async () => {
    const a = await deriveKeys('correct horse battery staple', 'alice@example.com', FAST_SCRYPT);
    const b = await generateKeys({ passphrase: 'correct horse battery staple', salt: 'alice@example.com', ...FAST_SCRYPT });
    assert.ok(a.publicKey.equals(b.publicKey));
    assert.equal(a.publicKey.fingerprint(), VECTOR_FINGERPRINT_FROM_PASSPHRASE);
    const c = await encypht('derived', a.publicKey);
    assert.equal(text(await decypht(c, b.privateKey)), 'derived');
  });

  test('salt and passphrase both change the result', async () => {
    const base = await deriveKeys('pass phrase', 'alice', FAST_SCRYPT);
    const otherSalt = await deriveKeys('pass phrase', 'bob', FAST_SCRYPT);
    const otherPass = await deriveKeys('pass phrasE', 'alice', FAST_SCRYPT);
    assert.ok(!base.publicKey.equals(otherSalt.publicKey));
    assert.ok(!base.publicKey.equals(otherPass.publicKey));
  });

  test('unicode passphrases are normalized (NFKC)', async () => {
    const composed = await deriveKeys('café passphrase', 's', FAST_SCRYPT);
    const decomposed = await deriveKeys('café passphrase', 's', FAST_SCRYPT);
    assert.ok(composed.publicKey.equals(decomposed.publicKey));
  });

  test('reports progress', async () => {
    let last = 0;
    await deriveKeys('pw', 'salt', { ...FAST_SCRYPT, onProgress: (p) => (last = p) });
    assert.equal(last, 1);
  });

  test('weak parameters and missing inputs are rejected', async () => {
    await assert.rejects(deriveKeys('pw', 'salt', { N: 2 ** 10 }), /power of two/);
    await assert.rejects(deriveKeys('pw', 'salt', { N: 3 * 2 ** 14 }), /power of two/);
    await assert.rejects(deriveKeys('pw', ''), /salt/);
    await assert.rejects(deriveKeys('', 'salt'), /passphrase/);
    await assert.rejects(generateKeys({ passphrase: 'pw' }), /requires a salt/);
  });
});

describe('v1 migration guards', () => {
  test('v1 RSA options are refused with an explanation', async () => {
    await assert.rejects(generateKeys({ keySize: 256 }), /v1 RSA option/);
    await assert.rejects(generateKeys({ expon: 65537 }), /v1 RSA option/);
  });

  test('a string seed is refused', async () => {
    await assert.rejects(generateKeys({ seed: 'Password|email@address.com' }), /string seed/);
  });

  test('default export keeps the v1 shape', () => {
    for (const k of ['generateKeys', 'encypht', 'decypht', 'CyphtPrivateKey', 'CyphtPublicKey']) {
      assert.ok(k in cypht, k);
    }
  });
});

// ---- helpers that rebuild the wire format by hand, for the forgery tests ----

const enc = (s) => utils.fromUtf8(s);

function messageKey(shared, epk, recipientX, header) {
  const okm = hkdf(sha256, shared, concatBytes(epk, recipientX), concatBytes(enc('cypht/v2/encrypt'), header.subarray(0, 2)), 44);
  return { key: okm.subarray(0, 32), nonce: okm.subarray(32) };
}

function rawSeal(body, recipient, flags) {
  const recipientX = recipient.exportRaw().subarray(0, 32);
  const { secretKey, publicKey: epk } = x25519.keygen();
  const header = concatBytes(new Uint8Array([2, flags]), epk);
  const { key, nonce } = messageKey(x25519.getSharedSecret(secretKey, recipientX), epk, recipientX, header);
  return concatBytes(header, chacha20poly1305(key, nonce, header).encrypt(body));
}

async function rawOpen(c, privateKey) {
  // Decrypt by hand, deriving the X25519 secret the same way the library does,
  // to get at the raw body (signature || message) that a recipient can see.
  const xs = hkdf(sha256, privateKey.exportRaw(), undefined, enc('cypht/v2/key/x25519'), 32);
  const header = c.subarray(0, 34);
  const epk = header.subarray(2);
  const recipientX = privateKey.publicKey().exportRaw().subarray(0, 32);
  const { key, nonce } = messageKey(x25519.getSharedSecret(xs, epk), epk, recipientX, header);
  return chacha20poly1305(key, nonce, header).decrypt(c.subarray(34));
}

const VECTOR_PUBLIC_FROM_SEED =
  'e7b60f3e9e2bfcbf42dedd2c0a4bd97824a96077d3d9dfc7fa7410da5c9939197e93654b44341f14de6e4155feb9b2b3381a7f44c9cb2580406aad513124e5e3';
const VECTOR_FINGERPRINT_FROM_PASSPHRASE = 'c407dcb3ace9861141f6ca1b61ffc22f';
