// Re-implements the Cypht v2 format with Node's built-in crypto (OpenSSL), with
// no noble code involved, to check that the library speaks standard primitives.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { CyphtPrivateKey, CyphtPublicKey, decypht, encypht, generateKeys, utils } from '../dist/index.js';

const b64u = (b) => Buffer.from(b).toString('base64url'); // for JWK
const hkdf = (ikm, salt, info, len) => Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, len));

// The 32-byte X25519 public key that sits after the 12-byte DER SPKI prefix.
const rawPublic = (keyObject) => keyObject.export({ format: 'der', type: 'spki' }).subarray(12);

function edPrivateFromRaw(raw) {
  return crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), raw]),
    format: 'der',
    type: 'pkcs8',
  });
}

function x25519PublicFromRaw(raw) {
  return crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: b64u(raw) }, format: 'jwk' });
}

function deriveNative(seed) {
  const xs = hkdf(seed, Buffer.alloc(0), 'cypht/v2/key/x25519', 32);
  const es = hkdf(seed, Buffer.alloc(0), 'cypht/v2/key/ed25519', 32);
  const xPriv = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), xs]),
    format: 'der',
    type: 'pkcs8',
  });
  const edPriv = edPrivateFromRaw(es);
  return {
    xPriv,
    edPriv,
    xPub: rawPublic(crypto.createPublicKey(xPriv)),
    edPub: rawPublic(crypto.createPublicKey(edPriv)),
  };
}

function messageKey(shared, epk, recipientX, header) {
  const okm = hkdf(shared, Buffer.concat([epk, recipientX]), Buffer.concat([Buffer.from('cypht/v2/encrypt'), header.subarray(0, 2)]), 44);
  return { key: okm.subarray(0, 32), nonce: okm.subarray(32) };
}

describe('interop with node:crypto (OpenSSL)', () => {
  test('key derivation matches HKDF + X25519/Ed25519 from OpenSSL', async () => {
    const seed = crypto.randomBytes(32);
    const native = deriveNative(seed);
    const pub = CyphtPrivateKey.fromSeed(new Uint8Array(seed)).publicKey().exportRaw();
    assert.equal(Buffer.from(pub.subarray(0, 32)).toString('hex'), native.xPub.toString('hex'));
    assert.equal(Buffer.from(pub.subarray(32)).toString('hex'), native.edPub.toString('hex'));
  });

  test('OpenSSL can decrypt a cypht made by the library', async () => {
    const seed = crypto.randomBytes(32);
    const native = deriveNative(seed);
    const pub = CyphtPublicKey.importRaw(new Uint8Array(Buffer.concat([native.xPub, native.edPub])));
    const c = Buffer.from(await encypht('hello from cypht', pub));

    const header = c.subarray(0, 34);
    const epk = header.subarray(2);
    const shared = crypto.diffieHellman({ privateKey: native.xPriv, publicKey: x25519PublicFromRaw(epk) });
    const { key, nonce } = messageKey(shared, epk, native.xPub, header);
    const d = crypto.createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
    d.setAAD(header, { plaintextLength: c.length - 50 });
    d.setAuthTag(c.subarray(c.length - 16));
    const pt = Buffer.concat([d.update(c.subarray(34, c.length - 16)), d.final()]);
    assert.equal(pt.toString(), 'hello from cypht');
  });

  test('the library can decrypt a cypht made by OpenSSL', async () => {
    const { privateKey, publicKey } = await generateKeys();
    const recipientX = Buffer.from(publicKey.exportRaw().subarray(0, 32));
    const eph = crypto.generateKeyPairSync('x25519');
    const epk = rawPublic(eph.publicKey);
    const header = Buffer.concat([Buffer.from([2, 0]), epk]);
    const shared = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: x25519PublicFromRaw(recipientX) });
    const { key, nonce } = messageKey(shared, epk, recipientX, header);
    const msg = Buffer.from('hello from openssl');
    const e = crypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
    e.setAAD(header, { plaintextLength: msg.length });
    const c = Buffer.concat([header, e.update(msg), e.final(), e.getAuthTag()]);
    assert.equal(utils.toUtf8(await decypht(new Uint8Array(c), privateKey)), 'hello from openssl');
  });

  test('signatures are plain Ed25519 that OpenSSL verifies, and the reverse', async () => {
    const seed = crypto.randomBytes(32);
    const native = deriveNative(seed);
    const key = CyphtPrivateKey.fromSeed(new Uint8Array(seed));
    const msg = Buffer.from('sign me');
    const sig = key.sign(msg);
    const edPub = crypto.createPublicKey(native.edPriv);
    assert.ok(crypto.verify(null, msg, edPub, sig));
    const nativeSig = crypto.sign(null, msg, native.edPriv);
    assert.ok(key.publicKey().verify(new Uint8Array(nativeSig), msg));
  });
});

