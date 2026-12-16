// Runs the library in a child process with TextDecoder and Buffer removed, the
// way a React Native / Hermes runtime looks. The host APIs Cypht needs are
// crypto.getRandomValues and TextEncoder (the second only because
// @noble/curves calls it while loading).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const entry = new URL('../dist/index.js', import.meta.url).href;

function run(script) {
  return execFileSync(process.execPath, ['--input-type=module', '-e', script], {
    encoding: 'utf8',
    cwd: fileURLToPath(new URL('..', import.meta.url)),
  }).trim();
}

test('works without TextDecoder or Buffer', () => {
  const out = run(`
    delete globalThis.TextDecoder;
    delete globalThis.Buffer;
    const { generateKeys, deriveKeys, encypht, decypht, utils } = await import(${JSON.stringify(entry)});
    const alice = await generateKeys();
    const bob = await deriveKeys('pässphrase 🔑', 'bob', { N: 2 ** 14 });
    const c = await encypht('héllo 🌍', bob.publicKey, { signer: alice.privateKey });
    const m = await decypht(utils.fromBase64(utils.toBase64(c)), bob.privateKey, { sender: alice.publicKey });
    const sig = alice.privateKey.sign('x');
    console.log(utils.toUtf8(m), alice.publicKey.verify(sig, 'x'));
  `);
  assert.equal(out, 'héllo 🌍 true');
});

test('fails closed when there is no secure random number generator', () => {
  const out = run(`
    Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
    const { generateKeys } = await import(${JSON.stringify(entry)});
    try { await generateKeys(); console.log('generated'); }
    catch (e) { console.log('refused'); }
  `);
  assert.equal(out, 'refused');
});
