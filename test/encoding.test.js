import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { utils } from '../dist/index.js';

describe('base64', () => {
  test('matches Node Buffer for every length 0..300', () => {
    for (let n = 0; n <= 300; n++) {
      const bytes = new Uint8Array(randomBytes(n));
      const expected = Buffer.from(bytes).toString('base64');
      assert.equal(utils.toBase64(bytes), expected);
      assert.deepEqual(utils.fromBase64(expected), bytes);
    }
  });

  test('accepts URL-safe input, missing padding and whitespace', () => {
    const bytes = new Uint8Array([0xfb, 0xff, 0xfe, 0x01]);
    assert.deepEqual(utils.fromBase64(Buffer.from(bytes).toString('base64url')), bytes);
    assert.deepEqual(utils.fromBase64('+//+AQ'), bytes);
    assert.deepEqual(utils.fromBase64(' +//+\nAQ== '), bytes);
  });

  test('rejects invalid input', () => {
    assert.throws(() => utils.fromBase64('ab$d'));
    assert.throws(() => utils.fromBase64('a'));
    assert.throws(() => utils.fromBase64('AB==')); // non-zero trailing bits
  });
});

describe('utf8', () => {
  const te = new TextEncoder();
  const td = new TextDecoder('utf-8', { fatal: true });

  test('matches TextEncoder / TextDecoder on tricky strings', () => {
    const samples = [
      '', 'ascii', 'héllo', '日本語', '🔐🚀', 'mixed é 日 🔐 end',
      '\u0000\u007f\u0080߿ࠀ￿', '\ud800', 'a\udc00b', '\ud83d', '😀',
    ];
    for (const s of samples) {
      assert.deepEqual(utils.fromUtf8(s), te.encode(s), JSON.stringify(s));
      const roundTrip = td.decode(te.encode(s));
      assert.equal(utils.toUtf8(te.encode(s)), roundTrip);
    }
  });

  test('matches TextEncoder on random code points', () => {
    for (let i = 0; i < 2000; i++) {
      let s = '';
      for (let j = 0; j < 20; j++) {
        const r = Math.random();
        const cp = r < 0.3 ? Math.floor(Math.random() * 0x80)
          : r < 0.6 ? Math.floor(Math.random() * 0x10000)
            : 0x10000 + Math.floor(Math.random() * 0x100000);
        s += String.fromCodePoint(cp);
      }
      const bytes = te.encode(s);
      assert.deepEqual(utils.fromUtf8(s), bytes);
      assert.equal(utils.toUtf8(bytes), td.decode(bytes));
    }
  });

  test('rejects whatever a fatal TextDecoder rejects', () => {
    const bad = [
      [0x80], [0xc0, 0x80], [0xc1, 0xbf], [0xe0, 0x80, 0x80], [0xed, 0xa0, 0x80],
      [0xf0, 0x80, 0x80, 0x80], [0xf4, 0x90, 0x80, 0x80], [0xf5, 0x80, 0x80, 0x80],
      [0xe2, 0x82], [0x61, 0xff],
    ];
    for (const b of bad) {
      const bytes = Uint8Array.from(b);
      assert.throws(() => td.decode(bytes));
      assert.throws(() => utils.toUtf8(bytes), JSON.stringify(b));
    }
    // and random garbage agrees with TextDecoder either way
    for (let i = 0; i < 5000; i++) {
      const bytes = new Uint8Array(randomBytes(8));
      let expected;
      try { expected = td.decode(bytes); } catch { expected = null; }
      let actual;
      try { actual = utils.toUtf8(bytes); } catch { actual = null; }
      assert.equal(actual, expected);
    }
  });

  test('hex round-trips', () => {
    const bytes = new Uint8Array(randomBytes(33));
    assert.equal(utils.toHex(bytes), Buffer.from(bytes).toString('hex'));
    assert.deepEqual(utils.fromHex(utils.toHex(bytes)), bytes);
  });
});
