/**
 * CyphtJS: portable hybrid public-key encryption and signing in pure JavaScript.
 *
 * Runs on Node.js, browsers and React Native. The only thing the host must
 * provide is `crypto.getRandomValues` (on React Native, install
 * `react-native-get-random-values` and import it first).
 */
import {
  CYPHT_OVERHEAD,
  CYPHT_VERSION,
  DEFAULT_SCRYPT,
  decypht,
  deriveKeys,
  encypht,
  generateKeys,
} from './cypht.js';
import { fromBase64, fromHex, fromUtf8, toBase64, toHex, toUtf8 } from './encoding.js';
import { CyphtPrivateKey, CyphtPublicKey, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH } from './keys.js';
import { CyphtError } from './util.js';

export const utils = { toBase64, fromBase64, toHex, fromHex, toUtf8, fromUtf8 };

export {
  generateKeys,
  deriveKeys,
  encypht,
  decypht,
  CyphtPrivateKey,
  CyphtPublicKey,
  CyphtError,
  CYPHT_VERSION,
  CYPHT_OVERHEAD,
  DEFAULT_SCRYPT,
  PRIVATE_KEY_LENGTH,
  PUBLIC_KEY_LENGTH,
  SIGNATURE_LENGTH,
};
export { toBase64, fromBase64, toHex, fromHex, toUtf8, fromUtf8 };
export type { BytesLike } from './util.js';
export type {
  DecyphtOptions,
  DeriveOptions,
  EncyphtOptions,
  GenerateKeysOptions,
  KeyPair,
  ScryptParams,
} from './cypht.js';

/** Default export, the same object shape as Cypht v1 (`import cypht from 'cyphtjs'`). */
const cypht = {
  generateKeys,
  deriveKeys,
  encypht,
  decypht,
  CyphtPrivateKey,
  CyphtPublicKey,
  CyphtError,
  utils,
};
export default cypht;
