/**
 * Software-backed device-identity key for Linux.
 *
 * Claude Desktop identifies each machine to the Cowork remote-device registry
 * with an ECDSA P-256 key pair. On macOS that key lives in the Secure Enclave
 * and @ant/claude-native exposes two methods the DeviceRegistry calls:
 *
 *   hardwareKeyGetOrCreate(label) -> { isHardwareBacked, publicKeySpki }
 *   hardwareKeySign(label, data)  -> <DER ECDSA signature Buffer>
 *
 * Without them the registry's own-pubkey probe throws
 * ("hardwareKeyGetOrCreate is not a function"), it refuses to resolve the
 * device row-PK, and Cowork session bind (signCreateSessionBind) fails — the
 * machine can never be recognised as a remote device, so no environment can be
 * attached. See DeviceRegistry $tr()/KFn() in the app bundle.
 *
 * Linux has no Secure Enclave the app knows how to drive, so we satisfy the
 * exact same contract with a genuine P-256 key persisted per-label on disk
 * (0600, atomic write). It is a real, stable device identity — it is simply not
 * hardware-isolated, which we report honestly via isHardwareBacked:false. The
 * curve, the SPKI-DER public encoding, and the X9.62/DER message signature
 * (SHA-256) all match what macOS's ecdsaSignatureMessageX962SHA256 produces,
 * so the app's DER->P1363 conversion (qFn) and the server accept them unchanged.
 */

const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { createDirs } = require('./dirs.js');

function keyDir() {
  const dirs = global.__coworkDirs || createDirs();
  return path.join(dirs.coworkStateRoot, 'device-keys');
}

// label -> { privateKey: KeyObject, publicKeySpki: Buffer }
const cache = new Map();

function safeLabel(label) {
  if (typeof label !== 'string' || label.length === 0) {
    throw new Error('device-key: invalid key label');
  }
  // Real labels are `device-registry-<accountUuid>`. Keep the on-disk name
  // filesystem-safe without collapsing distinct labels together.
  const safe = label.replace(/[^A-Za-z0-9._-]/g, '_');
  return safe.length > 0 ? safe : '_';
}

function keyPath(label) {
  return path.join(keyDir(), safeLabel(label) + '.p8');
}

function loadOrCreate(label) {
  const cached = cache.get(label);
  if (cached) return cached;

  const dir = keyDir();
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = keyPath(label);

  let privateKey;
  try {
    const pem = fs.readFileSync(file, 'utf8');
    privateKey = crypto.createPrivateKey({ key: pem, format: 'pem', type: 'pkcs8' });
  } catch (e) {
    if (e && e.code && e.code !== 'ENOENT') {
      // A corrupt/unreadable key file: regenerate rather than wedging forever.
      // (A regenerated key re-registers as a new remote device on next probe.)
    }
    const { privateKey: pk } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    privateKey = pk;
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
    // Atomic, owner-only write so the private key is never briefly world-readable.
    const tmp = file + '.tmp-' + process.pid;
    fs.writeFileSync(tmp, pem, { mode: 0o600 });
    fs.renameSync(tmp, file);
  }

  const publicKeySpki = crypto
    .createPublicKey(privateKey)
    .export({ type: 'spki', format: 'der' }); // Buffer — app calls .toString("base64")

  const entry = { privateKey, publicKeySpki };
  cache.set(label, entry);
  return entry;
}

function toBuffer(data) {
  if (Buffer.isBuffer(data)) return data;
  if (data instanceof Uint8Array) return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  if (data instanceof ArrayBuffer) return Buffer.from(data);
  if (typeof data === 'string') return Buffer.from(data, 'utf8');
  throw new Error('device-key: unsupported sign payload type');
}

/**
 * @param {string} label  key label, e.g. "device-registry-<accountUuid>"
 * @returns {{isHardwareBacked: boolean, publicKeySpki: Buffer}}
 */
function hardwareKeyGetOrCreate(label) {
  const { publicKeySpki } = loadOrCreate(label);
  return { isHardwareBacked: false, publicKeySpki };
}

/**
 * Sign a message with the label's private key. The app passes a domain-tagged
 * preimage (not a pre-hashed digest), so we hash with SHA-256 here to match
 * macOS's ecdsaSignatureMessageX962SHA256. Node emits X9.62/DER by default,
 * which the app parses into P1363 itself.
 * @param {string} label
 * @param {Buffer|Uint8Array|ArrayBuffer|string} data
 * @returns {Buffer} DER-encoded ECDSA signature
 */
function hardwareKeySign(label, data) {
  const { privateKey } = loadOrCreate(label);
  return crypto.sign('sha256', toBuffer(data), privateKey);
}

module.exports = {
  hardwareKeyGetOrCreate,
  hardwareKeySign,
  // exposed for tests
  _keyPath: keyPath,
  _keyDir: keyDir,
  _resetCache: () => cache.clear(),
};
