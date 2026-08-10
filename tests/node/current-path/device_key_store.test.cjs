const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { createDirs } = require('../../../stubs/cowork/dirs.js');

function withTempState(fn) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'devkey-'));
  const prev = global.__coworkDirs;
  global.__coworkDirs = createDirs({ env: { XDG_STATE_HOME: tmp }, homeDir: tmp });
  const store = require('../../../stubs/cowork/device_key_store.js');
  store._resetCache();
  try {
    return fn(store, tmp);
  } finally {
    global.__coworkDirs = prev;
    store._resetCache();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// Mirror of the app's qFn(): DER ECDSA -> raw P1363 (r||s, 32 bytes each).
function derToP1363(A) {
  let e = 0;
  const o = (s) => new Error('bad DER: ' + s);
  if (A[e++] !== 0x30) throw o('SEQUENCE');
  const t = A[e++];
  if (t > 127 || e + t !== A.length) throw o('length');
  const n = () => {
    if (A[e++] !== 0x02) throw o('INTEGER');
    const s = A[e++];
    if (s < 1 || s > 33) throw o('INTEGER length');
    let a = A.subarray(e, (e += s));
    if (a.length === 33) {
      if (a[0] !== 0) throw o('sign-bit pad');
      a = a.subarray(1);
    }
    const c = Buffer.alloc(32);
    a.copy(c, 32 - a.length);
    return c;
  };
  const r = n();
  const i = n();
  if (e !== A.length) throw o('trailing');
  return Buffer.concat([r, i]);
}

const LABEL = 'device-registry-11111111-2222-3333-4444-555555555555';

test('hardwareKeyGetOrCreate returns a Buffer SPKI and honest isHardwareBacked', () => {
  withTempState((store) => {
    const r = store.hardwareKeyGetOrCreate(LABEL);
    assert.equal(r.isHardwareBacked, false);
    assert.ok(Buffer.isBuffer(r.publicKeySpki), 'publicKeySpki must be a Buffer');
    // Must be a parseable P-256 SPKI public key.
    const pub = crypto.createPublicKey({ key: r.publicKeySpki, format: 'der', type: 'spki' });
    assert.equal(pub.asymmetricKeyType, 'ec');
    // base64 encoding (what the app does) round-trips.
    assert.equal(typeof r.publicKeySpki.toString('base64'), 'string');
  });
});

test('key is persisted: same public key across cache reset and reload', () => {
  withTempState((store) => {
    const a = store.hardwareKeyGetOrCreate(LABEL).publicKeySpki.toString('base64');
    store._resetCache(); // force reload from disk
    const b = store.hardwareKeyGetOrCreate(LABEL).publicKeySpki.toString('base64');
    assert.equal(a, b);
    // Key file exists and is owner-only.
    const mode = fs.statSync(store._keyPath(LABEL)).mode & 0o777;
    assert.equal(mode, 0o600);
  });
});

test('distinct labels get distinct keys', () => {
  withTempState((store) => {
    const a = store.hardwareKeyGetOrCreate(LABEL).publicKeySpki.toString('base64');
    const b = store
      .hardwareKeyGetOrCreate('device-registry-99999999-8888-7777-6666-555555555555')
      .publicKeySpki.toString('base64');
    assert.notEqual(a, b);
  });
});

test('hardwareKeySign produces a DER ECDSA signature that verifies and converts to 64-byte P1363', () => {
  withTempState((store) => {
    const { publicKeySpki } = store.hardwareKeyGetOrCreate(LABEL);
    const pub = crypto.createPublicKey({ key: publicKeySpki, format: 'der', type: 'spki' });

    const message = Buffer.from('anthropic.ccr.stream_connect.v1\0payload', 'utf8');
    const der = store.hardwareKeySign(LABEL, message);
    assert.ok(Buffer.isBuffer(der));

    // Server-side style verification: SHA-256 message signature over the DER blob.
    assert.ok(crypto.verify('sha256', message, pub, der), 'DER signature must verify');

    // The app converts DER -> P1363; that must succeed and yield 64 bytes.
    const p1363 = derToP1363(der);
    assert.equal(p1363.length, 64);

    // And the P1363 form must verify too (this is what the app base64-encodes).
    assert.ok(
      crypto.verify('sha256', message, { key: pub, dsaEncoding: 'ieee-p1363' }, p1363),
      'P1363 signature must verify'
    );
  });
});

test('sign accepts string and Uint8Array payloads', () => {
  withTempState((store) => {
    const { publicKeySpki } = store.hardwareKeyGetOrCreate(LABEL);
    const pub = crypto.createPublicKey({ key: publicKeySpki, format: 'der', type: 'spki' });
    for (const msg of ['hello', new Uint8Array([1, 2, 3, 4])]) {
      const der = store.hardwareKeySign(LABEL, msg);
      assert.ok(crypto.verify('sha256', Buffer.from(msg), pub, der));
    }
  });
});
