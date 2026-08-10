const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const safeFs = require('../../../stubs/cowork/safe_fs.js');

function withRoot(fn) {
  const tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'safefs-')));
  try {
    return fn(safeFs.openRootDir(tmp), tmp);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

const C = fs.constants;

test('openRootDir rejects a non-directory / missing root', () => {
  assert.throws(() => safeFs.openRootDir('/nonexistent/path/really'), (e) => e.code === 'ENOENT');
});

test('openBeneath creates, writes and reads a file within the root', () => {
  withRoot((root, tmp) => {
    safeFs.mkdirBeneath(root, ['sub'], 0o755);
    const fd = safeFs.openBeneath(root, ['sub', 'file.txt'], C.O_WRONLY | C.O_CREAT | C.O_EXCL, 0o600);
    assert.equal(typeof fd, 'number');
    fs.writeSync(fd, 'contained-data');
    fs.closeSync(fd);

    // File really landed at the expected host path.
    assert.equal(fs.readFileSync(path.join(tmp, 'sub', 'file.txt'), 'utf8'), 'contained-data');

    const rfd = safeFs.openBeneath(root, ['sub', 'file.txt'], C.O_RDONLY);
    const buf = Buffer.alloc(32);
    const n = fs.readSync(rfd, buf, 0, 32, 0);
    fs.closeSync(rfd);
    assert.equal(buf.subarray(0, n).toString('utf8'), 'contained-data');
  });
});

test('renameBeneath and unlinkBeneath operate within the root', () => {
  withRoot((root, tmp) => {
    const fd = safeFs.openBeneath(root, ['a.txt'], C.O_WRONLY | C.O_CREAT | C.O_EXCL, 0o600);
    fs.writeSync(fd, 'x');
    fs.closeSync(fd);

    safeFs.renameBeneath(root, ['a.txt'], ['b.txt']);
    assert.ok(fs.existsSync(path.join(tmp, 'b.txt')));
    assert.ok(!fs.existsSync(path.join(tmp, 'a.txt')));

    safeFs.unlinkBeneath(root, ['b.txt']);
    assert.ok(!fs.existsSync(path.join(tmp, 'b.txt')));
  });
});

test('".." and empty segments are rejected (EINVAL)', () => {
  withRoot((root) => {
    assert.throws(() => safeFs.openBeneath(root, ['..', 'x'], C.O_RDONLY), (e) => e.code === 'EINVAL');
    assert.throws(() => safeFs.openBeneath(root, ['.', 'x'], C.O_RDONLY), (e) => e.code === 'EINVAL');
    assert.throws(() => safeFs.mkdirBeneath(root, [], 0o755), (e) => e.code === 'EINVAL');
  });
});

test('a symlink escaping the root is refused (ELOOP), not followed', () => {
  withRoot((root, tmp) => {
    // Create a directory OUTSIDE the root and a symlink to it inside the root.
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'outside-'));
    try {
      fs.writeFileSync(path.join(outside, 'secret.txt'), 'TOP-SECRET');
      fs.symlinkSync(outside, path.join(tmp, 'escape'));

      // Attempting to read through the escaping symlink must fail without
      // following it. Depending on flag ordering the kernel reports ELOOP or
      // ENOTDIR for an O_NOFOLLOW symlink component — both are codes the app
      // treats as containment violations (ELOOP||ENOTDIR||EXDEV).
      assert.throws(
        () => safeFs.openBeneath(root, ['escape', 'secret.txt'], C.O_RDONLY),
        (e) => e.code === 'ELOOP' || e.code === 'ENOTDIR'
      );
    } finally {
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });
});

test('opening an existing symlink as the leaf is refused (ELOOP)', () => {
  withRoot((root, tmp) => {
    fs.writeFileSync(path.join(tmp, 'real.txt'), 'real');
    fs.symlinkSync('real.txt', path.join(tmp, 'link.txt'));
    assert.throws(
      () => safeFs.openBeneath(root, ['link.txt'], C.O_RDONLY),
      (e) => e.code === 'ELOOP'
    );
  });
});
