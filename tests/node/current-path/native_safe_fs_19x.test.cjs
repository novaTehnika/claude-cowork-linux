'use strict';

// Coverage for the 18.x/19.x safe-fs contract: openRootDir hands back a raw
// directory fd (the bundle fstat()s and fs.close()s it), and the bundle calls
// nine more *Beneath ops than the 1.22209.x API had. Containment must hold for
// every new op exactly as it does for the old ones.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const safeFs = require('../../../stubs/@ant/claude-native/safe_fs.js');

safeFs.setRootHandleMode('fd');
test.after(() => safeFs.setRootHandleMode(null));

function tmpRoot(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'safefs19-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return fs.realpathSync(dir);
}

async function openRoot(t, dir) {
  const fd = await safeFs.openRootDir(dir);
  t.after(() => { try { fs.closeSync(fd); } catch (_) {} });
  return fd;
}

// An outside directory with a file in it, to aim escapes at.
function outside(t) {
  const o = tmpRoot(t);
  fs.writeFileSync(path.join(o, 'secret'), 'top secret');
  return o;
}

test('openRootDir returns a directory fd the bundle can fstat and close', async (t) => {
  const root = tmpRoot(t);
  const fd = await safeFs.openRootDir(root);
  assert.equal(typeof fd, 'number');
  assert.ok(fs.fstatSync(fd).isDirectory());
  assert.equal(fs.readlinkSync('/proc/self/fd/' + fd), root);
  fs.closeSync(fd);
});

test('an fd root works with the original ops (open/write/rename/unlink)', async (t) => {
  const root = tmpRoot(t);
  const r = await openRoot(t, root);
  await safeFs.mkdirBeneath(r, ['d'], { recursive: true });
  const fd = await safeFs.openBeneath(r, ['d', 'a.txt'], 'w', 0o600);
  fs.writeSync(fd, 'hi');
  fs.closeSync(fd);
  await safeFs.renameBeneath(r, ['d', 'a.txt'], ['d', 'b.txt']);
  assert.equal(fs.readFileSync(path.join(root, 'd', 'b.txt'), 'utf8'), 'hi');
  await safeFs.unlinkBeneath(r, ['d', 'b.txt'], false);
  assert.ok(!fs.existsSync(path.join(root, 'd', 'b.txt')));
});

test('a closed, non-directory or bogus root descriptor is refused', async (t) => {
  const root = tmpRoot(t);
  const fd = await safeFs.openRootDir(root);
  fs.closeSync(fd);
  await assert.rejects(() => safeFs.lstatBeneath(fd, ['x']), { code: 'EACCES' });

  fs.writeFileSync(path.join(root, 'f'), 'x');
  const ffd = fs.openSync(path.join(root, 'f'), 'r');
  t.after(() => fs.closeSync(ffd));
  await assert.rejects(() => safeFs.lstatBeneath(ffd, ['x']), { code: 'EACCES' });
  await assert.rejects(() => safeFs.lstatBeneath(-1, ['x']), { code: 'EACCES' });
  await assert.rejects(() => safeFs.lstatBeneath(1.5, ['x']), { code: 'EACCES' });
});

test('the root follows its directory when it is renamed (kernel path, not a cached string)', async (t) => {
  const parent = tmpRoot(t);
  const a = path.join(parent, 'a');
  fs.mkdirSync(a);
  fs.writeFileSync(path.join(a, 'f'), 'x');
  const r = await openRoot(t, a);
  fs.renameSync(a, path.join(parent, 'b'));
  const st = await safeFs.lstatBeneath(r, ['f']);
  assert.equal(st.size, 1);
});

test('lstatBeneath returns the TLe shape and does not follow a symlink', async (t) => {
  const root = tmpRoot(t);
  const o = outside(t);
  fs.writeFileSync(path.join(root, 'f'), 'hello');
  fs.symlinkSync(path.join(o, 'secret'), path.join(root, 'link'));
  const r = await openRoot(t, root);

  const st = await safeFs.lstatBeneath(r, ['f']);
  for (const k of ['dev', 'ino', 'mode', 'nlink', 'uid', 'gid', 'size', 'blksize', 'blocks',
    'atimeSec', 'atimeNsec', 'mtimeSec', 'mtimeNsec', 'ctimeSec', 'ctimeNsec']) {
    assert.equal(typeof st[k], 'number', k);
  }
  assert.equal(st.size, 5);
  assert.equal(st.mode & 0o170000, 0o100000);
  const real = fs.statSync(path.join(root, 'f'));
  assert.equal(st.mtimeSec * 1e3 + st.mtimeNsec / 1e6, real.mtimeMs);

  const ls = await safeFs.lstatBeneath(r, ['link']);
  assert.equal(ls.mode & 0o170000, 0o120000, 'the link itself, not its target');

  const rootSt = await safeFs.lstatBeneath(r, []);
  assert.equal(rootSt.mode & 0o170000, 0o040000);
});

test('statBeneath follows an in-root link but refuses one that leaves the root', async (t) => {
  const root = tmpRoot(t);
  const o = outside(t);
  fs.writeFileSync(path.join(root, 'f'), 'abc');
  fs.symlinkSync('f', path.join(root, 'inlink'));
  fs.symlinkSync(path.join(o, 'secret'), path.join(root, 'outlink'));
  const r = await openRoot(t, root);

  assert.equal((await safeFs.statBeneath(r, ['inlink'])).size, 3);
  await assert.rejects(() => safeFs.statBeneath(r, ['outlink']), (e) => ['EXDEV', 'EACCES'].includes(e.code));
  await assert.rejects(() => safeFs.statBeneath(r, ['..', 'x']), { code: 'EACCES' });
});

test('statHandleBeneath opens the name itself and reports a symlink without following it', async (t) => {
  const root = tmpRoot(t);
  const o = outside(t);
  fs.writeFileSync(path.join(root, 'f'), 'x');
  fs.symlinkSync(path.join(o, 'secret'), path.join(root, 'link'));
  const r = await openRoot(t, root);

  const h = await safeFs.statHandleBeneath(r, ['f']);
  assert.equal(h.isSymbolicLink, false);
  assert.ok(fs.fstatSync(h.fd).isFile());
  fs.closeSync(h.fd);

  const l = await safeFs.statHandleBeneath(r, ['link']);
  assert.equal(l.isSymbolicLink, true);
  assert.ok(!fs.fstatSync(l.fd).isFile(), 'the fd is the link, not the outside file');
  fs.closeSync(l.fd);
});

test('readdirBeneath lists names with types, honours maxEntries, and carries rawName', async (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, 'd'));
  fs.writeFileSync(path.join(root, 'd', 'a'), '');
  fs.mkdirSync(path.join(root, 'd', 'sub'));
  fs.symlinkSync('a', path.join(root, 'd', 'l'));
  const bad = Buffer.from([0x62, 0xff, 0x2e, 0x74]); // "b\xff.t", not UTF-8
  fs.writeFileSync(Buffer.concat([Buffer.from(path.join(root, 'd') + '/'), bad]), '');
  const r = await openRoot(t, root);

  const { entries, truncated } = await safeFs.readdirBeneath(r, ['d']);
  assert.equal(truncated, false);
  const by = Object.fromEntries(entries.filter((e) => !e.rawName).map((e) => [e.name, e]));
  assert.equal(by.a.isFile, true);
  assert.equal(by.sub.isDirectory, true);
  assert.equal(by.l.isSymbolicLink, true);
  const raw = entries.find((e) => e.rawName);
  assert.ok(raw && raw.rawName.equals(bad));

  const cut = await safeFs.readdirBeneath(r, ['d'], 2);
  assert.equal(cut.entries.length, 2);
  assert.equal(cut.truncated, true);

  const top = await safeFs.readdirBeneath(r, []);
  assert.deepEqual(top.entries.map((e) => e.name), ['d']);
});

test('readdirBeneath through a symlink to outside the root is refused', async (t) => {
  const root = tmpRoot(t);
  const o = outside(t);
  fs.symlinkSync(o, path.join(root, 'out'));
  const r = await openRoot(t, root);
  await assert.rejects(() => safeFs.readdirBeneath(r, ['out']), { code: 'EACCES' });
});

test('rmdirBeneath removes an empty dir, reports ENOTEMPTY, and never removes the root', async (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, 'e'));
  fs.mkdirSync(path.join(root, 'full'));
  fs.writeFileSync(path.join(root, 'full', 'x'), '');
  const r = await openRoot(t, root);

  await safeFs.rmdirBeneath(r, ['e'], true);
  assert.ok(!fs.existsSync(path.join(root, 'e')));
  await assert.rejects(() => safeFs.rmdirBeneath(r, ['full'], true), { code: 'ENOTEMPTY' });
  await assert.rejects(() => safeFs.rmdirBeneath(r, []), { code: 'EACCES' });
});

test('rmdir/unlink through a swapped ancestor touch nothing outside the root', async (t) => {
  const root = tmpRoot(t);
  const o = outside(t);
  fs.mkdirSync(path.join(o, 'victim'));
  fs.symlinkSync(o, path.join(root, 'sub'));
  const r = await openRoot(t, root);
  await assert.rejects(() => safeFs.rmdirBeneath(r, ['sub', 'victim']), { code: 'EACCES' });
  await assert.rejects(() => safeFs.unlinkBeneath(r, ['sub', 'secret']), { code: 'EACCES' });
  assert.ok(fs.existsSync(path.join(o, 'victim')));
  assert.ok(fs.existsSync(path.join(o, 'secret')));
});

test('linkBeneath makes a hard link inside the root and refuses outside names', async (t) => {
  const root = tmpRoot(t);
  const o = outside(t);
  fs.writeFileSync(path.join(root, 'f'), 'x');
  fs.symlinkSync(o, path.join(root, 'out'));
  const r = await openRoot(t, root);

  await safeFs.linkBeneath(r, ['f'], ['g']);
  assert.equal(fs.statSync(path.join(root, 'g')).ino, fs.statSync(path.join(root, 'f')).ino);
  await assert.rejects(() => safeFs.linkBeneath(r, ['out', 'secret'], ['stolen']), { code: 'EACCES' });
  await assert.rejects(() => safeFs.linkBeneath(r, ['f'], ['out', 'planted']), { code: 'EACCES' });
  assert.ok(!fs.existsSync(path.join(o, 'planted')));
  assert.ok(!fs.existsSync(path.join(root, 'stolen')));
});

test('renameBeneathOntoFreeName moves onto a free name and never replaces one', async (t) => {
  const root = tmpRoot(t);
  fs.writeFileSync(path.join(root, 'a'), 'A');
  fs.writeFileSync(path.join(root, 'taken'), 'T');
  fs.mkdirSync(path.join(root, 'dir'));
  const r = await openRoot(t, root);

  await assert.rejects(() => safeFs.renameBeneathOntoFreeName(r, ['a'], ['taken']), { code: 'EEXIST' });
  assert.equal(fs.readFileSync(path.join(root, 'taken'), 'utf8'), 'T');
  assert.equal(fs.readFileSync(path.join(root, 'a'), 'utf8'), 'A');

  await safeFs.renameBeneathOntoFreeName(r, ['a'], ['free']);
  assert.ok(!fs.existsSync(path.join(root, 'a')));
  assert.equal(fs.readFileSync(path.join(root, 'free'), 'utf8'), 'A');
  assert.equal(fs.statSync(path.join(root, 'free')).nlink, 1);

  await assert.rejects(() => safeFs.renameBeneathOntoFreeName(r, ['dir'], ['taken']), { code: 'EEXIST' });
  await safeFs.renameBeneathOntoFreeName(r, ['dir'], ['dir2']);
  assert.ok(fs.statSync(path.join(root, 'dir2')).isDirectory());
});

test('renameBeneath with fileOnly refuses a directory source with EFTYPE', async (t) => {
  const root = tmpRoot(t);
  fs.mkdirSync(path.join(root, 'd'));
  fs.writeFileSync(path.join(root, 'f'), '');
  const r = await openRoot(t, root);
  await assert.rejects(() => safeFs.renameBeneath(r, ['d'], ['e'], true), { code: 'EFTYPE' });
  await safeFs.renameBeneath(r, ['f'], ['g'], true);
  assert.ok(fs.existsSync(path.join(root, 'g')));
});

test('verifyLeafBeneath accepts the matching name and reports each mismatch as EMLINK', async (t) => {
  const root = tmpRoot(t);
  fs.writeFileSync(path.join(root, 'f'), 'x');
  const r = await openRoot(t, root);
  const fd = fs.openSync(path.join(root, 'f'), 'r+');
  t.after(() => fs.closeSync(fd));

  await safeFs.verifyLeafBeneath(r, ['f'], fd);

  fs.writeFileSync(path.join(root, 'other'), 'y');
  await assert.rejects(() => safeFs.verifyLeafBeneath(r, ['other'], fd), { code: 'EMLINK', message: 'EMLINK: name-other' });
  await assert.rejects(() => safeFs.verifyLeafBeneath(r, ['missing'], fd), { code: 'EMLINK', message: 'EMLINK: name-gone' });

  fs.linkSync(path.join(root, 'f'), path.join(root, 'f2'));
  await assert.rejects(() => safeFs.verifyLeafBeneath(r, ['f'], fd), { code: 'EMLINK', message: 'EMLINK: handle-links:2' });
  fs.unlinkSync(path.join(root, 'f2'));

  fs.symlinkSync('f', path.join(root, 'sl'));
  await assert.rejects(() => safeFs.verifyLeafBeneath(r, ['sl'], fd), { code: 'EMLINK', message: 'EMLINK: name-not-regular' });

  // An fd whose file has been unlinked is no longer anyone's: nothing to verify.
  fs.unlinkSync(path.join(root, 'f'));
  await safeFs.verifyLeafBeneath(r, ['f'], fd);
});

test('removeTreeAt removes one entry recursively without following links out', async (t) => {
  const root = tmpRoot(t);
  const o = outside(t);
  fs.mkdirSync(path.join(root, 'tree', 'deep'), { recursive: true });
  fs.writeFileSync(path.join(root, 'tree', 'deep', 'f'), '');
  fs.symlinkSync(o, path.join(root, 'tree', 'outlink'));
  const r = await openRoot(t, root);

  await safeFs.removeTreeAt(r, 'tree');
  assert.ok(!fs.existsSync(path.join(root, 'tree')));
  assert.ok(fs.existsSync(path.join(o, 'secret')), 'the link target survives');
  await assert.rejects(() => safeFs.removeTreeAt(r, '..'), { code: 'EACCES' });
  await assert.rejects(() => safeFs.removeTreeAt(r, 'a/b'), { code: 'EACCES' });
});

test('no descriptor is leaked by the new ops, on success or failure', async (t) => {
  const root = tmpRoot(t);
  const o = outside(t);
  fs.mkdirSync(path.join(root, 'd'));
  fs.writeFileSync(path.join(root, 'd', 'f'), 'x');
  fs.symlinkSync(o, path.join(root, 'out'));
  const r = await openRoot(t, root);
  const count = () => fs.readdirSync('/proc/self/fd').length;
  const before = count();
  for (let i = 0; i < 5; i++) {
    await safeFs.lstatBeneath(r, ['d', 'f']);
    await safeFs.statBeneath(r, ['d', 'f']);
    await safeFs.readdirBeneath(r, ['d']);
    await safeFs.lstatBeneath(r, ['out', 'secret']).catch(() => {});
    await safeFs.readdirBeneath(r, ['out']).catch(() => {});
    await safeFs.verifyLeafBeneath(r, ['d', 'nope'], 0).catch(() => {});
  }
  assert.equal(count(), before);
});

// The bundle's dLe(path, true): openRootDir("/") then openBeneath(rootFd,
// <every component of an absolute path>, 1074790400 /* macOS O_SEARCH */, 0).
// This is how Directory.scratch() opens its root; it failed EACCES on Linux.
test('a "/" root with the macOS O_SEARCH flag opens a directory for lookup', async (t) => {
  const dir = tmpRoot(t);
  fs.mkdirSync(path.join(dir, 'scratch'));
  const slash = await openRoot(t, '/');
  const segs = path.join(dir, 'scratch').split('/').filter(Boolean);
  const fd = await safeFs.openBeneath(slash, segs, 1074790400, 0);
  try {
    assert.ok(fs.fstatSync(fd).isDirectory());
    assert.equal(fs.readlinkSync('/proc/self/fd/' + fd), path.join(dir, 'scratch'));
  } finally {
    fs.closeSync(fd);
  }
});

test('a "/" root still refuses dot-dot and separators in a segment', async (t) => {
  const slash = await openRoot(t, '/');
  await assert.rejects(() => safeFs.lstatBeneath(slash, ['..']), { code: 'EACCES' });
  await assert.rejects(() => safeFs.lstatBeneath(slash, ['etc/passwd']), { code: 'EACCES' });
});

test('macOS O_NOFOLLOW_ANY is dropped, and a lone 0x100000 is left as the Linux bit it is', async (t) => {
  const root = tmpRoot(t);
  fs.writeFileSync(path.join(root, 'f'), 'x');
  const r = await openRoot(t, root);
  // O_RDONLY | macOS O_NOFOLLOW_ANY: opens like a plain read.
  const fd = await safeFs.openBeneath(r, ['f'], fs.constants.O_RDONLY | 0x20000000, 0);
  assert.ok(fs.fstatSync(fd).isFile());
  fs.closeSync(fd);
  // A final-component symlink is still refused by the O_NOFOLLOW we add.
  const o = outside(t);
  fs.symlinkSync(path.join(o, 'secret'), path.join(root, 'out'));
  await assert.rejects(() => safeFs.openBeneath(r, ['out'], fs.constants.O_RDONLY | 0x20000000, 0));
});
