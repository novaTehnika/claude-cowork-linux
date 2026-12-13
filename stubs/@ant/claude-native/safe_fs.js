'use strict';

// Linux implementation of @ant/claude-native's "safe-fs containment" API,
// introduced in asar 1.22209.x. The native module opens a directory as a root
// and performs *Beneath operations that cannot escape it (openat2
// RESOLVE_BENEATH on macOS). Linux Electron has no such binding, so on 1.22209.x
// the app threw "t.openRootDir is not a function" -> UnsafeRootError, breaking
// the write paths that use it (artifacts, uploads, attachments, transcripts).
//
// Containment is two layers. resolveBeneath() is the lexical + nearest-
// existing-ancestor realpath check spaces_store also uses; it rejects bad
// segments up front. It alone is a check-then-use, though: the connected
// folder is writable by the agent, which can swap a directory for a symlink
// between the check and the syscall and send the operation outside the root.
// So every *Beneath op is then anchored: the parent directory is opened, the
// kernel's own path for that fd (/proc/self/fd/N) is proven to sit beneath the
// root, and the operation runs on "/proc/self/fd/N/<name>". Lookup through
// that magic link lands on the pinned directory inode, so a later symlink
// swap of any ancestor cannot redirect it, and the final component is never
// followed (O_NOFOLLOW / unlink / rename / mkdir don't follow it). Symlinks
// that stay inside the root still work, as they do under the native
// RESOLVE_BENEATH. Everything fails closed with EACCES -- including a missing
// /proc, since Electron on Linux cannot run without one anyway.
//
// What this cannot close without openat2(RESOLVE_BENEATH), which Node does not
// expose: the pinned directory itself can be RENAMED out of the root between
// the check and the op, and the op then lands in it at its new location. That
// is a much smaller hole than a symlink swap -- rename() only moves the
// directory somewhere the mover can already write, and the op still touches
// only that directory's own entries, never an arbitrary path such as ~/.ssh.
// It is narrowed further by checking again after the op: openBeneath refuses
// (closes, EACCES) an fd whose file is not beneath the root, so no remote
// content is ever written through it, and the other ops report EACCES.
// openBeneath hands back a raw numeric fd, matching the native module: the
// caller stores that value and drives it through the node:fs callback API
// (write / read / fstat / fsync / ftruncate / fchmod), which requires an int32.

const fs = require('fs');
const path = require('path');

function denied(msg) {
  return Object.assign(new Error(msg), { code: 'EACCES' });
}

// Root handles come in two shapes, by app version:
//   - up to the 1.2xxxx builds: an opaque object ({ __safeRoot, close }).
//   - 18.x/19.x: a raw directory fd (a number). The bundle fstat()s it for the
//     root's identity and fs.close()s it when done, so it must be a real fd.
//     It also hands directory fds it got from openBeneath(..., O_DIRECTORY)
//     back in as roots, as the native openat-style API allows.
// For an fd, the root's path is the kernel's own path for that descriptor
// (/proc/self/fd/N), read at the time of each op, and it must be a directory.
function rootPathOf(root) {
  if (typeof root === 'number') {
    if (!Number.isInteger(root) || root < 0) throw denied('safe-fs: invalid root descriptor');
    let st;
    try { st = fs.fstatSync(root); } catch (_) { throw denied('safe-fs: root descriptor is not open'); }
    if (!st.isDirectory()) throw denied('safe-fs: root descriptor is not a directory');
    let real;
    try { real = fs.readlinkSync(PROC_FD + root); } catch (_) {
      throw denied('safe-fs: cannot verify the root (is /proc mounted?)');
    }
    // A removed directory reads back as "<path> (deleted)"; anything that is
    // not an absolute path (pipe:, anon_inode:) is not a directory we can use.
    if (!path.isAbsolute(real) || real.endsWith(' (deleted)')) {
      throw denied('safe-fs: root directory is gone');
    }
    return real;
  }
  if (!root || typeof root.__safeRoot !== 'string') {
    throw denied('safe-fs: a handle from openRootDir is required');
  }
  return root.__safeRoot;
}

// Which shape openRootDir hands back. CLAUDE_SAFEFS_ROOT_HANDLE=fd|object
// overrides; otherwise it follows the running app's version (18+ -> fd).
let _rootHandleMode = null;
function setRootHandleMode(mode) {
  if (mode !== null && mode !== 'fd' && mode !== 'object') throw new Error('bad root handle mode: ' + mode);
  _rootHandleMode = mode;
}
function rootHandleMode() {
  if (_rootHandleMode) return _rootHandleMode;
  const env = process.env.CLAUDE_SAFEFS_ROOT_HANDLE;
  if (env === 'fd' || env === 'object') return env;
  try {
    const v = require('electron').app.getVersion();
    const major = parseInt(String(v).split('.')[0], 10);
    if (Number.isFinite(major)) return major >= 18 ? 'fd' : 'object';
  } catch (_) {}
  return 'object';
}

// Join root + single-component segments and prove the result stays within the
// root, rejecting separators, '.', '..', NUL, and symlinked-ancestor escapes.
//
// noFollowLeaf: the op never follows the final component (lstat, O_PATH |
// O_NOFOLLOW, rm of a link), so only the chain ABOVE it is realpath-checked;
// a final-component symlink pointing out of the root is then reported as the
// link it is instead of being refused.
function resolveBeneath(root, segments, noFollowLeaf) {
  const base = rootPathOf(root);
  const segs = Array.isArray(segments) ? segments : [segments];
  for (const s of segs) {
    if (typeof s !== 'string' || s.length === 0 ||
        s === '.' || s === '..' ||
        s.indexOf('/') >= 0 || s.indexOf('\\') >= 0 || s.indexOf('\0') >= 0) {
      throw denied('safe-fs: unsafe path segment: ' + String(s));
    }
  }
  const target = path.resolve(base, ...segs);
  if (!isWithin(base, target)) {
    throw denied('safe-fs: path escapes root');
  }
  // Symlink defense: the nearest EXISTING ancestor must realpath within base,
  // so a symlink in the existing portion of the chain can't redirect the op.
  let cur = noFollowLeaf && target !== base ? path.dirname(target) : target;
  while (!fs.existsSync(cur)) {
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  let realCur;
  try { realCur = fs.realpathSync(cur); } catch (_) { realCur = cur; }
  if (!isWithin(base, realCur)) {
    throw denied('safe-fs: symlinked path escapes root');
  }
  return target;
}

async function openRootDir(rootPath) {
  if (typeof rootPath !== 'string' || !path.isAbsolute(rootPath)) {
    throw Object.assign(new Error('openRootDir: absolute path required'), { code: 'EINVAL' });
  }
  // realpath up front so the stored root is canonical (mirrors the native
  // "open the dir, hold the fd" contract). Throws ENOENT if it doesn't exist —
  // same failure the caller already handles.
  const real = await fs.promises.realpath(rootPath);
  const st = await fs.promises.stat(real);
  if (!st.isDirectory()) {
    throw Object.assign(new Error('openRootDir: not a directory: ' + rootPath), { code: 'ENOTDIR' });
  }
  if (rootHandleMode() === 'object') {
    return { __safeRoot: real, close: async () => {} };
  }
  const c = fs.constants;
  let fd;
  try {
    fd = await fdCall(fs.open, real, c.O_RDONLY | c.O_DIRECTORY);
  } catch (e) {
    // A write+search-only root (0733) cannot be opened for reading; O_PATH
    // still pins it and supports fstat, which is all the bundle does with it.
    if (!e || e.code !== 'EACCES') throw e;
    fd = await fdCall(fs.open, real, O_PATH | c.O_DIRECTORY);
  }
  return fd;
}

const PROC_FD = '/proc/self/fd/';

function isWithin(base, p) {
  // A root of "/" (the bundle opens "/" and walks a whole absolute path
  // beneath it) has no trailing separator to add: base + "/" would be "//".
  const prefix = base.endsWith(path.sep) ? base : base + path.sep;
  return p === base || p.startsWith(prefix);
}

function fdCall(fn, ...args) {
  return new Promise((resolve, reject) => {
    fn(...args, (err, val) => (err ? reject(err) : resolve(val)));
  });
}

function closeQuietly(fd) {
  fs.close(fd, () => {});
}

// O_PATH: a directory fd that pins the inode without needing read permission
// on it, so a write+search-only directory (0733, a drop box) still works -- a
// plain O_RDONLY open of it fails EACCES although creating, renaming or
// unlinking a known child there is allowed. Node does not export the
// constant; 010000000 is its value on every Linux architecture Node supports.
const O_PATH = fs.constants.O_PATH !== undefined ? fs.constants.O_PATH : 0o10000000;

// Open a directory and prove, from the fd itself, that it lies beneath base.
// Returns { fd, real }; the caller owns the fd.
async function openDirBeneath(base, dirPath) {
  const c = fs.constants;
  let fd;
  try {
    fd = await fdCall(fs.open, dirPath, O_PATH | c.O_DIRECTORY);
  } catch (e) {
    // A kernel without O_PATH (pre-2.6.39) rejects it as EINVAL; fall back to
    // a read open, which works everywhere except write-only directories.
    if (!e || e.code !== 'EINVAL') throw e;
    fd = await fdCall(fs.open, dirPath, c.O_RDONLY | c.O_DIRECTORY);
  }
  try {
    let real;
    try {
      real = await fs.promises.readlink(PROC_FD + fd);
    } catch (_) {
      throw denied('safe-fs: cannot verify the directory (is /proc mounted?)');
    }
    if (!isWithin(base, real)) throw denied('safe-fs: path escapes root');
    return { fd, real };
  } catch (e) {
    closeQuietly(fd);
    throw e;
  }
}

// Run fn on an anchored path for absPath's final component: its parent is
// pinned by fd and verified, so nothing above the final component can be
// swapped out from under the operation.
// release(result) undoes a result the caller will never see (closes an fd).
async function inPinnedParent(base, absPath, fn, release) {
  const dir = await openDirBeneath(base, path.dirname(absPath));
  try {
    const result = await fn(PROC_FD + dir.fd + '/' + path.basename(absPath), dir);
    // The pinned directory can be renamed out of the root while fn runs (see
    // the header). The op has happened, but its caller must not believe it
    // happened beneath the root.
    try {
      await assertFdBeneath(base, dir.fd);
    } catch (e) {
      if (release) release(result);
      throw e;
    }
    return result;
  } finally {
    closeQuietly(dir.fd);
  }
}

// Prove an open fd (file or directory) is still beneath base, by the kernel's
// own path for it.
async function assertFdBeneath(base, fd) {
  let real;
  try {
    real = await fs.promises.readlink(PROC_FD + fd);
  } catch (_) {
    throw denied('safe-fs: cannot verify the path (is /proc mounted?)');
  }
  if (!isWithin(base, real)) throw denied('safe-fs: path left the root during the operation');
}

// openFd, then refuse the fd unless its file is beneath base. Closing it here
// means nothing the caller writes can reach a file whose directory was moved
// out of the root mid-open.
//
// O_NONBLOCK, then only a regular file or directory is handed back. A FIFO
// planted where the app expects a file would otherwise block open() forever,
// and each such open pins a libuv threadpool thread: four of them wedge every
// fs call in the main process (and its exit). O_NONBLOCK makes that open
// return at once (or fail ENXIO for a writer), and the fstat refuses it; on a
// regular file the flag has no effect.
async function openFdBeneath(base, p, nflags, fmode) {
  const fd = await openFd(p, nflags | fs.constants.O_NONBLOCK, fmode);
  try {
    const st = await fdCall(fs.fstat, fd);
    if (!st.isFile() && !st.isDirectory()) {
      throw denied('safe-fs: not a regular file or directory');
    }
    await assertFdBeneath(base, fd);
  } catch (e) {
    closeQuietly(fd);
    throw e;
  }
  return fd;
}

async function mkdirBeneath(root, segments, opts) {
  const base = rootPathOf(root);
  const target = resolveBeneath(root, segments);
  const o = opts || {};
  if (target === base) return fs.promises.mkdir(base, o);
  const recursive = typeof o === 'object' && o.recursive === true;
  if (!recursive) {
    return inPinnedParent(base, target, (p) => fs.promises.mkdir(p, o));
  }
  // mkdir -p, one pinned level at a time. Returns the first directory created,
  // or undefined if all existed -- fs.mkdir's recursive contract.
  const mode = o.mode;
  const rel = path.relative(base, target).split(path.sep);
  let dir = await openDirBeneath(base, base);
  let first;
  try {
    for (let i = 0; i < rel.length; i++) {
      const seg = rel[i];
      const p = PROC_FD + dir.fd + '/' + seg;
      let existed = false;
      try {
        await fs.promises.mkdir(p, mode === undefined ? {} : { mode });
        if (first === undefined) first = path.join(dir.real, seg);
      } catch (e) {
        if (!e || e.code !== 'EEXIST') throw e;
        existed = true;
      }
      let next;
      try {
        next = await openDirBeneath(base, p);
      } catch (e) {
        // fs.mkdir's contract: a non-directory at the FINAL component is
        // EEXIST (one in the middle stays ENOTDIR).
        if (existed && e && e.code === 'ENOTDIR' && i === rel.length - 1) {
          throw Object.assign(new Error('EEXIST: file already exists, mkdir \'' + target + '\''),
            { code: 'EEXIST', errno: -17, syscall: 'mkdir', path: target });
        }
        throw e;
      }
      closeQuietly(dir.fd);
      dir = next;
    }
  } finally {
    closeQuietly(dir.fd);
  }
  return first;
}

async function unlinkBeneath(root, segments) {
  const base = rootPathOf(root);
  const target = resolveBeneath(root, segments);
  if (target === base) return fs.promises.unlink(base);
  return inPinnedParent(base, target, (p) => fs.promises.unlink(p));
}

async function inheritReplacedMode(base, fromPath, toPath) {
  // The app writes files atomically: temp file next to the target, then rename
  // over it. rename() swaps the inode, so the replacement would carry the temp
  // file's mode and silently drop the permissions the user's file had (a 0664
  // file came back 0600). Copy the target's mode onto the source first, so a
  // file that keeps its place keeps its permissions.
  //
  // Best effort, and every failure falls toward the source keeping its own
  // (app-chosen, normally 0600) mode -- never toward changing something else.
  //
  // The connected folder is writable by the agent, so the source can be
  // swapped between resolveBeneath() and here. A path-based chmod() would
  // follow a swapped-in symlink (final component or any ancestor) and apply
  // the target's mode -- which the agent also controls -- to any file the
  // user owns. So the chmod is done on an fd, and only after proving what
  // that fd is:
  //   - O_NOFOLLOW: a final-component symlink fails with ELOOP;
  //   - fstat: a regular file with exactly one link, so a hard link to some
  //     other name cannot be chmodded through this one;
  //   - /proc/self/fd: the kernel's own path for the opened inode must sit
  //     beneath the root, which catches a swapped ancestor directory.
  // Only the permission bits are copied: setuid/setgid/sticky never transfer
  // onto content a remote peer just wrote.
  let mode;
  try {
    // lstat, and only for a regular file: a symlink must not donate its 0777.
    const st = await fs.promises.lstat(toPath);
    if (!st.isFile()) return;
    mode = st.mode & 0o777;
  } catch (_) {
    return; // No target yet, or its mode is unreadable.
  }
  const c = fs.constants;
  let fd;
  try {
    fd = await fdCall(fs.open, fromPath,
      c.O_RDONLY | c.O_NOFOLLOW | c.O_NONBLOCK | c.O_NOCTTY);
  } catch (_) {
    return;
  }
  try {
    const st = await fdCall(fs.fstat, fd);
    if (!st.isFile() || st.nlink !== 1) return;
    const opened = await fs.promises.readlink(PROC_FD + fd);
    if (!isWithin(base, opened)) return;
    await fdCall(fs.fchmod, fd, mode);
  } catch (_) {
    // /proc unavailable, or the fd vanished: leave the source's mode alone.
  } finally {
    closeQuietly(fd);
  }
}

async function renameBeneath(root, fromSegments, toSegments, fileOnly) {
  const base = rootPathOf(root);
  const from = resolveBeneath(root, fromSegments);
  const to = resolveBeneath(root, toSegments);
  if (from === base || to === base) {
    // Renaming the root itself, or onto it, is never a *Beneath operation, and
    // there is no parent of ours to pin. Refuse it outright: renaming the root
    // INTO one of its own subdirectories is not something the kernel rejects
    // when an ancestor of the destination was just swapped for a symlink --
    // the whole connected folder would move out to wherever the link points.
    throw denied('safe-fs: cannot rename the root itself');
  }
  return inPinnedParent(base, from, (fromP) =>
    inPinnedParent(base, to, async (toP) => {
      if (fileOnly === true) {
        // 19.x: renameBeneath(root, from, to, fileOnly). The bundle maps
        // EFTYPE to "not a file" for a directory source.
        const st = await fs.promises.lstat(fromP);
        if (st.isDirectory()) throw codeErr('EFTYPE', 'not a file', 'rename', from);
      }
      await inheritReplacedMode(base, fromP, toP);
      return fs.promises.rename(fromP, toP);
    }));
}

// Node string open-flags -> numeric, so we can OR in O_NOFOLLOW. Mirrors the
// table in Node's fs docs; anything unrecognized is rejected rather than
// silently opened without the no-follow bit.
const FLAG_MAP = {
  r: fs.constants.O_RDONLY,
  'r+': fs.constants.O_RDWR,
  rs: fs.constants.O_RDONLY | fs.constants.O_SYNC,
  'sr': fs.constants.O_RDONLY | fs.constants.O_SYNC,
  'rs+': fs.constants.O_RDWR | fs.constants.O_SYNC,
  'sr+': fs.constants.O_RDWR | fs.constants.O_SYNC,
  w: fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC,
  wx: fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
  'xw': fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
  'w+': fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_TRUNC,
  'wx+': fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL,
  'xw+': fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL,
  a: fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND,
  ax: fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_EXCL,
  'xa': fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_EXCL,
  as: fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_SYNC,
  'sa': fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_SYNC,
  'a+': fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_APPEND,
  'ax+': fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_EXCL,
  'xa+': fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_EXCL,
  'as+': fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_SYNC,
  'sa+': fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_SYNC,
};

// The bundle believes it is on macOS (the platform is spoofed), so a few
// numeric flags reach us as macOS literals that mean nothing -- or something
// else -- to Linux open(2):
//   0x40000000 O_EXEC + 0x00100000 O_DIRECTORY = O_SEARCH (open a directory
//     for lookup only)  -> Linux O_PATH | O_DIRECTORY.
//   0x20000000 O_NOFOLLOW_ANY (no symlink anywhere in the path) -> dropped;
//     ancestors are pinned and verified beneath the root instead, and the
//     final component still gets O_NOFOLLOW.
// None of these bits is a valid Linux open flag, so translating them cannot
// change the meaning of a genuine Linux flag word. 0x00100000 alone IS a Linux
// bit (__O_SYNC), so it is only rewritten as part of O_SEARCH.
const MAC_O_EXEC = 0x40000000;
const MAC_O_DIRECTORY = 0x00100000;
const MAC_O_NOFOLLOW_ANY = 0x20000000;
function translateMacFlags(n) {
  if (n & MAC_O_EXEC) {
    n = (n & ~(MAC_O_EXEC | MAC_O_DIRECTORY)) | O_PATH | fs.constants.O_DIRECTORY;
  }
  return n & ~MAC_O_NOFOLLOW_ANY;
}

function numericFlags(flags) {
  if (flags == null) return FLAG_MAP.r;
  if (typeof flags === 'number') return translateMacFlags(flags);
  if (typeof flags === 'string' && Object.prototype.hasOwnProperty.call(FLAG_MAP, flags)) {
    return FLAG_MAP[flags];
  }
  throw denied('safe-fs: unsupported open flags: ' + String(flags));
}

function openFd(target, nflags, fmode) {
  // fs.open's callback form yields a raw numeric fd. Deliberately NOT
  // fs.promises.open().fd: that would leave a FileHandle whose finalizer closes
  // the descriptor as soon as it is garbage collected, yanking the fd out from
  // under a caller that still holds the number ("Warning: Closing file
  // descriptor N on garbage collection").
  return new Promise((resolve, reject) => {
    fs.open(target, nflags, fmode, (err, fd) => (err ? reject(err) : resolve(fd)));
  });
}

async function openBeneath(root, segments, flags, mode) {
  // Returns a RAW NUMERIC fd, matching the macOS native module. The caller
  // (Claude Desktop's main bundle) does not use FileHandle methods: it stores
  // this value and passes it to the node:fs *callback* APIs — fs.write, fs.read,
  // fs.fstat, fs.fsync, fs.ftruncate, fs.fchmod — each of which validates fd as
  // an int32. Handing back an fs.promises FileHandle made every one of those
  // throw ERR_INVALID_ARG_TYPE, which broke bridge file transfers (#file-commit).
  // Mode defaults to 0o600 to match the native call's `?? 384`.
  //
  // O_NOFOLLOW on the final component. resolveBeneath's ancestor realpath
  // cannot see through a *dangling* symlink: existsSync() is false for a
  // broken link, so the walk skips past it to the (legitimate) parent and the
  // check passes — then open('w') follows the link and creates the file at its
  // target, outside the root. O_NOFOLLOW closes that atomically: the kernel
  // fails with ELOOP instead of following a final-component symlink.
  const base = rootPathOf(root);
  const target = resolveBeneath(root, segments);
  const nflags = numericFlags(flags) | fs.constants.O_NOFOLLOW;
  const fmode = mode == null ? 0o600 : mode;
  if (target === base) return openFdBeneath(base, base, nflags, fmode);
  try {
    return await inPinnedParent(base, target, (p) => openFdBeneath(base, p, nflags, fmode), closeQuietly);
  } catch (e) {
    if (!e || e.code !== 'ELOOP') throw e;
    // The final component IS a symlink. Native RESOLVE_BENEATH permits links
    // that stay inside the root, so mirror that: resolve it and re-open the
    // realpath (which by definition has no symlink at its final component),
    // anchored the same way. A dangling link cannot be resolved -> denied,
    // which is the escape above.
    let real;
    try {
      real = await fs.promises.realpath(target);
    } catch (_) {
      throw denied('safe-fs: symlinked path escapes root');
    }
    if (real === base || !isWithin(base, real)) {
      throw denied('safe-fs: symlinked path escapes root');
    }
    return inPinnedParent(base, real, (p) => openFdBeneath(base, p, nflags, fmode), closeQuietly);
  }
}

// ---------------------------------------------------------------------------
// 19.x additions. The bundle reads error codes from a "CODE: " message prefix
// (or .code), and treats ELOOP / ENOTDIR / EXDEV as "escapes the root".
// ---------------------------------------------------------------------------

function codeErr(code, msg, syscall, p) {
  return Object.assign(new Error(code + ': ' + msg + (syscall ? ', ' + syscall : '') + (p ? " '" + p + "'" : '')),
    { code, syscall, path: p });
}

// The shape the bundle's stat wrapper (TLe) reads: plain numbers, with each
// time split into whole seconds and nanoseconds.
function statRecord(st) {
  const sec = (ns) => Number(ns / 1000000000n);
  const nsec = (ns) => Number(ns % 1000000000n);
  return {
    dev: Number(st.dev), ino: Number(st.ino), mode: Number(st.mode), nlink: Number(st.nlink),
    uid: Number(st.uid), gid: Number(st.gid), rdev: Number(st.rdev), size: Number(st.size),
    blksize: Number(st.blksize), blocks: Number(st.blocks),
    atimeSec: sec(st.atimeNs), atimeNsec: nsec(st.atimeNs),
    mtimeSec: sec(st.mtimeNs), mtimeNsec: nsec(st.mtimeNs),
    ctimeSec: sec(st.ctimeNs), ctimeNsec: nsec(st.ctimeNs),
    birthtimeSec: sec(st.birthtimeNs), birthtimeNsec: nsec(st.birthtimeNs),
  };
}

// lstat of the final component (never followed), anchored like every other op.
async function lstatBeneath(root, segments) {
  const base = rootPathOf(root);
  const target = resolveBeneath(root, segments, true);
  if (target === base) {
    const dir = await openDirBeneath(base, base);
    try { return statRecord(await fdCall(fs.fstat, dir.fd, { bigint: true })); }
    finally { closeQuietly(dir.fd); }
  }
  return inPinnedParent(base, target, async (p) => statRecord(await fs.promises.lstat(p, { bigint: true })));
}

// stat, following a final-component symlink only while it stays in the root
// (RESOLVE_BENEATH semantics). The target is opened O_PATH and checked by fd,
// so the answer describes a file that is beneath the root.
async function statBeneath(root, segments) {
  const base = rootPathOf(root);
  const target = resolveBeneath(root, segments);
  const real = await fs.promises.realpath(target);
  if (!isWithin(base, real)) throw codeErr('EXDEV', 'path escapes root', 'stat', target);
  const fd = await fdCall(fs.open, real, O_PATH | fs.constants.O_NOFOLLOW);
  try {
    await assertFdBeneath(base, fd);
    return statRecord(await fdCall(fs.fstat, fd, { bigint: true }));
  } finally {
    closeQuietly(fd);
  }
}

// Open the final component itself (O_PATH | O_NOFOLLOW: a symlink is opened
// as the link, never followed) and report whether it is a link. The caller
// fstat()s the fd and closes it.
async function statHandleBeneath(root, segments) {
  const base = rootPathOf(root);
  const target = resolveBeneath(root, segments, true);
  const open = async (p) => {
    const fd = await fdCall(fs.open, p, O_PATH | fs.constants.O_NOFOLLOW);
    try {
      const st = await fdCall(fs.fstat, fd);
      await assertFdBeneath(base, fd);
      return { fd, isSymbolicLink: st.isSymbolicLink() };
    } catch (e) {
      closeQuietly(fd);
      throw e;
    }
  };
  if (target === base) return open(base);
  return inPinnedParent(base, target, (p) => open(p), (r) => r && closeQuietly(r.fd));
}

// List a directory beneath the root through a pinned fd. Names that are not
// valid UTF-8 also carry rawName (the bytes), as the native module does.
// maxEntries caps the result and sets truncated.
async function readdirBeneath(root, segments, maxEntries) {
  const base = rootPathOf(root);
  const segs = Array.isArray(segments) ? segments : [segments];
  const target = segs.length === 0 ? base : resolveBeneath(root, segs);
  const dir = await openDirBeneath(base, target);
  try {
    const dirents = await fs.promises.readdir(PROC_FD + dir.fd, { withFileTypes: true, encoding: 'buffer' });
    await assertFdBeneath(base, dir.fd);
    const cap = typeof maxEntries === 'number' && maxEntries >= 0 ? maxEntries : Infinity;
    const entries = [];
    for (const d of dirents) {
      if (entries.length >= cap) break;
      const raw = d.name;
      const name = raw.toString('utf8');
      const entry = {
        name,
        isFile: d.isFile(),
        isDirectory: d.isDirectory(),
        isSymbolicLink: d.isSymbolicLink(),
      };
      if (!Buffer.from(name, 'utf8').equals(raw)) entry.rawName = raw;
      entries.push(entry);
    }
    return { entries, truncated: dirents.length > entries.length };
  } finally {
    closeQuietly(dir.fd);
  }
}

// The third argument the 19.x bundle passes (a boolean on its recursive-delete
// path) has no observable effect we can infer; it is accepted and ignored.
async function rmdirBeneath(root, segments, _flag) {
  const base = rootPathOf(root);
  const target = resolveBeneath(root, segments);
  if (target === base) throw denied('safe-fs: cannot remove the root itself');
  return inPinnedParent(base, target, (p) => fs.promises.rmdir(p));
}

async function linkBeneath(root, fromSegments, toSegments) {
  const base = rootPathOf(root);
  const from = resolveBeneath(root, fromSegments);
  const to = resolveBeneath(root, toSegments);
  if (from === base || to === base) throw denied('safe-fs: cannot link the root itself');
  // link(2) does not follow a final-component symlink on Linux: it links the
  // link, so nothing outside the root gains a name inside it.
  return inPinnedParent(base, from, (fromP) =>
    inPinnedParent(base, to, (toP) => fs.promises.link(fromP, toP)));
}

// Rename that never replaces an existing destination (RENAME_NOREPLACE).
// Node has no renameat2, so a non-directory moves by link() + unlink(), which
// is atomic about the "free name" part: link fails EEXIST if the name is taken.
// A directory cannot be hard-linked; it is checked then renamed, which leaves a
// small window in which a racing creator's entry could be replaced.
async function renameBeneathOntoFreeName(root, fromSegments, toSegments) {
  const base = rootPathOf(root);
  const from = resolveBeneath(root, fromSegments);
  const to = resolveBeneath(root, toSegments);
  if (from === base || to === base) throw denied('safe-fs: cannot rename the root itself');
  return inPinnedParent(base, from, (fromP) =>
    inPinnedParent(base, to, async (toP) => {
      const st = await fs.promises.lstat(fromP);
      if (!st.isDirectory()) {
        await fs.promises.link(fromP, toP);
        try {
          await fs.promises.unlink(fromP);
        } catch (e) {
          await fs.promises.unlink(toP).catch(() => {});
          throw e;
        }
        return;
      }
      try {
        await fs.promises.lstat(toP);
        throw codeErr('EEXIST', 'file already exists', 'rename', to);
      } catch (e) {
        if (!e || e.code !== 'ENOENT') throw e;
      }
      return fs.promises.rename(fromP, toP);
    }));
}

// Prove that `segments` still names the regular file open on `fd`, with no
// other names. Mirrors the bundle's own fallback (used on Windows): every
// failure is EMLINK with a reason the caller turns into its user-facing text.
async function verifyLeafBeneath(root, segments, fd) {
  const mlink = (why) => Object.assign(new Error('EMLINK: ' + why), { code: 'EMLINK' });
  const handle = await fdCall(fs.fstat, fd, { bigint: true });
  if (!handle.isFile() || handle.nlink === 0n) return;
  if (handle.nlink > 1n) throw mlink('handle-links:' + handle.nlink);
  const stillLinked = async (why) => {
    if ((await fdCall(fs.fstat, fd, { bigint: true })).nlink !== 0n) throw mlink(why);
  };
  let named;
  try {
    named = await statHandleBeneath(root, segments);
  } catch (e) {
    if (e && (e.code === 'ENOENT' || e.code === 'ENOTDIR')) return stillLinked('name-gone');
    throw e;
  }
  let st;
  try {
    st = await fdCall(fs.fstat, named.fd, { bigint: true });
  } finally {
    closeQuietly(named.fd);
  }
  if (named.isSymbolicLink || !st.isFile()) return stillLinked('name-not-regular');
  if (handle.dev !== st.dev || handle.ino !== st.ino) return stillLinked('name-other');
  if (st.nlink !== 1n) return stillLinked(st.nlink === 0n ? 'name-gone' : 'name-links:' + st.nlink);
}

// Remove one entry of a root, recursively. The entry's parent is pinned; the
// walk below it is fs.rm's own (it never follows symlinks, it removes them).
async function removeTreeAt(root, name) {
  const base = rootPathOf(root);
  const target = resolveBeneath(root, [name], true);
  if (target === base) throw denied('safe-fs: cannot remove the root itself');
  return inPinnedParent(base, target, (p) => fs.promises.rm(p, { recursive: true, force: true }));
}

module.exports = {
  resolveBeneath,
  openRootDir,
  mkdirBeneath,
  unlinkBeneath,
  renameBeneath,
  openBeneath,
  lstatBeneath,
  statBeneath,
  statHandleBeneath,
  readdirBeneath,
  rmdirBeneath,
  linkBeneath,
  renameBeneathOntoFreeName,
  verifyLeafBeneath,
  removeTreeAt,
  setRootHandleMode,
};
