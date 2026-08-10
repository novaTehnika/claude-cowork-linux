/**
 * Safe-fs containment provider for Linux (CC-2885).
 *
 * Newer Claude Desktop builds route all sandboxed file access through
 * @ant/claude-native "beneath" methods instead of path-based fs calls, and
 * explicitly refuse to fall back to a path open when the native module is
 * missing. The five methods the app calls (see H$()/openRootDir/openBeneath/…
 * in the bundle):
 *
 *   openRootDir(rootPath)                     -> opaque root handle
 *   openBeneath(handle, segments, flags, mode)-> numeric fd (used with fs.read/
 *                                                write/fstat/close)
 *   mkdirBeneath(handle, segments, mode)      -> void
 *   renameBeneath(handle, fromSegs, toSegs)   -> void
 *   unlinkBeneath(handle, segments)           -> void
 *
 * `segments` is a path pre-split into components (the last is the leaf). The
 * contract is openat2(RESOLVE_BENEATH) semantics: resolve the path relative to
 * the root, never following a symlink out of it.
 *
 * macOS implements this with openat()+O_NOFOLLOW per component. Node has no
 * openat(), but on Linux we get the identical anchoring by opening each child
 * through "/proc/self/fd/<dirfd>/<name>": the kernel resolves <name> relative
 * to the directory <dirfd> refers to, and O_NOFOLLOW on that final component
 * makes any symlink there raise ELOOP instead of escaping. Intermediate dirs
 * are opened the same way, so a symlink planted mid-path is refused too. This
 * is a faithful, contained implementation for this single-user Linux port.
 */

const fs = require('fs');

const C = fs.constants;
const O_RDONLY = C.O_RDONLY;
const O_DIRECTORY = C.O_DIRECTORY || 0;
const O_NOFOLLOW = C.O_NOFOLLOW || 0;
const O_CLOEXEC = C.O_CLOEXEC || 0;
const DEFAULT_FILE_MODE = 0o600; // app passes 384 = 0o600 as its default

function fsErr(code, msg) {
  const e = new Error(`${code}: ${msg}`);
  e.code = code;
  return e;
}

function assertSegment(seg) {
  if (
    typeof seg !== 'string' ||
    seg.length === 0 ||
    seg === '.' ||
    seg === '..' ||
    seg.indexOf('/') !== -1 ||
    seg.indexOf('\0') !== -1
  ) {
    throw fsErr('EINVAL', `unsafe path segment: ${JSON.stringify(seg)}`);
  }
}

function isRootHandle(h) {
  return !!h && typeof h === 'object' && typeof h.rootPath === 'string';
}

function fdPath(fd, name) {
  return `/proc/self/fd/${fd}/${name}`;
}

// Open a child directory relative to an already-open directory fd, refusing to
// traverse a symlink as the final component (openat + O_NOFOLLOW equivalent).
function openChildDir(dirFd, name) {
  assertSegment(name);
  return fs.openSync(fdPath(dirFd, name), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

function openRoot(rootPath) {
  // rootPath is realpath()'d by the caller before openRootDir; open as a dir.
  return fs.openSync(rootPath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
}

// Walk `dirSegments` beneath the root and return the fd of the deepest dir.
// Caller owns (and must close) the returned fd.
function openParentDir(handle, dirSegments) {
  let fd = openRoot(handle.rootPath);
  const opened = [fd];
  try {
    for (const seg of dirSegments) {
      const next = openChildDir(fd, seg);
      opened.push(next);
      fd = next;
    }
    for (const f of opened) {
      if (f !== fd) {
        try { fs.closeSync(f); } catch (_) {}
      }
    }
    return fd;
  } catch (e) {
    for (const f of opened) {
      try { fs.closeSync(f); } catch (_) {}
    }
    throw e;
  }
}

function splitLeaf(segments) {
  if (!Array.isArray(segments) || segments.length === 0) {
    throw fsErr('EINVAL', 'empty path segment list');
  }
  const leaf = segments[segments.length - 1];
  assertSegment(leaf);
  return { dirs: segments.slice(0, -1), leaf };
}

function openRootDir(rootPath) {
  if (typeof rootPath !== 'string' || rootPath.length === 0) {
    throw fsErr('EINVAL', 'root path required');
  }
  // Validate the root is an openable directory now, so failure surfaces here
  // exactly as the native provider's does ("Root is not an accessible directory").
  const fd = openRoot(rootPath);
  fs.closeSync(fd);
  return { rootPath };
}

function openBeneath(handle, segments, flags, mode) {
  if (!isRootHandle(handle)) throw fsErr('EINVAL', 'invalid root handle');
  const { dirs, leaf } = splitLeaf(segments);
  const dirFd = openParentDir(handle, dirs);
  try {
    const f = typeof flags === 'number' ? flags : O_RDONLY;
    const m = typeof mode === 'number' ? mode : DEFAULT_FILE_MODE;
    // O_NOFOLLOW on the leaf: refuse to open/create through an existing symlink.
    return fs.openSync(fdPath(dirFd, leaf), f | O_NOFOLLOW | O_CLOEXEC, m);
  } finally {
    try { fs.closeSync(dirFd); } catch (_) {}
  }
}

function mkdirBeneath(handle, segments, mode) {
  if (!isRootHandle(handle)) throw fsErr('EINVAL', 'invalid root handle');
  const { dirs, leaf } = splitLeaf(segments);
  const dirFd = openParentDir(handle, dirs);
  try {
    fs.mkdirSync(fdPath(dirFd, leaf), { mode: typeof mode === 'number' ? mode : 0o777 });
  } finally {
    try { fs.closeSync(dirFd); } catch (_) {}
  }
}

function unlinkBeneath(handle, segments) {
  if (!isRootHandle(handle)) throw fsErr('EINVAL', 'invalid root handle');
  const { dirs, leaf } = splitLeaf(segments);
  const dirFd = openParentDir(handle, dirs);
  try {
    const p = fdPath(dirFd, leaf); // unlink never dereferences the final symlink
    try {
      fs.unlinkSync(p);
    } catch (e) {
      if (e && e.code === 'EISDIR') fs.rmdirSync(p);
      else throw e;
    }
  } finally {
    try { fs.closeSync(dirFd); } catch (_) {}
  }
}

function renameBeneath(handle, fromSegments, toSegments) {
  if (!isRootHandle(handle)) throw fsErr('EINVAL', 'invalid root handle');
  const from = splitLeaf(fromSegments);
  const to = splitLeaf(toSegments);
  const fromFd = openParentDir(handle, from.dirs);
  let toFd;
  try {
    toFd = openParentDir(handle, to.dirs);
    fs.renameSync(fdPath(fromFd, from.leaf), fdPath(toFd, to.leaf));
  } finally {
    try { fs.closeSync(fromFd); } catch (_) {}
    if (toFd !== undefined) {
      try { fs.closeSync(toFd); } catch (_) {}
    }
  }
}

module.exports = {
  openRootDir,
  openBeneath,
  mkdirBeneath,
  unlinkBeneath,
  renameBeneath,
};
