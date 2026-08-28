'use strict';

// Regression coverage for createSpaceFolder (issue #144 / PR #145).
//
// asar 1.14271.0 changed the "New Project" IPC contract from
// createSpaceFolder(spaceId, folderName) to (parentPath, folderName), which
// broke project creation entirely ("invalid spaceId"). This verifies the new
// contract AND the Linux-specific hardening: creation is confined to the home
// dir (no /tmp), folderName must be a single segment, collisions dedup, and a
// symlinked ancestor cannot redirect mkdir outside the allowed roots.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { createSpacesStore } = require('../../../stubs/cowork/spaces_store.js');

// The store rejects /tmp on purpose, so the fake home must live OUTSIDE /tmp.
// Root it under the real homedir and point the store's passwd-home override at
// it so requireAllowedPath confines to this temp tree.
function setup(t) {
  const tempRoot = fs.mkdtempSync(path.join(os.homedir(), '.cowork-spaces-test-'));
  t.after(() => {
    fs.rmSync(tempRoot, { recursive: true, force: true });
    delete global.__coworkPasswdHomedir;
  });
  const tempHome = path.join(tempRoot, 'home');
  fs.mkdirSync(tempHome, { recursive: true });
  global.__coworkPasswdHomedir = tempHome;
  const localAgentRoot = path.join(tempHome, '.config', 'Claude', 'local-agent-mode-sessions');
  // discoverSpacesPath() walks <localAgentRoot>/<account>/<org>/spaces.json —
  // needs at least one account/org dir to exist for writeSpaces() to resolve
  // a path, which createSpace/updateSpace/etc. (but not createSpaceFolder,
  // which never touches spaces.json) depend on.
  fs.mkdirSync(path.join(localAgentRoot, 'acct', 'org'), { recursive: true });
  const store = createSpacesStore({
    localAgentRoot,
    isPathAllowed: () => true, // defer to the store's own home/realpath checks
    trace: () => {},
  });
  return { tempRoot, tempHome, store };
}

test('createSpaceFolder creates <parentPath>/<name> and returns the path', (t) => {
  const { tempHome, store } = setup(t);
  const parent = path.join(tempHome, 'Projects');
  fs.mkdirSync(parent, { recursive: true });

  const created = store.createSpaceFolder(null, parent, 'My Project');
  assert.equal(created, path.join(parent, 'My Project'));
  assert.ok(fs.existsSync(created) && fs.statSync(created).isDirectory());
});

test('createSpaceFolder dedups on collision (name, name (1), name (2))', (t) => {
  const { tempHome, store } = setup(t);
  const parent = path.join(tempHome, 'Projects');
  fs.mkdirSync(parent, { recursive: true });

  const a = store.createSpaceFolder(null, parent, 'Proj');
  const b = store.createSpaceFolder(null, parent, 'Proj');
  const c = store.createSpaceFolder(null, parent, 'Proj');
  assert.equal(a, path.join(parent, 'Proj'));
  assert.equal(b, path.join(parent, 'Proj (1)'));
  assert.equal(c, path.join(parent, 'Proj (2)'));
});

test('createSpaceFolder creates a not-yet-existing parent tree under home', (t) => {
  // Guards against the hardening over-rejecting: the nearest existing ancestor
  // (home) is real, so a brand-new Projects tree must still be created.
  const { tempHome, store } = setup(t);
  const parent = path.join(tempHome, 'brand', 'new', 'tree');
  const created = store.createSpaceFolder(null, parent, 'First');
  assert.equal(created, path.join(parent, 'First'));
  assert.ok(fs.existsSync(created));
});

test('createSpaceFolder rejects a parentPath in /tmp', (t) => {
  const { store } = setup(t);
  const tmpParent = fs.mkdtempSync(path.join(os.tmpdir(), 'spaces-reject-'));
  t.after(() => fs.rmSync(tmpParent, { recursive: true, force: true }));
  assert.equal(store.createSpaceFolder(null, tmpParent, 'x'), null);
  assert.ok(!fs.existsSync(path.join(tmpParent, 'x')));
});

test('createSpaceFolder rejects a parentPath outside home (/etc)', (t) => {
  const { store } = setup(t);
  assert.equal(store.createSpaceFolder(null, '/etc', 'x'), null);
});

test('createSpaceFolder rejects folderName with separators / traversal / null byte', (t) => {
  const { tempHome, store } = setup(t);
  const parent = path.join(tempHome, 'Projects');
  fs.mkdirSync(parent, { recursive: true });
  for (const bad of ['../escape', 'a/b', '..', '.', 'has\0null', '']) {
    assert.equal(store.createSpaceFolder(null, parent, bad), null, 'should reject name: ' + JSON.stringify(bad));
  }
});

test('createSpaceFolder rejects a parentPath that escapes home via ..', (t) => {
  const { tempHome, store } = setup(t);
  // Lexically under home but ".."-escaping to the real home root.
  const escaping = path.join(tempHome, '..', '..', '..', 'etc');
  assert.equal(store.createSpaceFolder(null, escaping, 'x'), null);
});

test('createSpaceFolder rejects a relative parentPath', (t) => {
  const { store } = setup(t);
  assert.equal(store.createSpaceFolder(null, 'relative/dir', 'x'), null);
});

test('createSpaceFolder rejects a symlinked ancestor that escapes home (no mkdir at target)', (t) => {
  // The core hardening over PR #145's lexical-only check: parentPath is
  // lexically under home, but an ancestor symlink resolves outside it.
  const { tempHome, store } = setup(t);
  // Writable escape target outside home so that WITHOUT the realpath defense
  // the recursive mkdir would succeed there — making this test fail loudly if
  // the symlink defense regresses.
  const escapeTarget = fs.mkdtempSync(path.join(os.tmpdir(), 'spaces-escape-'));
  t.after(() => fs.rmSync(escapeTarget, { recursive: true, force: true }));
  const evil = path.join(tempHome, 'evil'); // ~/evil -> /tmp/spaces-escape-XXXX
  fs.symlinkSync(escapeTarget, evil);

  const result = store.createSpaceFolder(null, evil, 'pwned');
  assert.equal(result, null, 'symlinked-ancestor escape must be rejected');
  assert.ok(!fs.existsSync(path.join(escapeTarget, 'pwned')), 'nothing may be created at the escape target');
});

// Regression coverage: onSpaceEvent was a no-op stub, so the renderer's
// project list — which refreshes on the 'space_event' push channel instead
// of polling — never learned about a newly created/updated/deleted space
// until the next full app restart. These verify the store actually emits.

test('createSpace/updateSpace/deleteSpace emit space_event with the right type', (t) => {
  const { store } = setup(t);
  const events = [];
  store.on('space_event', (e) => events.push(e));

  const created = store.createSpace(null, { name: 'Demo' });
  assert.equal(events.length, 1);
  assert.equal(events[0].type, 'created');
  assert.equal(events[0].space.id, created.id);

  const updated = store.updateSpace(null, created.id, { name: 'Renamed' });
  assert.equal(events.length, 2);
  assert.equal(events[1].type, 'updated');
  assert.equal(events[1].space.name, 'Renamed');

  store.deleteSpace(null, created.id);
  assert.equal(events.length, 3);
  assert.equal(events[2].type, 'deleted');
  assert.equal(events[2].space.id, updated.id);
});

test('addFolderToSpace emits space_event("updated") on success, nothing on rejection', (t) => {
  const { tempHome, store } = setup(t);
  const events = [];
  store.on('space_event', (e) => events.push(e));

  const space = store.createSpace(null, { name: 'Demo' });
  events.length = 0;

  fs.mkdirSync(path.join(tempHome, 'Projects'), { recursive: true });
  const folder = store.addFolderToSpace(null, space.id, path.join(tempHome, 'Projects'));
  assert.ok(folder, 'addFolderToSpace should succeed for a folder under home');
  assert.equal(events.length, 1);
  assert.equal(events[0].type, 'updated');

  events.length = 0;
  const rejected = store.addFolderToSpace(null, space.id, '/etc');
  assert.equal(rejected, null, 'folder outside allowed roots must be rejected');
  assert.equal(events.length, 0, 'a rejected addFolderToSpace must not emit an event');
});

test('off() stops further space_event delivery', (t) => {
  const { store } = setup(t);
  const events = [];
  const listener = (e) => events.push(e);
  store.on('space_event', listener);
  store.createSpace(null, { name: 'A' });
  assert.equal(events.length, 1);
  store.off('space_event', listener);
  store.createSpace(null, { name: 'B' });
  assert.equal(events.length, 1, 'no more events should arrive after off()');
});

// Regression coverage: addFolderToSpace previously only accepted paths under
// $HOME, so a folder on a separate mounted drive (e.g. an rclone Google Drive
// mount) silently failed to attach — the space was created but ended up with
// no folders, and nothing surfaced the rejection to the user.

test('addFolderToSpace accepts a path under an opted-in extraAllowedRoots entry', (t) => {
  const tempRoot = fs.mkdtempSync(path.join(os.homedir(), '.cowork-spaces-test-'));
  t.after(() => {
    fs.rmSync(tempRoot, { recursive: true, force: true });
    delete global.__coworkPasswdHomedir;
  });
  const tempHome = path.join(tempRoot, 'home');
  fs.mkdirSync(tempHome, { recursive: true });
  global.__coworkPasswdHomedir = tempHome;
  const localAgentRoot = path.join(tempHome, '.config', 'Claude', 'local-agent-mode-sessions');
  fs.mkdirSync(path.join(localAgentRoot, 'acct', 'org'), { recursive: true });

  // Simulates a second mounted disk: a real directory that is a sibling of
  // home, not nested under it, and not under /tmp.
  const extraRoot = path.join(tempRoot, 'mnt-extra');
  fs.mkdirSync(extraRoot, { recursive: true });
  const projectDir = path.join(extraRoot, 'GoogleDrive', 'Project');
  fs.mkdirSync(projectDir, { recursive: true });

  const storeWithoutExtraRoot = createSpacesStore({
    localAgentRoot,
    isPathAllowed: () => true,
    trace: () => {},
  });
  const space1 = storeWithoutExtraRoot.createSpace(null, { name: 'No extra root' });
  assert.equal(
    storeWithoutExtraRoot.addFolderToSpace(null, space1.id, projectDir), null,
    'without extraAllowedRoots, a path outside home must still be rejected'
  );

  const storeWithExtraRoot = createSpacesStore({
    localAgentRoot,
    isPathAllowed: () => true,
    extraAllowedRoots: [fs.realpathSync(extraRoot)],
    trace: () => {},
  });
  const space2 = storeWithExtraRoot.createSpace(null, { name: 'With extra root' });
  const result = storeWithExtraRoot.addFolderToSpace(null, space2.id, projectDir);
  assert.ok(result, 'with extraAllowedRoots, a path under that root must be accepted');
  assert.ok(result.folders.some(f => f.path === fs.realpathSync(projectDir)));
});
