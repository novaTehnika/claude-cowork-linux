# Cowork environment connect: device linkage and the 1.18286.0 breakage

A case study of why Cowork environments stopped connecting after Claude
Desktop auto-updated its bundled asar, and the four fixes that restored
them. The specifics are 1.18286.0, but the **method** applies to any future
asar bump — each new build can add `@ant/claude-native` methods and rename
minified internals the Linux port patches against.

## Symptom

Claude Desktop auto-updated the bundled asar from **1.6259.1** (the last
tested version) to **1.18286.0**. Cowork environments would not connect. The
eventual, specific UI error was:

> Couldn't link this session to a computer, so attached folders can't be used.

The app otherwise launched and logged in. Everything below was diagnosed from
`~/.local/state/claude-cowork/logs/startup.log` (and `cowork-startup.log` for
the startup self-checks), plus by reading the extracted, minified bundle at
`linux-app-extracted/.vite/build/index.js`.

There was not one bug but **four independent layers**, each hidden behind the
one in front of it. They had to be fixed in order — fixing one only exposed
the next.

## Root cause 1 — device-identity key (`@ant/claude-native`)

**Log signature**

```
[device-registry] own-pubkey probe failed e.hardwareKeyGetOrCreate is not a function
[device-registry] enclave key unavailable — refusing to resolve row-PK
```

(also on the `signCreateSessionBind` path)

**What changed.** 1.18286.0's `DeviceRegistry` identifies each machine to the
org's remote-device registry with an ECDSA **P-256** key. On macOS that key
lives in the Secure Enclave and `@ant/claude-native` exposes two methods:

```
hardwareKeyGetOrCreate(label) -> { isHardwareBacked, publicKeySpki }   // SPKI DER Buffer
hardwareKeySign(label, data)  -> <DER ECDSA signature Buffer>          // over SHA-256(data)
```

The relevant bundle internals (minified names as of 1.18286.0):

- `$tr(accountUuid)` calls `hardwareKeyGetOrCreate("device-registry-"+uuid)`,
  wrapped by `KFn` into `{ getPublicKey(), sign() }`.
- `Nrt(uuid)` probes this machine's own public key (`publicKeySpkiB64`).
- `qtr(org, uuid, opts)` = `resolveRowPk`: fetches
  `/api/organizations/{org}/cowork/remote_devices` and finds the row whose
  `public_key` **equals our SPKI-DER key**, returning its id (the "row-PK").
- `aqA` / `signCreateSessionBind` require that row-PK; `aqA` throws
  `DeviceRegistry: device not registered (no row-PK for this account)` when it
  is undefined — which surfaces as "Couldn't link this session to a computer."
- `qFn` converts the DER signature to raw P1363 (r‖s, 32 bytes each — P-256).

The Linux native stub had neither method, so the probe threw and every
downstream step failed silently.

**Fix.** `stubs/cowork/device_key_store.js` — a genuine, persisted P-256 key
per label (`~/.local/state/claude-cowork/device-keys/*.p8`, PKCS8, `0600`,
atomic write), reporting `isHardwareBacked: false` honestly. It is a real,
stable device identity, just not hardware-isolated. `hardwareKeySign` uses
`crypto.sign('sha256', ...)`, which emits X9.62/DER — matching macOS's
`ecdsaSignatureMessageX962SHA256`, so the app's DER→P1363 conversion and the
server accept it unchanged.

## Root cause 2 — safe-fs containment (CC-2885)

`H$()` (which is just `tc()` = `require("@ant/claude-native")`) is a
capability-based filesystem provider. Newer builds route all sandboxed file
access through it and **explicitly refuse** to fall back to a path-based open
("@ant/claude-native is required for safe-fs containment … refusing to fall
back to a path-based open (CC-2885)"). The five methods:

```
openRootDir(rootPath)                       -> opaque root handle
openBeneath(handle, segments, flags, mode)  -> numeric fd (used with fs.read/write/fstat/close)
mkdirBeneath(handle, segments, mode)        -> void
renameBeneath(handle, fromSegs, toSegs)     -> void
unlinkBeneath(handle, segments)             -> void
```

`segments` is a path pre-split into components; the contract is
`openat2(RESOLVE_BENEATH)` semantics — resolve relative to the root, never
following a symlink out of it (errors surface as `ELOOP`/`ENOTDIR`/`EXDEV`).

**Fix.** `stubs/cowork/safe_fs.js` — Node has no `openat()`, but on Linux the
identical anchoring comes free from opening each child through
`/proc/self/fd/<dirfd>/<name>` with `O_NOFOLLOW`: the kernel resolves `<name>`
relative to the directory `<dirfd>` refers to, and `O_NOFOLLOW` on the final
component makes any symlink there raise `ELOOP`/`ENOTDIR` instead of escaping.
Intermediate directories are walked the same way, `..` and empty segments are
rejected. `openBeneath` returns a real fd, which the app then drives with
ordinary `fs.read`/`fs.write`/`fs.fstat`/`fs.close`.

## Root cause 3 — the IPC origin-guard patch matched nothing

**Log signature**

```
Unable to load preload script: …/mainWindow.js
Incoming "getInitialLocale" call on interface "DesktopIntl" from 'file://…' did not pass origin validation
```

This was the actual "can't connect" cause at the UI level. Each IPC channel's
main-process handler validates the sender's origin; `enable-cowork.py` adds a
`file://` exemption at every guard so the unpacked (`file://`) renderer's
preload can install the contextBridge it needs.

In 1.18286.0 the guard's **sender argument was renamed `i` → `r`**
(`if(!vw(r))throw new Error(\`… did not pass origin validation\`)`). But the
patch's regex hard-coded `\(i\)` in both the match **and** the replacement, so
it matched **0 of 697** sites and the marker `/*cowork-ipc-patched*/` never
appeared. Every `file://` guard stayed active, the `mainWindow` preload aborted
before installing the contextBridge, and the renderer could never reach the
main process.

**Fix.** Generalize the regex to capture the argument name and splice the
exemption against that variable:

```python
# before: r'if\(!(\w+)\(i\)\)(throw new Error\(`[^`]*did not pass origin validation`\))'
# after:
IPC_ORIGIN_GUARD_RE = re.compile(
    r'if\(!(\w+)\((\w+)\)\)(throw new Error\(`[^`]*did not pass origin validation`\))'
)
# replacement: if(!\1(\2)&&!(\2.senderFrame&&\2.senderFrame.url&&\2.senderFrame.url.startsWith("file://")))\3
```

Now patches all 697 sites. (Note: the preload-*side* origin checks in `nue()`
and `mainView.js` are patched separately by `launch.sh` and still matched — it
was only the handler-side guards that broke.)

## Root cause 4 — operational: relogin, and a poisoned session

With the code fixes in place, two account/session-state steps remained:

1. **`session_stale_relogin`.** Presenting a *new* device identity requires a
   fresh login to grant elevated access:
   `authorize returned 403 … "Session is not fresh enough to grant elevated
   access. Sign in again to continue."` Fix: sign out and back in once.

2. **A poisoned session never retries the bind.** A Cowork session that failed
   to link *before* the fix caches that state; the renderer never calls
   `signCreateSessionBind` again for it. `resolveRowPk` was resolving fine
   (confirmed the machine's key matched its device row), yet the bind never
   fired. Fix: **start a new Cowork session** so the renderer issues a fresh
   `signCreateSessionBind`.

## How the connection actually works (map)

- The device bridge WS (`wss://bridge.claudeusercontent.com/devices/…/tank/bridge`)
  authenticates with the **OAuth token**, not the device key. The connect
  frame (`xrr()`) only includes `device_id` when a row-PK is resolved
  (`…A.rowPk!==void 0 && {device_id:A.rowPk}`) — otherwise the connection is
  authenticated but **anonymous**, and stays absent as a device.
- The device key signs three domain-tagged preimages:
  `anthropic.ccr.create_session_bind.v1` (session→device link),
  `anthropic.ccr.stream_connect.v1` (bridge stream), and
  `anthropic.ccr.client_event.v1.<sessionId>`.
- Device-facing tools (`device_list_dir`, `device_bash`, `device_stage_files`,
  …) exist in a session **only once the bridge attaches to it**.
- **Success looks like** `[remote-tools-device] served get_device_info` in
  `startup.log` — the cloud session is calling local device tools and the
  machine is serving them.

## Diagnostic techniques that worked

- **Grep `startup.log`** for `is not a function` (missing native methods),
  `[device-registry]`, and `did not pass origin validation`.
- **Reverse-engineer the minified contract** from
  `linux-app-extracted/.vite/build/index.js`: locate a function by a nearby log
  string or a method name, then read the argument/return shapes.
- **Enumerate every native method the app calls** on `@ant/claude-native`
  (`tc()`/`H$()`/`sW.`) to be sure the stub set is complete.
- **Temporary instrumentation** (removed after diagnosis):
  - `[dr-diag]` lines inside `resolveRowPk` logging the fetch status, the
    server's device list, our SPKI key, and the match result — this is what
    proved row-PK resolution actually succeeded.
  - a device-key sign trace logging each preimage's ASCII **domain tag** — this
    is what proved `create_session_bind.v1` fired on a fresh session.

## Non-causes (ruled out, so future readers don't chase them)

- `fs.realpath.native is not a function` — a benign `fs-extra` warning about a
  monkey-patched `fs`, not a fault.
- `[path-safety] … ENOENT … realpath …/plugin_…/hooks/hooks.json` — probes for
  optional plugin subdirs that simply don't exist.
- Buddy BLE (`BuddyBleTransport`) errors — Bluetooth partner transport, unrelated.
- `attestedMachRequest` — a missing native method, but it is 1Password-style
  **partner pairing**, not device registration.

## Playbook for the next asar bump

When an update breaks Cowork again, work the layers front to back:

1. **Startup self-check** (`cowork-startup.log`): are the platform gates armed?
   If not, re-run `install.sh` (which runs `enable-cowork.py`) and confirm the
   `/*cowork-*patched*/` markers are present in the extracted `index.js`.
2. **Native methods**: grep `startup.log` for `is not a function`. Add any new
   `@ant/claude-native` method to a `stubs/cowork/*.js` module and wire it into
   the native stub. Reverse the contract from the call site.
3. **IPC guards**: `did not pass origin validation` / `Unable to load preload
   script` means the origin-guard patch didn't fully apply — check the guard's
   current shape and generalize the `enable-cowork.py` regex (minified arg names
   drift between builds).
4. **Device linkage**: "Couldn't link this session to a computer" is
   `resolveRowPk` returning undefined. Instrument it to see whether the fetch
   fails, the list is empty, or the key doesn't match; then remember the
   operational steps — relogin for `session_stale_relogin`, and a **new**
   session so the bind actually re-fires.
