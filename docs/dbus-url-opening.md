# Limited D-Bus access for opening URLs

Status: implemented  
Related TODO item: "Expose limited DBus access to allow applications to open URLs."

## Summary

Add an opt-in, per-Litterbox D-Bus proxy that lets applications inside a
container call the host's XDG Desktop Portal `OpenURI` interface. The container
gets a private session bus socket with exactly one service: a filtered bridge
to `org.freedesktop.portal.OpenURI::OpenURI`. No other session-bus services or
methods are reachable.

The implementation lives in the host daemon, not in the container. It consists
of:

1. A private `dbus-daemon` per Litterbox, listening only on a host Unix socket
   that is bind-mounted into the container as `$XDG_RUNTIME_DIR/bus`.
2. A small in-process bridge, implemented in Rust using `zbus`, that owns
   `org.freedesktop.portal.Desktop` on that private bus and forwards only
   sanitized `OpenURI` calls to the real host portal.
3. Container creation support that sets `DBUS_SESSION_BUS_ADDRESS` and mounts
   the socket only when the feature is enabled in the Litterbox settings. The
   host implementation is gated behind the default-on `dbus-url-opening` Cargo
   feature and is also disabled at runtime on hosts without a graphical
   display. Headless builds (`--no-default-features`) therefore omit it
   entirely and headless hosts are not prompted for it.

This deliberately does not forward a general D-Bus connection. See
[Why not `dbus-proxy`](#why-not-dbus-proxy) for the evaluation of the
Pelagicore tool suggested in the TODO.

## Goals

- Let unmodified applications that use the XDG Desktop Portal open `http` and
  `https` URLs in the host's default browser.
- Keep the host session bus inaccessible from the container except through the
  narrow `OpenURI` API.
- Preserve normal D-Bus client expectations (`Hello`, unique names, match
  rules, method calls, signals and the `org.freedesktop.portal.Request`
  pattern), so common toolkits and portal client libraries work without
  special-casing Litterbox.
- Fail closed and never prevent the container, SSH agent, or other features
  from working when the host portal/bus is unavailable.
- Fit the existing per-Litterbox daemon lifecycle, settings fingerprinting,
  runtime socket conventions and headless build.

## Non-goals

- Opening local files (`OpenFile`, `OpenDirectory`, `file://` URIs),
  launching arbitrary applications, or exposing any other portal
  (`FileChooser`, `ScreenCast`, `Secret`, `Notification`, ...).
- Exposing the host D-Bus system bus.
- Forwarding `mailto:`, custom schemes, or arbitrary URI schemes in the first
  version. The allowlist is `http` and `https` only.
- Per-request interactive confirmation. The existing SSH confirmation dialog
  is SSH-specific; URL opening is closer to the already-granted Wayland/input
  surface. URL opens should be logged on the host for auditability. An optional
  URL confirmation hook can be added later if there is demand.
- Replacing `xdg-open` in container images. Some applications and `xdg-open`
  implementations launch desktop files directly instead of using the portal;
  a portal-based `xdg-open` shim can be a separate follow-up (see
  [Client compatibility](#client-compatibility)).

## Security model

Enabling this setting allows any process inside the Litterbox to ask the host
to open a link in the default browser. It does **not** give the container read
access to the host session bus. Its security boundary is therefore:

- **Allowed:** `OpenURI(uri)` for a bounded-length, well-formed `http`/`https`
  URI; receiving the portal `Response` signal; closing that one request;
  querying the local OpenURI version and scheme support.
- **Not allowed:** any other destination, bus name, interface, path or method;
  any other portal; file descriptors over D-Bus; generic signal eavesdropping;
  service activation; owning names on the host bus; invoking methods on the
  host `org.freedesktop.DBus` driver.

Accepted residual risks, which should be documented in the README's isolation
limitations:

- A compromised process can open phishing or unwanted URLs, or many browser
  tabs. This is the same class of nuisance as the existing Wayland/clipboard
  access and is intentionally not prompted per request.
- The host browser and host portal run outside the sandbox and are trusted by
  definition.
- The URL is visible in host daemon logs. Do not enable this feature if URLs
  opened from the container contain secrets.

## Why not `dbus-proxy`

Pelagicore's [`dbus-proxy`](https://github.com/Pelagicore/dbus-proxy) was
evaluated and is not recommended as the implementation:

- It is an external C binary depending on the deprecated `dbus-glib` and
  `jansson`, under LGPL-2.1, and is not commonly packaged or maintained. This
  conflicts with Litterbox's mostly-static binary and small host dependency
  goals.
- Its proxy model uses one shared upstream bus connection for local clients
  and answers every client's `Hello` with that connection's unique name.
  Portal request handles embed the caller's unique name, so concurrent clients
  and `Request` signal routing are not properly isolated.
- Its rules only filter interface/path/member strings. They cannot validate URI
  schemes or rewrite/sanitize the `a{sv}` options vardict, nor translate
  caller-specific portal Request paths. Forwarding the unfiltered `OpenURI`
  argument surface is broader than intended.
- We would still have to supervise another process and generate its JSON
  config.

A private `dbus-daemon` plus a typed `zbus` bridge gives us correct bus
semantics (unique names, match rules, fd isolation, request routing) and
payload-level filtering for much less security surface. `zbus` is already
present in `litterbox/Cargo.lock` transitively through the GUI feature's
accessibility stack, so it adds no new lockfile dependency family; it should be
added as a direct dependency with the `tokio` feature and without default
features. If `dbus-daemon` is missing on the host, the feature fails closed and
logs a warning; it is only required when this setting is enabled.

## Architecture

```
  +--------------------------- Litterbox container ---------------------------+
  |  app / gio / Electron / flatpak-xdg-utils                                 |
  |        connects to DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/UID/bus   |
  +------------------------------------+--------------------------------------+
                                       | bind-mounted Unix socket
  +------------------------------------v--------------------------------------+
  | host: private dbus-daemon (per Litterbox, started by litterbox daemon)   |
  |   - only service: org.freedesktop.portal.Desktop (owned by the bridge)    |
  |   - no service dirs / activation / listening addresses beyond this socket |
  +------------------------------------+--------------------------------------+
                                       | zbus peer connection
  +------------------------------------v--------------------------------------+
  | host: OpenURI bridge (in litterbox daemon)                                |
  |   - validates + sanitizes OpenURI(uri, options)                           |
  |   - maps local Request objects <-> host Request handles                   |
  +------------------------------------+--------------------------------------+
                                       | normal zbus client connection
  +------------------------------------v--------------------------------------+
  | host session bus: org.freedesktop.portal.Desktop / OpenURI                |
  +--------------------------------------------------------------------------+
```

The container never receives the host bus address. The bridge's connection to
the host session bus is a normal unprivileged user connection, just like any
other host application.

### User-facing setting

Add a new boolean to `LitterboxSettings` in `litterbox/src/settings.rs`:

```rust
#[serde(default)]
pub expose_dbus_open_uri: bool,
```

- Default `false` for deserializing old settings files (backward compatible).
- Included in `LitterboxSettings::fingerprint()` (unlike `confirm_command`), so
  changing it recreates a stopped container as usual.
- `LitterboxSettings::dbus_url_opening_enabled()` requires the setting to be
  true, the `dbus-url-opening` feature to be compiled in, and the host to have
  a graphical display (`WAYLAND_DISPLAY` or `DISPLAY`). On headless hosts/builds
  no socket, env var or proxy process is created and a warning is logged if an
  old/manual settings file enables it.
- The `dbus-url-opening` feature is enabled by default alongside `gui`, while
  `--no-default-features` (the headless build) removes both `gui` and `zbus`.
- Prompt during `litterbox build` (only when the feature and host display/session
  bus are available):
  "Do you want to allow applications inside this Litterbox to open URLs on
  the host?" with help text explaining the filtered portal and that default is
  off on non-graphical hosts / when no host session bus is detected.
- The prompt may default to the existing value when reconfiguring, and to
  `true` for a new graphical host only when a host session bus/portal looks
  available; otherwise `false`. Detection is advisory only; runtime always
  fails closed.

### Host paths and container environment

Add to `litterbox/src/files.rs`:

- `dbus_sock_path(lbx_name)` →
  `$XDG_RUNTIME_DIR/litterbox/dbus/{lbx_name}.sock`
- `dbus_config_path(lbx_name)` or an ephemeral private config under the same
  `0700` runtime directory.
- `ensure_dbus_sock_placeholder(lbx_name)` analogous to
  `ensure_ssh_sock_placeholder`, called by `create_container` before Podman
  needs a bind-mount source to exist.

When and only when `settings.expose_dbus_open_uri` is true,
`podman::create_container` must add:

```text
--env DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus
--volume {XDG_RUNTIME_DIR}/litterbox/dbus/{name}.sock:/run/user/{uid}/bus
```

No environment variable or mount is added when disabled. The mount target is
the same `rt_dir` already computed for SSH/Wayland. Since the daemon is started
and made ready before `podman start`, the real socket inode is bound rather
than the placeholder file (matching the existing SSH agent flow).

No `lbx-init`/Landlock change is required: `/run/user/UID/bus` is already under
`/run`, which the current sandbox allows. This only exposes the socket, and the
socket only reaches the private bus and the bridge.

### Private bus

The litterbox daemon spawns one `dbus-daemon` per Litterbox when the setting is
enabled, with:

- `--nofork --nopidfile --print-address` or equivalent and a generated
  config file.
- `<type>session</type>`, a single `<listen>unix:path=<dbus_sock_path></listen>`,
  `<auth>EXTERNAL</auth>`, no service directories, no activation.
- A restrictive message-size limit (e.g. 256 KiB) and a default policy that
  allows clients to talk on the private bus and lets the bridge own
  `org.freedesktop.portal.Desktop`. Set the child `umask` to `0077` so the
  socket is not accessible to other host users; the parent runtime directory is
  already private. No other host process is given this socket.

The daemon waits until the private bus socket is connectable and the bridge has
successfully acquired `org.freedesktop.portal.Desktop` before signalling
readiness to `litterbox enter`. If either step fails (for example
`dbus-daemon` is missing or the host session bus is unavailable), the daemon
logs a warning and continues without the DBus mount working; `litterbox enter`
should print a warning analogous to the headless SSH warning, and the socket
should fail closed rather than falling back to the host bus.

### Bridge API and filtering

The bridge owns the well-known name `org.freedesktop.portal.Desktop` on the
private bus and implements only:

| Interface / path | Member | Behaviour |
| --- | --- | --- |
| `/org/freedesktop/portal/desktop`, `org.freedesktop.portal.OpenURI` | `OpenURI(s parent_window, s uri, a{sv} options) -> o handle` | Validate and forward to the host portal. |
| same | property `version: u` | Return `5` (the methods below are implemented). |
| same | `SchemeSupported(s scheme, a{sv}) -> b` | Answer locally: `true` iff scheme is `http` or `https`. |
| `/org/freedesktop/portal/desktop/request/<sender>/<token>`, `org.freedesktop.portal.Request` | `Close()` | Forward `Close()` to the matching host Request object. |
| same | signal `Response(u response, a{sv} results)` | Relay the host portal's Response signal. |
| standard introspection/properties | `Introspect`, `Get`, `GetAll` | Let `zbus` serve metadata for the above interfaces. |

`org.freedesktop.DBus` itself is provided by the private `dbus-daemon`, so
standard client setup (`Hello`, `AddMatch`, name queries, etc.) works normally
on the private bus without bridging those calls to the host.

#### OpenURI validation

Before forwarding, the bridge must:

- Require the call's destination to be `org.freedesktop.portal.Desktop`, path
  `/org/freedesktop/portal/desktop`, interface `org.freedesktop.portal.OpenURI`
  and member `OpenURI`. Do not implement generic message forwarding; zbus's
  typed service registration naturally enforces this.
- Parse the URI and allow only schemes `http` and `https` (case-insensitive
  scheme match, no `file:`, `mailto:`, custom schemes, or data URIs). Require
  a non-empty host and reject control characters. Cap URI length (e.g. 8192
  bytes). Invalid URIs return `org.freedesktop.DBus.Error.InvalidArgs`.
- Ignore `parent_window` (pass an empty string to the host portal) because
  container window identifiers are not meaningful to the host portal backend.
- Sanitize `options` by whitelisting only:
  - `handle_token` (`s`): used to construct the local Request path; must be a
    valid, modest-length D-Bus path element (`[A-Za-z0-9_]+`), otherwise
    generate a random token.
  - `ask` (`b`): pass through. All other keys (`activation_token`,
    `writable`, unknown keys) are dropped.
- Rebuild the forwarded `a{sv}` options from the sanitized values rather than
  forwarding arbitrary variant types. The host portal call uses a generated
  `handle_token` owned by the bridge.

The implementation should have pure, unit-testable functions for URI
validation, option sanitization and path generation.

#### Request handle mapping and lifecycle

The standard modern portal pattern has clients subscribe to
`/org/freedesktop/portal/desktop/request/<SENDER>/<TOKEN>` before calling
`OpenURI`, where `SENDER` is the caller's unique bus name with `:` and `.`
translated as documented by the portal spec and `TOKEN` is its `handle_token`.
The bridge must preserve this so real clients work:

1. Read the caller's unique name from the incoming message header and compute
   the local Request path from it plus the validated/generated token.
2. Generate a private host-side token and predict/subscribe to the host Request
   path on the host session bus using the bridge connection's unique name
   before calling the host portal (and verify the returned handle, falling back
   to subscribing to the returned path if a portal implementation does not use
   the predicted form).
3. Register the local Request object at the computed path, call the host
   `OpenURI` with sanitized arguments, and return the local handle path. Buffer
   any early host `Response` until the `OpenURI` reply has been sent, avoiding
   the subscribe-after-return race for clients that omit `handle_token`.
4. When the host emits `Response`, emit it on the local Request object and
   clean up both mappings. Forward local `Close()` to the host Request path and
   clean up. Also clean up when the caller disconnects from the private bus
   (watch name owner changes or validate sender before emitting) and enforce a
   generous upper bound/TTL so leaked requests cannot grow memory forever.
5. If the host call fails synchronously, return a D-Bus error and remove the
   local object. If it fails after the local handle was returned, emit
   `Response(2, {})` (other failure) and clean up.

Use an async map keyed by local path and host path, protected appropriately
for concurrent requests. All bridge work runs on the daemon's existing Tokio
runtime.

### Daemon lifecycle integration

`litterbox/src/daemon.rs` is the only process that owns the proxy:

- Load `LitterboxSettings` as it does today. If `expose_dbus_open_uri` is true,
  start the private bus and bridge in `run_inner` before `notify_ready`.
- Keep a `DbusProxy` handle (child process + zbus task/connection) alongside
  `AgentServer`; shut it down on daemon exit: stop accepting, terminate the
  `dbus-daemon` child, await/reap it, and remove the socket/config.
- A `DbusSockFile` Drop guard should mirror `SshSockFile`:
  remove a stale socket before binding and remove it on drop.
- Do not start any proxy process when the setting is false.
- Never let a proxy failure abort daemon startup/SSH agent availability; report
  it through logs and (optionally) the readiness message so `enter` can warn.

The daemon is already per-Litterbox, so one private bus and bridge serve all
terminal sessions and applications attached to that Litterbox. This is
consistent with the shared SSH agent and the container's single trust domain.

## Failure and edge cases

- **Headless build (`--no-default-features`):** the `dbus-url-opening` feature
  (and its `zbus` dependency) is not compiled in; settings are ignored and no
  proxy/socket is created.
- **Headless host (`WAYLAND_DISPLAY` and `DISPLAY` unset):** URL opening is not
  prompted, is not mounted into new containers, and an enabled setting is
  ignored with a warning.
- **No host session bus / no `xdg-desktop-portal` at runtime:** bridge starts
  on the private bus (or reports unavailable), calls return a D-Bus error or
  `Response(2, {})`; SSH and the shell are unaffected.
- **Host portal lacks OpenURI backend:** host portal returns its normal error
  or cancels the request; propagate it without crashing.
- **Host bus restarts:** existing connections may fail; return errors until the
  bridge can reconnect on a later request (or fail closed until daemon
  restart). Do not silently connect to a different address.
- **Malformed/oversized D-Bus messages:** rejected by the private `dbus-daemon`
  limits and typed zbus deserialization.
- **Container starts/restarts:** socket is mounted from host runtime path; if
  the daemon was stopped while the container was running, the same stale-inode
  caveat as the SSH socket applies and is reported the same way.
- **Multiple concurrent apps/requests:** independent private-bus unique names
  and per-request local paths prevent token collisions and cross-client signal
  leakage.
- **Container cannot request arbitrary service names on host:** there is no
  host bus connection exposed; private-bus peers cannot reach host services.

## Client compatibility

Clients that already use the XDG portal (`org.freedesktop.portal.OpenURI`) —
including GTK/GIO portal code paths, Electron/Chromium portal integrations and
`flatpak-xdg-utils`' portal-based `xdg-open` — should work once
`DBUS_SESSION_BUS_ADDRESS` points at the proxy bus.

Stock `xdg-open` from `xdg-utils` may bypass D-Bus and try to launch a browser
binary directly inside the container, which is outside the scope of this
feature. Document this, and consider a follow-up helper/container shim (e.g.
shipping or recommending the small portal-based `xdg-open` from
`flatpak-xdg-utils`, or a tiny Litterbox `xdg-open` wrapper that calls the
portal) rather than broadening the D-Bus allowlist.

## Implementation plan

All steps below are implemented; the list remains as a map of the changes.

1. **Settings and tests** (`litterbox/src/settings.rs`)
   - Add `expose_dbus_open_uri` with serde default and fingerprint coverage.
   - Add build prompt/help text and tests for legacy RON defaults and
     fingerprint changes.
2. **Host proxy module** (`litterbox/src/dbus_proxy.rs`)
   - Add `zbus` (no default features, `tokio` feature) and implement private
     `dbus-daemon` spawn/supervision, socket/Bus guard, host-bus bridge,
     OpenURI/SchemeSupported/Request interfaces, validation/sanitization, and
     request mapping/cleanup.
   - Keep pure validation/mapping helpers unit-tested; test private bus + stub
     portal end-to-end where `dbus-daemon` is available.
3. **Files and Podman wiring** (`files.rs`, `podman.rs`)
   - Add runtime socket/config path helpers and placeholder creation.
   - Conditionally add `DBUS_SESSION_BUS_ADDRESS` and the socket volume in
     `create_container`; extend podman argument tests.
4. **Daemon lifecycle** (`daemon.rs`)
   - Start bridge before daemon readiness and shut down cleanly with the
     daemon; fail closed with warnings if proxy startup fails.
   - Ensure `enter` warns when the option is enabled but the host proxy is
     unavailable.
5. **Docs**
   - Document the setting, security/usability caveat and client compatibility
     in README; add the new socket/service to `ARCHITECTURE.md`; update the
     TODO checkbox when implemented.

## Testing and acceptance criteria

Automated tests:

- Settings RON defaults (`false`), fingerprint change when toggled, serialization.
- Podman args include env + volume only when enabled; omitted when disabled.
- URI validator accepts `http`/`https` case-insensitively and rejects `file:`,
  `mailto:`, custom schemes, missing host, control chars, and oversized input.
- Option sanitizer whitelists `handle_token`/`ask`, validates tokens, drops all
  other keys, and path mapping matches the portal handle convention.
- Bridge integration with a temporary private `dbus-daemon` and a stub host
  portal: OpenURI forwarding, Response relay, Close, host errors, concurrent
  callers, invalid calls.
- Daemon start/stop leaves no `dbus-daemon` child or stale socket; disabled
  setting starts no proxy process.
- Headless (`--no-default-features`) and default GUI builds both compile.

Manual/acceptance checks on a Wayland desktop host:

- With the setting enabled, a client inside the container sees only the
  private bus; `OpenURI` for an `https` URL opens the host browser and delivers
  `Response(0, ...)`; `Close()` works.
- `file://`, other schemes, other destinations/interfaces/methods and host
  services such as notification/secret services are unreachable.
- With the setting disabled, no `DBUS_SESSION_BUS_ADDRESS` or socket mount is
  present and no proxy process runs.
- With `dbus-daemon` hidden or no host portal running, container entry and SSH
  still work and URL opens fail cleanly with a logged warning.
- Multiple simultaneous apps/requests do not interfere, and exiting all
  sessions stops the daemon and its private bus without orphans.
