# Architecture

## Core Components

### lbx-init (Container Entrypoint)

A minimal, statically-linked binary designed to run inside Litterbox containers. It handles two commands:

- **entrypoint**: Initializes the user's home directory and launches the login shell inside the container. Handles privilege dropping and wait behaviour for background processes.
- **wait**: Blocks until the session lock file is empty (all terminals closed) and all non-`xwayland-satellite` background processes have exited, then asks any remaining process (such as `xwayland-satellite`) to exit with `SIGTERM`, force-kills it with `SIGKILL` after a grace period, and exits. Handles `SIGTERM`/`SIGINT`/`SIGHUP` so `podman stop` terminates remaining processes and exits promptly. Also starts `xwayland-satellite` as a background daemon if it is installed and `WAYLAND_DISPLAY` is set.

**Key characteristics:**

- Independent of the main `litterbox` binary
- Statically linked and always built for Linux
- Supports cross-compilation (useful on non-Linux hosts)
- Mounted at `/lbx-init` in the container

### The Daemon

A long-running daemon process manages each Litterbox. It is started automatically when entering a Litterbox and persists until the container is stopped.

**Responsibilities:**

- Manages the SSH agent server for key access
- Optionally runs a private `dbus-daemon` and filtered OpenURI bridge for URL opening
- Monitors active sessions via lockfiles
- Automatically stops the container when all sessions close

**Lockfiles** in `$XDG_RUNTIME_DIR/litterbox/`:

- `daemon-{LBX_NAME}.lock` - Contains the daemon's PID. Prevents multiple daemons from running simultaneously.
- `session-{LBX_NAME}.lock` - Contains PIDs of all active terminal sessions. The daemon periodically cleans stale PIDs and stops the container when this file becomes empty.

### SSH Key Architecture

Litterbox implements a custom SSH agent to control key access.

**Components:**

1. **Key Storage** - Keys are stored in `$XDG_DATA_HOME/litterbox/keys.ron`, encrypted with a user-provided password.

2. **SSH Agent Server** - A custom agent implementation built on russh that:
   - Runs inside the daemon as an async task
   - Listens on a Unix socket mounted into the container
   - Decrypts keys only when needed and registers them with the agent

3. **Confirmation System** - Before any key operation (sign, list, add, remove), the agent resolves a `Confirmer` using the following precedence:
   1. **External confirmation hook** (`LITTERBOX_CONFIRM_COMMAND` env var, or `confirm_command` in `$XDG_CONFIG_HOME/litterbox/definitions/{LBX_NAME}.ron`): Parsed with `shlex::split` (no shell invocation) and executed with `LITTERBOX_NAME`, `LITTERBOX_REQUEST`, `LITTERBOX_KEY_NAME` (when known), `LITTERBOX_EXTENDED_APPROVALS` (`"1"` or `"0"`), and `LITTERBOX_RESPONSE_FIFO` (a per-request `0600` FIFO in `$XDG_RUNTIME_DIR/litterbox/confirm/`). The hook may write its response (`Approved`, `Declined`, `ApprovedFor10s`, or `ApprovedForSession`, trimmed and case-insensitive) either to `LITTERBOX_RESPONSE_FIFO` (preferred when written) or to `stdout`. Any non-zero exit code, spawn error, or invalid response fails closed (`Declined`).
   2. **Built-in GUI dialog** (`litterbox confirm`): Used when compiled with the default-on `gui` Cargo feature (`eframe` / `egui_extras`) and `WAYLAND_DISPLAY` or `DISPLAY` is set.
   3. **Disabled (headless fallback)**: Used when no hook is configured and no graphical display (or `gui` feature) is available. Requests requiring confirmation fail closed (`Declined`), and `litterbox enter` prints a warning if any attached keys require confirmation. Keys attached with `--no-confirm` continue to work without prompting.

   Keys attached normally are registered with `Constraint::Confirm` so signing is confirmed per key, while keys attached with `--no-confirm` are registered without `Constraint::Confirm` and auto-approved. Users can:
   - Approve the single request
   - Approve for 10 seconds (for `RequestKeys` or per-key `Sign` requests)
   - Approve for the entire session (subsequent `RequestKeys` or per-key `Sign` requests are auto-approved until the container/daemon stops)
   - Decline the request

A new short-lived process is spawned for each confirmation prompt. This isolates GUI threading issues and allows arbitrary external confirmation hooks.

### D-Bus URL Opening (Optional)

When the `expose_dbus_open_uri` setting is enabled (default-on
`dbus-url-opening` feature, graphical hosts only), the daemon starts:

1. A private per-Litterbox `dbus-daemon` listening on
   `$XDG_RUNTIME_DIR/litterbox/dbus/{name}.sock`, mounted into the container as
   `/run/user/{uid}/bus` with `DBUS_SESSION_BUS_ADDRESS` set accordingly.
2. A Rust `zbus` bridge (`litterbox/src/dbus_proxy.rs`) owning
   `org.freedesktop.portal.Desktop` on that private bus. It validates
   `http`/`https` URIs, sanitizes portal options, maps
   `org.freedesktop.portal.Request` handles/signals/Close, and forwards only
   `OpenURI` calls to the real host desktop portal.

No other host session-bus services are exposed. Headless builds omit the
feature entirely, and headless hosts ignore it with a warning. See
`docs/dbus-url-opening.md` for the full design and security notes.

### Container Lifecycle

**Building:**

- Litterbox uses Dockerfile templates to build images
- Images are tagged with `work.litterbox.name` label for discovery
- Each Litterbox has both an image and a container
- Containers record `work.litterbox.settings` (settings fingerprint), `work.litterbox.lbx_init` (host `lbx-init` path, with `podman inspect` fallback for legacy containers), `work.litterbox.wayland_socket` (host Wayland socket path when `expose_wayland` is enabled), and `work.litterbox.pulse_socket` (host PulseAudio compatibility socket path when `expose_pipewire` is enabled and `$XDG_RUNTIME_DIR/pulse/native` exists); if settings change (via `litterbox settings` or editing `definitions/{name}.ron`), `lbx-init` moves to another directory, the host Wayland socket changes or is not yet recorded in a Wayland session (for example, `wayland-0` to `wayland-1`), or the host PulseAudio compatibility socket appears, disappears, or changes, a stopped container is committed and recreated automatically

**Starting:**

- The container entrypoint is `/lbx-init wait`, which blocks until the session lock file is empty; this is detected using inotify for efficient watching
- If `xwayland-satellite` is present in `$PATH` and `WAYLAND_DISPLAY` is set, it is started as a background daemon; `DISPLAY` is passed as a positional argument if set

**Stopping:**

- When all sessions close, the session lockfile becomes empty
- The container's entrypoint (`lbx-init wait`) waits for any remaining background processes (such as those continued with `--wait background`) to exit, then terminates `xwayland-satellite` if running and exits; on `podman stop` (`SIGTERM`/`SIGINT`/`SIGHUP`), it immediately terminates remaining processes and exits
- Podman automatically stops the container
- The daemon detects that the container is no longer running and exits

### File System Isolation

The isolation model restricts what the container can access:

**Mounted Paths:**

- `$XDG_DATA_HOME/litterbox/homes/{name}` → `/home/user` (user's home inside container)
- `$XDG_RUNTIME_DIR/litterbox/mounts/{name}` → `/home/user/shared` (read-only, `rslave`; see below)
- Dynamically mounted projects → `/home/user/shared/{project}` (read-write)
- `/lbx-init` (binary, read-only) → Container entrypoint
- `/session.lock` (host's session lock, read-only) → Used for waiting
- `/run/user/{uid}/ssh-agent.sock` → SSH agent socket for key access
- `/run/user/{uid}/pipewire-0` (optional) → PipeWire socket for audio, plus `/run/user/{uid}/pulse/native` (with `PULSE_SERVER`) when `$XDG_RUNTIME_DIR/pulse/native` is available on the host
- `/run/user/{uid}/bus` (optional, controlled by `expose_dbus_open_uri`) → Filtered private session D-Bus socket
- Wayland socket (optional, controlled by `expose_wayland` in `definitions/{name}.ron`) → Host's Wayland display (`$WAYLAND_DISPLAY`, relative to `$XDG_RUNTIME_DIR` unless absolute, mounted by basename inside the container's `$XDG_RUNTIME_DIR`)

**Isolation Boundaries:**

- User namespace is set to `keep-id` to match host user
- Root filesystem is fully isolated (no access to host except mounted paths)
- Network mode defaults to `pasta` (user-mode networking stack)

### Dynamic Project Mounts

`litterbox enter NAME --mount [PATH]` makes a project directory available
without moving it into `$XDG_DATA_HOME/litterbox/homes`:

1. Each Litterbox has a dedicated host directory,
   `$XDG_RUNTIME_DIR/litterbox/mounts/{name}`. It is bind-mounted into the container at
   `/home/user/shared` with `rslave` propagation and mounted read-only.
2. `litterbox` bind-mounts each requested project into that directory on the
   host (`$XDG_RUNTIME_DIR/litterbox/mounts/{name}/{project}`). Because the container's mount
   is a slave of the host mount, the new mount appears in the running
   container's mount namespace.
3. The entrypoint receives an `--allow` argument for every visible mount. This
   is required because Landlock rules are attached to inodes: a bind-mounted
   project inode is not below the container home inode, so it would otherwise
   be denied. The shared directory itself is also allowed so that it can be
   listed. Sessions that started before a mount was added do not get a rule for
   it. This means a process that is already running in another session cannot
   read a project that is mounted later, even though the mount point is
   visible.

Podman requires the host source mount to be shared or slave for `rslave` to
work. If the directory's containing mount is not already shared, `litterbox`
creates a bind mount of the directory and marks it `rshared` (via `sudo`).
Host bind mounts cannot be created by an unprivileged process, so mounting and
unmounting projects always requires `sudo`; this matches the existing
`litterbox device` behaviour.

Mounts are scoped to a running container. While it runs, all of its sessions
share the same set of project mounts. When the container is stopped and
entered again, stale project mounts are unmounted before the new set is
applied. New containers record the state of the shared mount in the
`work.litterbox.shared` label (`ready` when propagation is configured,
`configured` otherwise). Containers without the label, or with `configured`,
are recreated (after committing their filesystem) the first time `--mount` is
used while they are stopped.

### Session Tracking

Each terminal session is tracked via PID:

1. When `litterbox enter` runs, it adds the terminal's PID to the session lockfile
2. When the terminal exits, the PID is removed from the lockfile
3. The daemon periodically checks and cleans up PIDs for dead processes
4. When the lockfile is empty, the container stops

This allows multiple concurrent sessions (e.g., multiple terminals) to share one container.

### Entry Flow

When a user runs `litterbox enter NAME`:

1. **Container Check** - Resolve requested `--mount` sources, take the per-Litterbox mount lock, and verify the container exists; if a previous re-creation removed it, recreate it from the existing image and saved settings.
2. **Mount Support Preparation** - When `--mount` is used, verify that the host shared directory has shared propagation. If setup is needed, require the container to be stopped and configure the shared mount with `sudo` once container recreation is ready to proceed.
3. **Reconciliation and Re-creation** - Re-read `$XDG_CONFIG_HOME/litterbox/definitions/NAME.ron` and check for settings changes, `lbx-init` binary path moves, Wayland socket changes, or missing dynamic mount support. If any apply to a stopped container, commit its filesystem to its image and recreate it once. Changes for a running container are deferred (except missing dynamic mount support, which requires stopping the container first).
4. **Session Registration** - Clean dead PIDs from the session lockfile, remove stale project mounts if the container is stopped, and add the terminal's PID to the session lockfile.
5. **Container and Daemon Start** - Start the daemon if necessary (it binds the SSH agent socket) and start the container if it is not running.
6. **Project Mounts** - Bind-mount the requested projects into the host shared directory. The container's slave mount receives them immediately.
7. **Entrypoint** - Run `/lbx-init entrypoint --allow ...` to add Landlock rules for the visible mounts, initialize the user's home directory (only on first entry), and enter the default shell.
8. **Shell Launch** - Start the user's shell inside the container, defaulting the working directory to the first requested mount.
