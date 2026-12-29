# Decisions and verification

## Verified Rex environment

- Tested with an Apple Silicon Mac, Rex CLI `0.1.0-preview.23` and a Linux Rex server on preview.22 (both API revision 19). Existing key bindings and SSH settings need not change.
- Checked `rex version`, the installed skill guide, `forward new/share --help`, `api list/describe`, `do --help`, `config check`, host/client/session metadata and the terminal flavor's options schema. The live remote `server.status` returns the pinned host ID. `rex -S HOST do` with `rex.exec` ran `uname` on Darwin, not Linux. A terminal created by `session.new_split` or `rex split` runs its command on the session server.
- Mac config actions can run a local helper even for a remote session. `rex.action` registers palette entries at load; `rex.ui.pick` belongs in an action. An action can call the session API using `ctx.session_id`/`block_id`. The terminal schema uses `options.command` (argv), `shell = 'none'` and `exit.on_completion`, not a `keep_open` Lua field. We checked all five action registrations in an isolated config, not in the user's live palette.
- Rex exposes `rex.exec` and `rex.exec.start`; command handles normally have action/script lifetime unless detached. A short synchronous helper with a readiness acknowledgement is preferable to declaring success when a child has merely spawned. `rex.on` and timers work in a running `rex do` script, **not** as permanent `init.lua` attachment handlers. Client connect/disconnect and connection-changed events exist, but delivery is scoped to the listener; `client ls` gives a recoverable attachment snapshot after wake or missed events. `rex wait SESSION` provides the teardown bound for individual shares. There is no verified arbitrary persistent hardware status widget or USB event hook in this installed Lua API. Use status panes and opt-in local supervision instead.
- `rex forward new -R` really exists: foreground, tunnel block scoped to a session, resets in-flight TCP connections on loss, attempts reconnection. `forward share` allocates a server port and prints its address. **Installed parser rejected** `-R /remote/socket:/local/socket` with `want [bind_address:]port:host:hostport`. Newer online docs/changelogs do not make that syntax available here.
- Mac discovery: `ioreg` and pySerial's IOKit-backed `comports()` identified an Espressif `303a:1001` USB JTAG/serial debug unit, with serial and location, on `/dev/cu.usbmodem101` (callout peer of `/dev/tty.usbmodem101`). Bluetooth and debug-console nodes have no matching USB identity and aren't offered. A path or product description alone does not authorize anything. Polling an inexpensive inventory and resolving it again at lease time avoids a permanent IOKit callback agent; a native service could subscribe to IOKit matching/termination notifications later.

## ADR 1 — Private stream endpoints over OpenSSH

| Option | Decision |
|---|---|
| Native Rex reverse TCP + raw RFC2217 | Excellent session semantics, but RFC2217 itself has no authentication. Loopback exposes the board to other local accounts on both machines. Random ports are not credentials. Rejected as the default. A mutually authenticated record layer would work but would add provisioning and still need a tool adapter. |
| Rex action/RPC chunks | `rex-paste` uses local actions and remote receive actions over existing Rex connections, chunks files and verifies completion. Excellent precedent for local UI + remote work; not flow-controlled UART framing or modem control. Use Rex for control/UI, not base64 per serial chunk. |
| Raw TCP / PTY / socat | Useful for byte-only monitoring. PTY termios and local ioctls are not propagated to the Mac by copying bytes. Unmodified path-only tooling cannot be promised. |
| Standalone ser2net/gensio or Espressif's `esp_rfc2217_server` | Mature protocol/server choices; Espressif can handle reset sequences locally to avoid RTT sensitivity. They do not solve per-session authorization, identity/hotplug, local ownership or Rex lifecycle alone. Do not launch an unauthenticated wildcard TCP service. |
| OpenSSH remote Unix socket → local Unix socket | Implemented. Encrypted SSH, existing host-key/key-agent policy, no TCP listeners, private filesystem permissions on **both** ends. Full RFC2217 stream after a short local protocol preface. Slightly more setup than native Rex transport; Linux consumer needs an AF_UNIX-aware client. |

The Mac starts **one dedicated OpenSSH master per share**, with an unpredictable control socket in a mode-0700 temp dir. It does not discover or manipulate Rex's private SSH masters, modify ssh_config, request agent forwarding or enable `StreamLocalBindUnlink`. The initial command runs a small Python standard-library reservation on Linux, checks the remote Rex ID, exclusively locks the alias, and returns its socket path in a user-owned 0700 runtime directory. The Mac uses `ssh -O forward` on **that** master and only acknowledges readiness after a successful forward. Closing stdin releases the reservation; stale socket removal occurs under the alias lock. Streamlocal forwarding must be permitted by sshd. An SSH config with forced commands, login banners on stdout, or preconfigured forwards is not a recommended hardware destination; use a dedicated clean alias.

The authorization boundary is the Mac user and **the entire trusted Linux user account**, including its agents, other sessions, and root. Session ID controls lifetime, not filesystem isolation. To isolate mutually untrusted agents use separate OS accounts/VMs. A USB identity is an allowlist, not a cryptographic device attestation. Physical reset or flash can affect external equipment. The opt-in watcher never expands permissions to devices missing a serial number.

## ADR 2 — Reuse the actual RFC2217 protocol engine

The Mac endpoint accepts `S` (inspect), `D` (disconnect the share), or `O` (open); it returns a bounded JSON line before any UART bytes. Status never opens a port. An open validates VID/PID + serial (+ optional location), rejects ambiguity, locks the bridge, opens with `exclusive=True` plus `TIOCEXCL`, then rechecks identity and the open file against the device node. This cannot evict software that already had a descriptor before exclusivity was requested; don't run local port monitors alongside the service. Reopening resolves the identity again rather than caching a numbered path.

After `O`, pySerial `PortManager` handles Telnet escapes, baud, parity, data bits, stop bits, supported flow control, DTR, RTS, break and modem-state updates on the physical driver. A single select loop serializes negotiation and data writes; bounded socket/write timeouts release stuck leases. Binary bytes never pass through text encoding. Unsupported controls depend on the driver/device; an acknowledgement isn't evidence of a voltage change at a pin.

pySerial 3.5's RFC2217 client hardcodes TCP connection creation and TCP_NODELAY; it has no socket factory. The small, version-pinned adapter in `protocol_rfc2217.py` loads that *unmodified* engine in a private module namespace with an AF_UNIX connection factory. No global socket monkeypatch, vendor fork or public relay port. `rfc2217://alias:0` is a process-local logical URL. PortManager/client integration tests are the upgrade gate. An upstream pySerial socket-factory hook would remove this seam.

## ADR 3 — Ownership and interruption

One data owner per physical device. No stream tees, forced steals, reset-on-discovery or retrying flashes. A remote cooperative tool holds an exclusive intent lock; a monitor yields its data lease, marks a log gap, discards input and reopens after release. Wait/other agents that do not cooperate make the tool fail busy. Kernel locks release on process death. A raw unplug or SSH interruption invalidates the open stream; stale data is never presented as continuous history. `--follow` is for monitors, not firmware tools. Runtime markers aren't a historical logging service; persistent logs belong to explicit runs.

## ADR 4 — Select USB Serial/JTAG reset on Linux

Stock remote URLs hide the USB PID from esptool. The Mac already validates the allowlisted identity and returns VID/PID in `S`. For `303a:1001` only, the wrapper maps automatic reset to esptool 5.1.0's `--before usb-reset`; explicit no-reset modes still work. The pinned loader checks the chip's console register after sync on ESP32-S3. The adapter starts with DTR/RTS idle and applies read deadlines to pySerial's local queue instead of renegotiating line settings twice per ROM command. The UART-only `reset` and `wait --reset` guards remain separate.

The wrapper disables esptool's whole-image retry on serial loss (`WRITE_FLASH_ATTEMPTS`); connection attempts and protocol-level block retries are distinct. No firmware files, commands or paths are dispatched to a Mac subprocess. USB control changes still traverse SSH one at a time, so latency or re-enumeration can interrupt bootloader entry. This is experimental, not upstream support for native USB over RFC2217.

## Tool compatibility and evidence

| Client / board | Evidence and boundary |
|---|---|
| pySerial | Actual RFC2217 client and server exercised with all byte values including IAC, non-default rates, DTR/RTS transitions, exclusion, disconnect and re-enumeration, against a simulated UART. |
| esptool 5.1.0 | Real `ESPLoader.read_reg` against a simulated UART and real CLI `--no-stub write-flash` against a simulated ESP32-S3 ROM over RFC2217. Tests check USB reset transitions, SYNC, binary payload, flash address, MD5 verification and manual boot. No physical ROM sync, erase, flash write or bootloader-reset timing claimed. |
| Connected ESP32-S3 | In a disposable remote Rex terminal split a Linux process negotiated 115200, was denied a competing lease, sent the matrix demo's documented `?`, and received `matrix-demo: GPIO4 frame sent`. Closing that session stopped the Mac share; remote listener disappeared. This console test does **not** validate a UART baud clock, external DTR/RTS wiring, or RFC2217 flashing. |
| ESP-IDF / PlatformIO | A build remains ordinary remote work. Use a separate wrapper upload step with the correct build-produced addresses/artifacts. Not tested as drop-in `idf.py -p` or `upload_port` URLs; subprocesses don't inherit Python handler registration. |
| Arduino CLI, espflash, picocom, screen | Conventional filesystem device/board discovery is not implemented on Linux; these are **not** verified uploaders/monitors here. Use the provided monitor; do not substitute a raw PTY for hardware controls. |

A separate hardware test built an Xtensa matrix demo on Linux, transferred the SHA-256-checked ELF to the Mac, flashed with local `espflash`, and verified the firmware reply from a Linux Rex pane. That one-shot handoff did not test the Linux esptool wrapper. USB-OTG, JTAG/SWD, DFU, USB/IP and power control remain out of scope.

## Next acceptance tests / upstream requests

1. On a shared `303a:1001` ESP32-S3, test `esptool ALIAS --no-stub flash-id` over SSH, then a user-authorized flash/verify cycle and boot check. Separately verify physical UART bridge line transitions and board-specific reset timing.
2. Exercise sleep/wake, abrupt SIGKILL, active transfer loss, two Macs with the same alias, and rapid multi-window changes. Current unit and board smoke tests are not a soak test. The Linux reservation owns its local `rex wait` process and is tied to SSH stdin, not a PID file. Either a Rex session end or EOF unwinds the reservation. Recovery requires the SSH server to observe the dead connection; keepalive/host policy can delay release.
3. A supported **private streamlocal reverse forward** in the installed Rex with owner/session cleanup would replace the SSH master/reservation. An opt-in client attach/detach hook with a stable authenticated client ID and a cancellable client-local process scope would remove the polling watcher. A status-provider slot could replace status panes.

### Sources

- [Official Rex Lua API](https://www.superlogical.com/rex/docs/reference/lua), [events](https://www.superlogical.com/rex/docs/reference/events.md), [CLI](https://www.superlogical.com/rex/docs/reference/cli); exact schema/transport syntax checked against installed binaries.
- [rex-paste](https://github.com/jeongjinku/rex-paste), inspected for local action / remote receiver pattern.
- [pySerial URL handlers](https://pyserial.readthedocs.io/en/latest/url_handlers.html) and [examples](https://pyserial.readthedocs.io/en/stable/examples.html); also inspected installed 3.5 RFC2217 and macOS enumeration implementations.
- [Espressif remote serial ports](https://docs.espressif.com/projects/esptool/en/latest/esp32/remote-serial-ports.html), including limitations of raw sockets, reset timing and native USB.
