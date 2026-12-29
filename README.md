# rex-hardware
*Documentation is AI Slop, continue at your own risk*

Share an allowlisted Mac serial device with a Linux Rex account. Firmware builds, esptool, monitor panes and logs stay on Linux. No root, TCP listeners, shared filesystem, custom Rex build or per-board daemon install. **A share grants the Linux account access to the hardware**, not just one terminal.

## Install

You need Rex on the Mac and Linux host, Python 3.11+, `uv`, Git, and working noninteractive OpenSSH between the two. Verify the SSH host key through your usual process first. Linux needs `rex` and `python3` on the **noninteractive SSH PATH**, a private `XDG_RUNTIME_DIR` or `/run/user/$UID`, and an sshd that permits streamlocal forwarding. Tested on Rex preview.23 (Mac) / preview.22 (Linux), API revision 19.

**Mac:** install the CLI and bundled Lua integration. No checkout or installer script is needed.

```sh
uv tool install 'rex-hardware @ git+https://github.com/mikekutzma/rex-hardware.git@v0.1.0'
```

**Linux:** the `esp` extra enables the esptool wrapper; omit `[esp]` for monitoring only. The `v0.1.0` release supports UART bridges only. For native USB Serial/JTAG use the [source checkout instructions](#native-usb-serialjtag-experimental) below.

```sh
uv tool install 'rex-hardware[esp] @ git+https://github.com/mikekutzma/rex-hardware.git@v0.1.0'
"$(uv tool dir --bin)/rex-hardware" list   # normally [] before sharing
printf '%s/rex-hardware\n' "$(uv tool dir --bin)"   # use this absolute path below
```

If your shell can't find `rex-hardware`, add `$(uv tool dir --bin)` to your PATH or invoke it by absolute path. For a source checkout and lockfile-based install, use `uv sync --locked` on the Mac or `uv sync --locked --extra esp` on Linux.

## Connect your first board

1. On the Mac, plug in the board and run `rex-hardware discover`. This reads USB metadata without opening any ports. Use the callout path (`/dev/cu.…`) to **generate** the allowlist entry, not as its persistent identity:

   ```sh
   rex-hardware profile esp32 --host REX_HOST_LABEL --ssh USER@SSH_HOST --device /dev/cu.YOUR_DEVICE
   ```

   Review the printed TOML and save it in `~/.config/rex-hardware/config.toml` (create the directory if needed). Don't overwrite existing profiles. See [example](examples/config.example.toml). The profile pins the Rex host ID and the USB VID/PID + serial. Optional `location` further constrains a match; `REX_HARDWARE_CONFIG` overrides the config path.
2. On the Mac, generate the Rex setup lines, substituting the **absolute CLI path from Linux**:

   ```sh
   rex-hardware rex-config --remote-cli /home/YOUR_LINUX_USER/.local/bin/rex-hardware
   ```

   Append the printed Lua to your existing `~/.config/rex/init.lua` (create it if needed). Run `rex config check && rex config reload`. Nothing is written by `rex-config`; Linux needs no Rex config change.
3. In a remote Rex session on your Mac, choose **Hardware: Share device…**, select `esp32`, then choose **Hardware: Open serial monitor…**. `Ctrl-]` exits. Hardware is opened only on a data lease, not by discovery or status. Opening a port can still change control lines depending on the driver.

### Pair the next board (no TOML editing)

In a Rex session on an **already configured host**, plug the board into the Mac, then choose **Hardware: Share device… → Pair a new USB device…**. Pick the board in the Mac dialog, give it a short alias, and choose **Allow device**. Rex saves its USB identity for that host and starts sharing it in the current session. On later connections just select the alias. Cancel either Mac dialog to leave permissions unchanged. Pairing does not inherit `auto_client` or reset settings from another device. Boards without a unique USB serial number aren't eligible for this shortcut. The first trusted host/SSH route still requires explicit setup as above.

Manual equivalent (useful for testing; not needed alongside the palette):

```sh
# Mac: foreground until interrupted, session destroyed, or remote disconnect.
rex-hardware share esp32 session:FULL-REMOTE-ID

# Linux, in the project's environment:
rex-hardware list                       # JSON, shared aliases only
rex-hardware status esp32               # available, busy, absent, or error
rex-hardware monitor esp32 --baud 115200 --log run-001.jsonl --follow
rex-hardware wait esp32 --send '?' --pattern 'matrix-demo: GPIO4 frame sent' --timeout 10
rex-hardware esptool esp32 flash-id      # may reset the chip; does not write flash
rex-hardware disconnect esp32
```

`wait` and `monitor` take exclusive leases; exit the monitor before a standalone wait. `--send` sends exactly the given UTF-8 bytes after opening, so a fast response cannot fall into a gap between two commands. For boards with **known** ESP UART EN/RTS wiring only, configure `reset = "esp-uart-en"` to enable `reset ALIAS` and `wait ALIAS --reset --pattern BOOT_OK`. The latter pulses reset after acquiring the same lease that receives boot output. Never enable this based on a bridge model alone. Timeout exits 2, other failures nonzero, match 0. Redirect monitor stdout for raw bytes. `--log` creates a **new** mode-0600 JSONL file with UTC reception times, base64 data and lifecycle records; it won't overwrite an old run. This timestamps received chunks, not individual UART edges. Monitor input requires a TTY. Noninteractive automation should use `wait --send`.

`rex-hardware esptool` calls the real esptool in-process. A cooperative monitor suspends for this wrapper, discards input while paused and resumes afterward. Other leases (including agents waiting for a response) are **never** evicted. A second tool fails rather than joining the transfer. Output during handoff/disconnection may be lost; nothing is replayed and a flash is never retried automatically. `--follow` opts the monitor into reconnecting after loss.

**Port compatibility:** `port` returns a logical `rfc2217://ALIAS:0`. This is *not* a routable host:port or `/dev/tty` and must not be passed to stock programs without the adapter. The wrapper installs the adapter for its own process. Other Python tools can opt in explicitly:

```python
import serial
serial.protocol_handler_packages.insert(0, 'rex_hardware')  # only in the consuming process
with serial.serial_for_url('rfc2217://esp32:0', baudrate=115200, timeout=1) as port:
    print(port.read(128))
```

### Native USB Serial/JTAG (experimental)

For Espressif `303a:1001` devices, the Linux wrapper reads the USB IDs from the Mac share and selects esptool's `usb-reset` sequence. No new Mac permissions, port forwarding, or `reset` setting are needed. This is specific to `rex-hardware esptool` and the serial interface, **not** USB-OTG or JTAG debugging. Espressif does not support native USB over stock remote URLs. The wrapper has been tested with a simulated ESP32-S3 ROM, not yet a physical flash over SSH.

From a Linux checkout containing this change, with `esp32` already shared:

```sh
uv tool install --force '.[esp]'
rex-hardware esptool esp32 --no-stub flash-id
```

This probe may reset the board. If it succeeds, use your project's actual flash arguments. For example, from an ESP-IDF build directory with a generated `flash_args` file, `rex-hardware esptool esp32 --no-stub write-flash @flash_args` **erases and writes flash**. Do not supply another `--port`.

If automatic reset fails, put the board in download mode manually and try `rex-hardware esptool esp32 --before no-reset --no-stub flash-id`. Explicit no-reset modes are preserved. If the device disappears mid-write, check its identity and state before deciding whether to start another write.

## Optional automatic sharing

Set `auto_client` to the exact Mac app client label shown by `rex -S LABEL client ls --json`. Run `rex-hardware watch esp32` once in a **local** Rex pane (or your own user service). It polls attachments and USB identity, starts the same session-scoped share on a match, and tears it down on loss of attachment. A label is a convenience filter on an already trusted host, **not** proof of a client's identity. No label, duplicate matching labels or no attached sessions means no automatic share. Among multiple sessions it keeps its current owner while attached, otherwise chooses by full ID. Two windows do not get two serial readers.

An explicit disconnect suppresses re-sharing while the owning session remains attached to that watcher. Restart the watcher or detach and reattach to rearm it. `watch` can retry infrastructure after SSH interruption with bounded backoff, not firmware operations. Without `watch`, destruction of the owning session stops sharing; just closing a window need not destroy a session. On transport loss, share again from the palette. No launch agent or global background service is installed.

## Verification and removal

- `just test`: simulated USB inventory, RFC2217 byte/control round trips, exclusivity, disappearance/re-enumeration, real esptool register read and simulated ESP32-S3 USB reset/write/verify, monitor/tool handoff, structured wait/logging and watcher selection. No hardware required.
- `just check-rex`: load the example and check action registration against the installed Rex (adjust its checkout path if necessary). Does not reload anything.
- `uv build --no-sources`: build a wheel and source distribution. The wheel includes the Lua module; installation never edits Rex config automatically.
- **Opt-in physical smoke test:** `uv run python tests/live_console.py --host REX_LABEL --ssh SSH_DEST --device /dev/cu.usbmodem101`. Only for an ESP32-S3 matrix demo firmware whose console answers `?` with `matrix-demo: GPIO4 frame sent`. Creates and destroys its own remote Rex session; a Linux Rex pane negotiates baud, checks exclusion, sends `?`, and checks the board's reply. No flash, bootloader sequence, source copy, or permanent config edit. Opening the device is not electrically passive.
- To remove: stop any watcher, exit the monitor, disconnect remaining shares, remove the Lua setup lines and reload your config. Run `uv tool uninstall rex-hardware` on each machine (or remove the checkout/venv for source installs). Remove the optional Mac profile if no longer needed. Private Linux runtime lock files may remain until logout; they contain no credentials and do not hold leases without an owner.

See [architecture and verification notes](docs/architecture.md) for transport tradeoffs, threat model, implementation limits and upstream proposals.
