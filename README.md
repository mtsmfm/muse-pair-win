# muse-pair-win

**English** · [日本語](README.ja.md)

A single-file exe (`muse-pair.exe`) that pairs a Windows PC over Bluetooth as a Muse gadget to get device tokens,
plus notes on what we learned along the way.

The original goal was to wake a Muse VM that had gone idle, from outside, by calling `POST /vm/wake` with a device
token. Pairing works, but **wake does not: the server doesn't accept device tokens yet** (as of 2026-12-20). See
"What we learned" below.

- Built on: the Muse Gadget SDK ([meta/muse-gadget-sdk](https://github.com/meta/muse-gadget-sdk), Apache-2.0):
  pairing v5, the Device API and Muse Link
- Tested: paired on Windows 11 with an Intel AX200 (`USB\VID_8087&PID_0029`) on 2026-12-20
- A prototype for personal use. SDK tokens are for personal, non-commercial use

## Usage

```
muse-pair [--sdk-token mgst_...] [--timeout SECONDS] [--force] [-q] [--no-pause]
          [--winrt | --no-swap | --restore]
muse-pair --connect [SECONDS]
muse-pair --wake [VM_ID]
```

1. Create an SDK token in [the SDK token settings on gadgets.muse.ai](https://gadgets.muse.ai/settings/sdk-tokens)
   (pass it with `--sdk-token` or `$MUSEGADGET_SDK_TOKEN`).
2. Run `muse-pair.exe`. If it isn't running as administrator, it relaunches itself elevated through UAC.
3. It moves the USB Bluetooth adapter to WinUSB for a while and advertises as `MuseGadgetXXXXXX` from its own BLE
   stack. Windows Bluetooth is unavailable meanwhile.
4. In the Muse app, add a gadget, pick this PC and finish pairing.
5. It gives the adapter back to its Windows driver, saves the tokens and lists your VMs.

| Option | What it does |
| --- | --- |
| `--winrt` | Use Windows' own Bluetooth (WinRT GATT server). It advertises the PC's name, so the Muse app won't list it |
| `--no-swap` | Use an adapter already on WinUSB (set up with Zadig, say) and leave its driver alone |
| `--restore` | Only give the adapter back to Windows (after a crash) |
| `--connect [SECONDS]` | Connect to the VM over Muse Link and register as a gadget (default 120 s). This makes it show in Muse's Devices list |
| `--wake [VM_ID]` | Send `POST /vm/wake` for the default VM (or VM_ID). Currently 401 |
| `--force` | Pair again even if already paired |
| `-q` | Log less (detailed logs are the default) |
| `--state-dir DIR` | Where to keep state (default `%LOCALAPPDATA%\muse-pair`, or `$MUSE_PAIR_STATE_DIR`) |

Files it saves (**they hold secrets; don't share them**):

- `identity.json`: this device's keys
- `pairing.json`: the device tokens (access / refresh) and device_id
- `driver-swap.json`: exists only while the driver is switched; records how to restore the original driver

## Layout

| File | Contents |
| --- | --- |
| `Program.cs` | Arguments, the overall flow, `--connect` / `--wake`, cleanup on exit |
| `Pairing.cs` / `Framing.cs` / `Setup.cs` | The device side of SDK pairing v5 (GATT setup service, chunking, key exchange, receiving tokens) |
| `Identity.cs` | Device keys and the Device API (`fetch_vms`, `vm/wake`, `device_token/refresh`) |
| `BleServer.cs` | The WinRT GATT server version (`--winrt`) |
| `DriverSwap.cs` | Switches the adapter's driver between WinUSB and the original |
| `UsbHci.cs` | HCI transport over WinUSB (commands / events / ACL) |
| `HciGatt.cs` | A minimal BLE peripheral of its own (advertising, L2CAP, ATT/GATT server) |
| `Link.cs` | Muse Link: X25519, Noise_XX_25519_AESGCM_SHA256, protobuf envelopes, `link.register` |
| `Native.cs` | P/Invoke for SetupAPI / newdev / cfgmgr32 / WinUSB / DeviceIoControl |

## Build and test

It builds on Linux too (it runs only on Windows). Install .NET 10 with `mise`.

```sh
# Single-file, self-contained exe → out/muse-pair.exe
DOTNET_SYSTEM_NET_DISABLEIPV6=1 mise exec -- dotnet publish -c Release -o out

# Test harness (runs on Linux) → test/hbin/Harness
cd test/Harness && DOTNET_SYSTEM_NET_DISABLEIPV6=1 mise exec -- dotnet build -c Release -o ../hbin
```

The Python in `test/ref/` checks the C# side against the SDK's own code as the other party (needs `cryptography`;
install it into `test/pylib` and use `PYTHONPATH=pylib`).

```sh
cd test
export DOTNET_ROOT=$HOME/.local/share/mise/dotnet-root MUSE_PAIR_STATE_DIR=$(mktemp -d)
PYTHONPATH=pylib python3 ref/phone.py hbin/Harness           # full pairing (the SDK's pairing.py plays the phone)
PYTHONPATH=pylib python3 ref/phone.py hbin/Harness --hci     # the same through a fake HCI controller
PYTHONPATH=pylib python3 ref/vm.py hbin/Harness --link       # Muse Link (the SDK's noise package plays the VM)
```

`test/ref/sdk_pairing.py` and `test/ref/sdk_noise/` are copied from the SDK (Apache-2.0).

## What we learned

### 1. Windows' own Bluetooth can't pair

- The Muse app's add-gadget screen lists only devices whose name starts with `MuseGadget`.
- The WinRT GATT server advertises the PC's name, and the name can't be set.
- Renaming the PC was ruled out (it affects the whole PC). Renaming the radio (6fea0fb) didn't help either, and was
  reverted (cb2d6b2).

### 2. Move the adapter to WinUSB and drive HCI directly

- To control what is advertised, the only way is to take the adapter from Windows' Bluetooth stack and run a BLE
  stack of our own. All that's needed is "advertise + one connection + an ATT/GATT server", so a minimal
  peripheral-only implementation is enough.
- An Intel AX200 booted into its operational firmware (variant 0x23 from 0xFC05) speaks HCI over WinUSB as is.

### 3. Windows won't simply let go of the adapter

- After swapping the driver, Windows asks for a restart, and WinUSB never actually starts
  (`WinUsb_Initialize` fails with error 0).
- `pnputil /disable-device` refuses: "critical system devices cannot be disabled". `/force` only schedules the
  disable for the next restart.
- DevNodeStatus doesn't have the "not disableable" flag (0x2000), and its only children are the `BTH\MS_*`
  enumerators. It is refused anyway.
- **What went wrong once:** we "removed" an adapter whose driver hadn't actually been switched; the remove stayed
  pending (3010), and Bluetooth was gone until a restart. Since then, restoring acts only when the adapter really is
  on WinUSB (d27cd97).

### 4. The fix: cycle the port, as usbipd does (022fad0)

This copies what usbipd-win does to take a device.

1. Ask the stack to let go with `CM_Query_And_Remove_SubTree` (if it is vetoed, log it and carry on)
2. Install WinUSB with `DiInstallDevice` (`winusb.inf`, with an interface GUID of our own)
3. Cycle the hub port with `IOCTL_USB_HUB_CYCLE_PORT` (0x220444). It is the same as unplugging, so no driver can
   veto it
4. Start it with `CM_Setup_DevNode` and wait until its service is WinUSB

To restore, do the reverse: install the best driver (`DiInstallDevice` with null), then cycle the port.
On real hardware, Bluetooth worked again as before after pairing.

### 5. After pairing: showing in the Devices list needs a Muse Link registration

- Pairing alone doesn't make the PC show in the Muse app's Devices.
- Connect a WebSocket to `wss://hatch.metaaivm.com/v1/noise?vm_id=...` (Bearer: the per-VM token from
  `fetch_vms`), do the Noise XX handshake, then send `link.register` on the control stream
  (`POST /api/gadget/control`), and it shows up (`--connect`).

### 6. Waking the VM is not possible yet

- `POST /vm/wake` with a device token gives **401** `{"title":"Authentication Error"}`.
- The SDK's [PR #798](https://github.com/meta/muse-gadget-sdk/pull/798) (merged 2026-12-16) says so plainly:
  > The server does not accept device tokens on `/vm/wake` yet, so devices currently get `401`/`403`

  The SDK's wake code ([PR #715](https://github.com/meta/muse-gadget-sdk/pull/715)) is there early, for the day
  the server supports it.
- A sleeping VM doesn't accept Muse Link either (the `/v1/noise` upgrade gives **502**). Connecting didn't wake it
  (3 tries).
- Related issues: [#529](https://github.com/meta/muse-gadget-sdk/issues/529) (502 although fetch_vms works),
  [#701](https://github.com/meta/muse-gadget-sdk/issues/701) (the VM goes SUSPENDED even with a gadget connected;
  asks for an official way to wake it).
- The web app's `https://muse.ai/api/hatch/vm/wake` needs the browser session cookie (the whole account's
  authority). It is outside the SDK, so we don't use it. A device token gets 403 there
  ([reported in #701](https://github.com/meta/muse-gadget-sdk/issues/701#issuecomment-7606534602)).
- Examples that take a webhook and send it to Muse as a gadget ([MuseKnock](https://github.com/Code-Hex/MuseKnock)
  on Cloudflare Workers, the SDK's
  [`pebble_ring_bridge.py`](https://github.com/meta/muse-gadget-sdk/blob/main/linux/examples/pebble_ring_bridge.py))
  also only send to an awake VM; they have no way to wake a sleeping one (undelivered messages are kept and sent
  again later).

Whether the server supports it should show in an answer on
[#701](https://github.com/meta/muse-gadget-sdk/issues/701), or in a change to the wake notes in the SDK's
`muse_api.py` / AGENTS.md. Once it does, `muse-pair --wake` will tell.

### 7. Stopgap: a Muse scheduled task

Following [a comment on #701](https://github.com/meta/muse-gadget-sdk/issues/701#issuecomment-7621778942), we
asked Muse, in conversation, to set up a scheduled task that "checks in every few minutes, without notifications".

- The actual interval is 8 minutes. The VM doesn't stay awake, but the task wakes it from the server side every 8
  minutes, so whatever waits inside the VM gets to run each time (work that piled up while it slept is done within
  about 8 minutes).
- Usage: over 3 hours and about 22 runs, the weekly usage display (in 1% steps) didn't move: under 0.045 points a
  run.
- A script running periodically inside the VM doesn't keep the VM from stopping (it stopped even with one running
  every 5 seconds).

## Next

- Once the server accepts device tokens for wake, check with `--wake`. The refresh token rotates on every use, so
  if it is used elsewhere, try a refresh only once and always save the result.
- A GUI that copies tokens without showing them, for pasting.

## License

Apache License 2.0 ([LICENSE](LICENSE)). `test/ref/sdk_pairing.py` and `test/ref/sdk_noise/` are copied unchanged
from the Muse Gadget SDK (Copyright (c) Meta Platforms, Inc. and affiliates., Apache-2.0).
