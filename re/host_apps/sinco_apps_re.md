# Host Application Reverse-Engineering Notes

Summary of findings recovered from official vendor host software (`SincoOTA.apk`, `M-UPGRADE.dmg`, and `MidiSuite.apk`). `SincoOTA.apk` and `M-UPGRADE.dmg` are archived in `re/host_apps/` for reproducibility (`MidiSuite.apk` is omitted due to size).

## 1. `SincoOTA.apk` (Android BLE OTA Updater)
- **`.fwsc` unpacking (`Tools.unpackFWSCFile` in `classes2.dex`):**
  - Reads the first 960 bytes of a `.fwsc` file, extracting every 48th byte (20 bytes total) as obfuscated metadata (`orig = (b - i - 1) & 0xFF` -> `"FootCtrl_051"`), and concatenates the remaining bytes to produce a standard Jieli `.ufw`.
- **Authentication (`libjl_ota_auth.so`):**
  - Standard Jieli SAFER+ / Bluetooth E1 16-byte challenge-response using default key `06775F87918DD423005DF1D8CF0C142B` and address `112233332211`.
- **Single-bank BLE OTA state machine:**
  - Connects to GATT service `0000ae00` (`ae01` write / `ae02` notify).
  - Phase 1 (runtime app): `0xE1` returns `(0, 0)` -> send `0xE2` with 1-byte `0x00` (`RCSP_BLE`) -> skip `0xE3` -> device pulls `ble_app_ota.bin` via `0xE5` -> `0xE6` returns `0x80` (`DEVICE_UPDATE_STA_LOADER_DOWNLOAD_SUCC`) -> `0x0B` (`JL_OPCODE_SWITCH_DEVICE`) disconnects and jumps to `ble_app_ota.bin`.
  - Phase 2 (`ble_app_ota.bin`): reconnect on same MAC (unbonded, no HID service) -> auth -> `0xE1`/`0xE2`/`0xE3` -> `0xE5` full `.ufw` transfer -> `0xE6` returns `0x00` -> `0x0B` reboot.

## 2. `M-UPGRADE.dmg` (`upgrade_core` macOS x86_64 Unstripped Binary)
- **USB MIDI SysEx protocol (`MidiProtocol`):**
  - 7-bit SysEx packing (`0xF0 ... 0xF7`), `0x11` identity query (returns `"FootCtrl_051"` on stock), `F0 22 24 35 7F F7` enter-upgrade command, and `0x30` MIDI OTA session.
  - Confirmed on live hardware that stock `FootCtrl_051` responds to `0x11` (`"FootCtrl_051"`) but does **not** implement `F0 22 24 35 7F F7` or `0x30`.
- **USB HID OTA transport (`JieliHidOta` / `HidTransport`):**
  - Targets `VID=0x4D4A, PID=0x4155`, Interface 0, 64-byte reports framed as `'J','L', ch, 0x00, len_hi, len_lo, sub, payload..., 0xED`.
  - Preparation reset (`ch=0x00, sub=0x01` -> reply `ch=0x10, sub=0x01`) followed by `RCSP_AUTH_RESET` (`FEDCBAC00600020001EF`), bidirectional SAFER+ auth, and RCSP `0xE1..0xE8` OTA.
  - Golden auth vector (`protocolSelfTest @ 0x100023d20`): `auth_encrypt(000102...0f) == E5807E887BDE07630B4D0E715B3E8991`.

## 3. `MidiSuite.apk` (Flutter Editor — `libapp.so`)
- **Device discovery filters:**
  - Scans for BLE Manufacturer Data `0x6973: 6e 63 6f` (`"sinco"`).
  - Connects to GATT config service `0000ae40` (`ae41` write / `ae42` notify), not just standard BLE MIDI `03b80e5a-...`.
  - Sends SINCO's `0x11` SysEx identity query and expects a `"FootCtrl..."` response before reading/writing preset banks.
