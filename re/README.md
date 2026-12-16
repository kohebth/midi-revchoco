# Step-by-Step Reverse Engineering Walkthrough (`M-VAVE Chocolate` / `SINCO FootCtrl`)

This document records the complete reverse-engineering methodology from first plugging in the stock pedal (`ID 4353:4b4d`) to running open-source custom firmware with native Linux USB HID flashing, USB MIDI, BLE MIDI, and power-on rescue mode.

---

## Phase 1 — Initial Hardware & Protocol Recon
- **USB runtime enumeration:** `ID 4353:4b4d Jieli Technology SINCO` (Full-Speed composite HID + Audio Control + MIDI Streaming, exposed on Linux as `/dev/snd/midiC1D0`).
- **BLE runtime enumeration:** Advertised name `FootCtrl`, Manufacturer Data `0x6973: 6e 63 6f` (`"sinco"`) and `0x05d6: ... JLAISDK`. Services:
  - `00001812` — BLE HID (page-turner keyboard mode)
  - `03b80e5a-ede8-4b33-a751-6ce34ec4c700` — Standard BLE MIDI (`7772e5db-...`)
  - `0000ae00` — Jieli RCSP OTA (`ae01` write / `ae02` notify)
  - `0000ae40` — SINCO / MidiSuite proprietary config channel (`ae41` / `ae42`)
- **Chip identification:** **Jieli AC636N** (BR25 family, `pi32v2` 32-bit core, 256 KiB single-bank SPI flash, no dual-bank OTA).

---

## Phase 2 — Cracking `.fwsc` & `.ufw` Firmware Containers
Analyzing `SincoOTA.apk` (`Tools.unpackFWSCFile`) and `FootCtrl_051.fwsc` (488,020 bytes) revealed the exact container layers (documented in [`docs/ufw_format.md`](../docs/ufw_format.md)):
1. **Sinco `.fwsc` wrapper:** Inserts 20 obfuscated metadata bytes (`(b + i + 1) & 0xFF` for `"FootCtrl_051"`) at every 48th byte across the first 960 bytes of a 488,000-byte Jieli `.ufw`.
2. **Outer `.ufw` container:** 64-byte header (`0x000..0x040`) + 8×`0x50`-byte entry descriptors (`0x040..0x2C0`), all XOR-scrambled with Jieli's `HEADER_KEY = 0xFFFF` stream cipher and checked with CRC16-CCITT (poly `0x1021`, init `0`).
3. **Embedded JLFS images:** Two copies (`img0` 4 KiB sector-aligned, `img1` 256 B page-aligned), each holding `uboot.boot`, `isd_config.ini`, and an SFC-encrypted `app_area_head` (`app.bin` + `cfg_tool.bin`).
4. **SFC root key:** Brute-forcing the 16-bit key against `app_area_head`'s CRC16 yielded a **unique match: `0x980F`** (`block_key = 0x980F ^ (app_rel_addr >> 2)` per 32-byte block).
5. **No cryptographic signature:** Verification relies solely on CRC16-CCITT and key `0x980F` — no RSA/ECDSA check exists on AC636N. We proved our `tools/jlufw` implementation by round-tripping `FootCtrl_051.fwsc` with **0 byte differences** across all 488,020 bytes.

---

## Phase 3 — Host Apps & OTA Protocol RE (Why Stock USB OTA Failed)
Disassembling `M-UPGRADE.dmg` (`upgrade_core`, unstripped x86_64 C++) and `SincoOTA.apk` (`classes2.dex` + `libjl_ota_auth.so`) gave us:
- **SAFER+ / Bluetooth E1 authentication (`rcsp_auth.py`):** Verified bit-exact against `upgrade_core`'s self-test vector (`auth_encrypt(00..0f) == E5807E887BDE07630B4D0E715B3E8991`).
- **USB HID OTA framing (`hid_ota.py`):** 64-byte `JL`..`0xED` multi-report framing over `VID=0x4D4A, PID=0x4155`, Interface 0.
- **Critical discovery — Stock `FootCtrl_051` has NO USB OTA:**
  - Sending `M-UPGRADE`'s `F0 22 24 35 7F F7` enter-upgrade SysEx over USB MIDI timed out because `FootCtrl_051`'s `app.bin` does not contain that handler.
  - Inspecting `FootCtrl_051`'s embedded `ota.bin` showed only **7 loaders** (`usb_hid_ota.bin` was stripped out at factory), whereas Jieli's open BR25 SDK `ota.bin` ships **10 loaders**, including both `usb_hid_ota.bin` and `ble_app_ota.bin`.

---

## Phase 4 — Bootstrapping USB Flashing via BLE OTA
Because stock `FootCtrl_051` only supports BLE RCSP OTA:
1. We built a pure-Python BlueZ D-Bus BLE OTA client (`tools/jl_flash/ble_ota.py`) implementing Jieli's single-bank 2-phase BLE OTA (`0xE1 -> 0xE2(0x00) -> 0xE5` Phase 1 loader download -> `0xE6=0x80` -> `0x0B` handoff -> reconnect to `ble_app_ota.bin` -> Phase 2 full flash -> `0xE6=0x00` -> `0x0B` reboot).
2. We verified BLE OTA end-to-end by reflashing stock `FootCtrl_051.fwsc` onto live hardware first.
3. We compiled a minimal custom AC636N firmware on `fw-AC63_BT_SDK` (`pi32v2` Linux clang toolchain) with `CUSTOM_HID_CLASS` (`4d4a:4155`) + `USB_HID_UPDATA` + BLE RCSP fallback, packed it with SDK `ota.bin` (containing `usb_hid_ota.bin`), and flashed it over BLE OTA.
4. Once booted, we flashed the next custom build **100% over pure Linux USB HID** in ~20 seconds without `sudo` or BLE.

---

## Phase 5 — Ghidra Static RE of `FootCtrl_051` Hardware Pinout
Loading decrypted `app.bin` at `0x01E00120` in Ghidra (`ghidra-jieli` `pi32v2` processor module + 180 BR25 MaskROM stubs + `.data`/`.data_code` RAM segments):
1. Searching for BR25 MMIO bases (`JL_PORTA=0x1E5000..JL_PORTD=0x1E50C0`) located `port_table[4]` at **`0x01E00B00`** and `gpio_get_port_reg()` at `0x01E00816`.
2. Tracing `"midi_route"` (`0x01E167B9`) located the application descriptor at **`0x01E165B0`** (`state_machine = 0x01E12376`, `event_handler = 0x01E12574`).
3. Decompiling `state_machine` exposed the 5 ms hardware scan timer **`0x01E10C16`**, the `PC02` mode switch **`0x01E10B0E`**, and the 12-mode tables (`0x01E16AF4`, `0x01E16B24`).
4. From `0x01E10C16` and `0x01E11106`, we recovered the **exact GPIO pinout, shift-register timing, and 7-segment bit-order font tables** (see [`docs/hardware_pinout.md`](../docs/hardware_pinout.md) and [`firmware_analysis/footctrl_051_map.md`](firmware_analysis/footctrl_051_map.md)).

---

## Phase 6 — Real-World Bugs Solved During Firmware Bring-Up
Documented so future contributors don't hit the same BR25 SDK traps:
1. **USB HID RX runs in `EP_OUT` IRQ context:** Calling `rcsp_dev_select_v1()` / `rcsp_hid_recieve()` directly inside `custom_hid`'s RX hook crashed the MCU. Fixed with a lock-free 16-slot ISR ring buffer drained in `app_core` task context.
2. **Lazy `rcsp_init()` NULL dereference:** `spp_and_le` does not call `rcsp_init()` until a BLE connection occurs, leaving `__this->rcsp_hid == NULL` on a fresh USB-only boot. Fixed by calling idempotent `rcsp_init()` on the HID prep-reset frame.
3. **`sys_timer_add(..., 2)` starved `app_core`:** A 2 ms software timer on a 10 ms OS tick flooded `app_core`'s `Q_CALLBACK` queue (`OS_Q_FULL`), causing RCSP `0xE1` to time out while `0x03` still responded. Fixed by using a 20 ms `sys_timer` for task work and `sys_hi_timer_add(..., 5)` for the 5 ms display/switch ISR.
4. **`0xAE30` vs `0xAE00` GATT UUID collision:** The SDK `trans_data` profile exposes `0xAE01`/`0xAE02` under both `0xAE30` (UART loopback) and `0xAE00` (RCSP OTA). Fixed `ble_ota.py` to scope `AE01`/`AE02` strictly to parent service `0xAE00` and reject echoed challenges.
5. **`0xE2` loader-channel byte (`0x02 = RCSP_HID`):** In `rcsp_user_update.c:134`, `0xE2`'s 1-byte payload sets the Phase 1 loader type (`0x00=RCSP_BLE`, `0x02=RCSP_HID`). Sending `0x00` over USB HID caused the board to download `ble_app_ota.bin` instead of `usb_hid_ota.bin`; sending `0x02` fixed Phase 1 -> Phase 2 USB HID handoff immediately.
6. **USB DMA pool sizing:** Adding USB MIDI Bulk IN/OUT (128 B) alongside Custom HID exceeded `usb_config.c`'s default `CUSTOM_HID_DMA_SIZE` (`64 * 2`), which would assert in `usb_alloc_ep_dmabuffer()`. Expanded `CUSTOM_HID_DMA_SIZE` in the SDK patch.

---

## Conclusions
- The M-VAVE Chocolate (`AC636N` / BR25) is **completely open to clean-room custom firmware** with zero hardware soldering or proprietary dongles required.
- Full hardware peripherals (2× 7-segment display, status LED, 4 footswitches + combos, `PC02` expression pedal ADC), composite USB MIDI 1.0 + USB HID OTA, BLE MIDI + BLE OTA fallback, and `PB03` power-on `"UP"` rescue mode all fit in **136 KiB of flash** (11–14 KiB free in `PRCT`, plus ~80 KiB reclaimable from `VM`) with **~105 KiB free SRAM**.
- See [`decisions.md`](decisions.md) for the rationale behind each architectural choice.
