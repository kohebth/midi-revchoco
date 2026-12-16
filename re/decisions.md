# Architectural Decisions & Conclusions

This document explains **why** each major engineering choice in `midi-revchoco` was made based on the reverse-engineering evidence.

## 1. Why Bootstrap via BLE OTA Instead of USB MIDI OTA?
- **Finding:** Stock `FootCtrl_051` has no `F0 22 24 35 7F F7` USB enter-upgrade handler and its embedded `ota.bin` omits `usb_hid_ota.bin`.
- **Decision:** Use Linux BlueZ BLE OTA (`tools/jl_flash/ble_ota.py`) strictly for the **one-time migration** off stock firmware onto our custom firmware (which bundles SDK `ota.bin` with `usb_hid_ota.bin`). Every flash after that runs over pure USB HID in ~20 seconds with zero BLE pairing friction.

## 2. Why Composite USB (`4d4a:4155`: Custom HID OTA + USB MIDI 1.0)?
- **Finding:** `usb_hid_ota.bin` hardcodes `VID=0x4D4A, PID=0x4155`, Interface 0 for Phase 2 flashing.
- **Decision:** Keep Interface 0 as `CUSTOM_HID_CLASS` (`4d4a:4155`) and append USB Audio Control (Interface 1) + USB MIDI Streaming (Interface 2, EP1 Bulk IN/OUT) on the same composite device. Linux ALSA (`snd-usb-audio`) binds Interfaces 1–2 as `/dev/snd/midiC*D0` while `/dev/hidraw0` remains permanently open for one-command `make flash` — no mode-switching dance required.

## 3. Why Preserve SDK `uboot.boot` and Add `PB03` `"UP"` Safe-Mode Rescue Instead of Patching `uboot.boot`?
- **Finding:** AC636N is single-bank flash (`SupportDoubleBackup = 0`). `uboot.boot` is overwritten in place during Phase 2 OTA; any bug in a custom `uboot.boot` bricks the board until you open the enclosure and wire a hardware UART/USB-boot jig.
- **Decision:** Use Jieli's verified BR25 `uboot.boot` (which already supports `USB_HID_UPDATA` and `BLE_APP_UPDATA`) and implement power-on rescue right at the start of `chocolate_hw_init()`: holding Footswitch A (`PB03`) at power-on blinks **`UP`** and runs **only** USB HID + BLE OTA, skipping MIDI/ADC/switch logic. This gives unbrickable button-hold recovery with zero bootloader brick risk.

## 4. Why Keep BLE RCSP OTA (`0xAE00`) Active at Boot?
- **Decision:** `rcsp_init()` defaults to `RCSP_BLE` until a host sends the USB HID prep-reset frame. Even if a future USB descriptor change breaks USB enumeration, the pedal remains recoverable over BLE via `make ble-flash`.

## 5. Why Build `.ufw` Images Standalone in Pure Python (`tools/jlufw/builder.py`)?
- **Finding:** Jieli's Linux `isd_download` binary requires obsolete `libcrypto.so.1.0.0`, and repacking against `FootCtrl_051.fwsc` would force every contributor to obtain a proprietary vendor binary.
- **Decision:** Implement a pure-Python `.ufw` builder (`tools/jlufw/builder.py`) that assembles `img0`/`img1` + `ota.bin` directly from Jieli's open `fw-AC63_BT_SDK` (`uboot.boot`, `cfg_tool.bin`, `ota.bin`) with SFC root key `0x980F` and full CRC16 verification.

## 6. Why Clean-Room Custom Firmware Instead of Binary-Patching `FootCtrl_051`?
- **Decision:** Binary-patching `app.bin` in place is fragile, hard to extend, and legally messy to redistribute. Building from clean C source on `fw-AC63_BT_SDK` gives full control over MIDI routing, debounce, LED/display behavior, expression pedal filtering, and flash usage (136 KiB vs stock 146.7 KiB, leaving ~11–14 KiB free in `PRCT` + ~80 KiB reclaimable from `VM`).
