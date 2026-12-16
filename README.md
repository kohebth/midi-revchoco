# midi-revchoco

Open-source reverse engineering, Linux flashing toolchain, and custom AC636N (BR25) firmware for the **M-VAVE Chocolate / SINCO FootCtrl** 4-switch wireless MIDI foot controller.

## Highlights
- **Zero-dongle Linux flashing:** Pure Python 3 tooling (`tools/jlufw` + `tools/jl_flash`) for building, verifying, and flashing `.ufw` images over **USB HID OTA (`4d4a:4155`)** or **BLE RCSP OTA (`0xAE00`)** — zero proprietary vendor binaries required to build.
- **Composite USB MIDI + USB HID OTA:** Custom firmware enumerates as a composite USB device (`4d4a:4155`) with **Interface 0 = Custom HID OTA** (permanently flashable in one command) and **Interfaces 1–2 = USB MIDI 1.0** (natively recognized by Linux ALSA `snd-usb-audio` and DAWs).
- **BLE MIDI + BLE OTA recovery net:** Exposes standard BLE MIDI (`03b80e5a-ede8-4b33-a751-6ce34ec4c700`) while keeping Jieli RCSP BLE OTA (`0xAE00`) active as a permanent fallback.
- **Power-on safe-mode rescue:** Holding **Footswitch A (`PB03`)** while powering on boots directly into blinking **`UP`** rescue mode (USB HID + BLE OTA only, skipping MIDI/ADC tasks).
- **Full verified hardware support:** 2× 7-segment LED display (`PB01`/`PB07`/`PB05`/`PB06`), status LED (`PA00`), 4 active-LOW footswitches (`PB03`/`PB02`/`PA02`/`PA03` with 20 ms debounce, 1 s long-press, and A+B / C+D bank combos), and expression pedal 10-bit ADC (`PC02` / `AD_CH_PC2`).

## Repository Layout

This repository is organized into two clear parts:

1. **Part 1 — Reverse Engineering (`re/`, `docs/`, `tools/ghidra/`):** Step-by-step methodology, stock `FootCtrl_051` static analysis & metadata, host app RE (`SincoOTA.apk`, `M-UPGRADE.dmg`, `MidiSuite.apk`), design decisions, and conclusions.
2. **Part 2 — Custom Firmware & Linux Toolchain (`firmware/`, `tools/jlufw/`, `tools/jl_flash/`, `scripts/`):** Standalone clean-room AC636N firmware, pure-Python `.ufw` builder, and Linux USB HID / BLE OTA flasher.

```text
midi-revchoco/
├── Makefile                        # Top-level build, pack, flash, and test targets
├── re/                             # Part 1: Reverse Engineering walkthrough & findings
│   ├── README.md                   # Step-by-step RE process (Phase 1 -> Phase 6) & conclusions
│   ├── decisions.md                # Why each architectural choice was made
│   ├── firmware_analysis/          # FootCtrl_051 symbol/address map & stock_051_manifest.json
│   └── host_apps/                  # SincoOTA.apk, M-UPGRADE.dmg, MidiSuite.apk RE notes
├── docs/
│   ├── architecture.md             # System overview, 256 KiB Flash + 135 KiB SRAM map, OTA chain
│   ├── hardware_pinout.md          # Complete AC636N/BR25 GPIO, 7-seg font, and ADC pinout
│   ├── ufw_format.md               # .fwsc / .ufw container, JLFS, CRC16, SFC key 0x980F spec
│   └── usb_ota_protocol.md         # USB HID OTA, BLE RCSP OTA, and SAFER+ auth protocol
├── firmware/                       # Part 2: Rebuilt custom AC636N firmware
│   ├── include/                    # Public firmware headers (chocolate_hw.h, chocolate_midi.h)
│   ├── src/                        # Custom firmware sources (HW driver, USB MIDI, USB HID OTA)
│   ├── bootloader/                 # Boot chain, OTA loaders & PB03 safe-mode rescue docs
│   └── sdk_patches/                # Minimal unified patch against Jieli fw-AC63_BT_SDK (BR25)
├── scripts/
│   ├── setup_sdk.sh                # Auto-fetch & patch fw-AC63_BT_SDK + Linux pi32v2 toolchain
│   ├── setup_re_tools.sh           # Optional: auto-fetch JDK 21, Ghidra 11.2.1, ghidra-jieli, jielie
│   └── build_firmware.sh           # Compile sdk.elf -> extract app.bin -> pack standalone .ufw
└── tools/
    ├── jlufw/                      # Standalone .ufw builder, parser, CRC verifier + unit tests
    ├── jl_flash/                   # Linux USB HID / BLE / MIDI flasher + udev rules + unit tests
    └── ghidra/                     # Headless Ghidra RE scripts used to recover the pinout
```

## Quickstart

### 1. Install udev rules (one-time, for non-root USB flashing)
```bash
sudo cp tools/jl_flash/99-sinco-jieli-ota.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger
```

### 2. Set up the Jieli BR25 SDK & Linux `pi32v2` toolchain
```bash
make setup
```
This automatically clones `fw-AC63_BT_SDK @ fdc018de`, applies `firmware/sdk_patches/ac63_bt_sdk_br25.patch`, and downloads the Linux `pi32v2` clang toolchain into `third_party/`. (Optional: run `make setup-re` if you also want JDK 21, Ghidra 11.2.1, `ghidra-jieli`, `jielie`, and `jl-uboot-tool` installed into `third_party/`.)

### 3. Build, verify, and flash over USB HID
`make build` compiles `sdk.elf`, extracts `app.bin`, packs a standalone `build/ChocolateFW.ufw` directly from `fw-AC63_BT_SDK` (`uboot.boot`, `cfg_tool.bin`, `ota.bin`), and verifies all 20 CRCs:
```bash
make test
make build
make flash
```

### 4. First-time flash from stock firmware (BLE OTA)
Factory firmware does not include `usb_hid_ota.bin`, so the initial migration from stock uses BLE OTA. Find your pedal's BLE MAC with `bluetoothctl scan on` (advertised as `FootCtrl`), then run:
```bash
make ble-flash BLE_MAC=AA:BB:CC:DD:EE:FF
```
Once `ChocolateFW.ufw` is installed, all subsequent flashes work over pure USB HID (`make flash`).

### 5. Monitor live USB MIDI output
```bash
amidi -l
amidi -p hw:1,0,0 -d
```

## Reverse-Engineering Provenance
The hardware pinout, 7-segment font tables, `.ufw`/`.fwsc` container format, and USB/BLE OTA protocols documented under `re/` and `docs/` were recovered by analyzing stock firmware (`re/firmware_analysis/FootCtrl_051.fwsc`) and official host tools (`re/host_apps/SincoOTA.apk`, `re/host_apps/M-UPGRADE.dmg`, and `MidiSuite.apk`). None of these vendor files are required to build or flash `midi-revchoco`; `FootCtrl_051.fwsc`, `SincoOTA.apk`, and `M-UPGRADE.dmg` are archived under `re/` for reproducibility and factory-restore reference.
