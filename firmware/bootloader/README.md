# BR25 / AC636N Boot Chain & OTA Loaders

## Boot Sequence
1. **MaskROM (immutable silicon):** Initializes clocks and SPI flash controller, reads the JLFS root directory at `0x000000`, and loads `uboot.boot` (`0x00A0`, 3,660 B) into SRAM at `0x012000`.
2. **Stage-2 Bootloader (`uboot.boot`):**
   - Checks the `UPDATA_BEG` (`0x031AE0`) RAM handoff struct and `EXIF` (`0x03E000`) to see if an OTA reboot was requested.
   - In normal boot: configures SFC decryption with the chip's root key (`0x980F`), verifies `app_area_head` / `app.bin` CRC16, maps `app.bin` at `0x01E00120`, and jumps to `_start`.
   - In OTA boot: loads and executes the Phase-1-downloaded RAM OTA loader (`usb_hid_ota.bin` or `ble_app_ota.bin`).
3. **Phase-2 OTA Loaders (packed in `.ufw` via `ota.bin`):**
   - Stock `FootCtrl_051.fwsc` shipped a stripped `ota.bin` with only 7 loaders (missing `usb_hid_ota.bin`), making USB flashing impossible on stock firmware.
   - `midi-revchoco` packs the full BR25 SDK `ota.bin` (10 loaders, including both `usb_hid_ota.bin` at 25,270 B and `ble_app_ota.bin` at 58,418 B) into every `.ufw` via `tools/jlufw/repack.py`.

## Why `uboot.boot` Is Preserved From Stock
- On single-bank AC636N flash, `uboot.boot` is overwritten in place during Phase 2 OTA. A broken `uboot.boot` prevents booting into both the runtime app and OTA loaders, requiring physical access to the PCB's USB boot / UART pads to recover.
- Because `uboot.boot` already supports `USB_HID_UPDATA` (`usb_hid_ota.bin`) and `BLE_APP_UPDATA` (`ble_app_ota.bin`) via `update_mode_api_v2()`, preserving the verified stock `uboot.boot` while customizing the **runtime OTA bridge** (`chocolate_usb_ota.c`) and **bundled `ota.bin` loaders** gives reliable one-command USB + BLE flashing with zero brick risk.

## Power-On Safe-Mode OTA Rescue (Implemented)
Holding **Footswitch A (`PB03`)** while powering on the pedal triggers safe-mode OTA rescue in `firmware/src/chocolate_hw.c`:
- Samples `PB03` 8 consecutive times at boot; if held LOW across all 8 samples, sets `s_rescue_mode = 1`.
- Blinks **`UP`** on the 2× 7-segment display and fast-blinks the `PA00` status LED (150 ms period).
- Skips the 20 ms MIDI/ADC task, expression pedal ADC init, and footswitch event scanning while keeping **USB HID OTA (`4d4a:4155`, `/dev/hidraw0`)** and **BLE RCSP OTA (`0xAE00`)** fully active for unbrickable recovery via `make flash` or `make ble-flash`.
