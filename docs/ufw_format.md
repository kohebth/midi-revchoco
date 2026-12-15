# FootCtrl_051.fwsc: container format (verified)

Everything marked **verified** is checked by `tools/jlufw` (`python3 -m jlufw verify`, 17/17 CRCs)
and by `python3 -m unittest discover -s jlufw/tests -t .` (run from `tools/`).

## Device and chip
| Item | Value | Status |
|---|---|---|
| USB | `4353:4b4d` "Jieli Technology / SINCO", full-speed, HID + Audio Control + MIDI Streaming | observed (lsusb) |
| Chip | AC636N (BR25 family, pi32v2 core) | pid string `AC636N_TRANS` + jielie chip table |
| Flash | 256 KiB (image 0 `flash_size` = 0x3F000 + 4 KiB `key_mac`) | verified header field |
| SDK | AC63 BT SDK, "TRANS" (spp_and_le / data-transfer) app, `isd_config SPI=2_3_0_0`, BT controller build `BTCTRLER-@20210611-$071ffa2` | strings |
| App name | `FootCtrl_051`; vendor tag `JLAISDKsincoaudio` | strings in app.bin |

## Ciphers
* **Header key:** JLFS flash header and file entries are each 32 bytes, scrambled with `enc_crypt(key=0xFFFF)`.
* **Integrity:** CRC16-CCITT (poly 0x1021, init 0) protects every header.
* **App area:** scrambled with the SFC cipher, using `block_key = root ^ (addr >> 2)` over 32-byte blocks, where `addr` is relative to the app-area start (`app_dir_head`).
  * **root = 0x980F** (verified: unique key giving an `app_area_head` entry with a valid CRC, and data CRCs match).
  * The root key is chip/customer specific. Another unit with a different chip key would show a different root. The tool brute-forces it, which takes about 7 s.
  * Pitfall: because CRC and keystream are both linear, other keys (for example 0x2D34) also give CRC-valid garbage headers. The name check is mandatory.
* **uboot.boot:** BANKCB. The header and data are each scrambled with 0xFFFF. bank0 CRC is verified.
  * The payload is LZ4 with a 32 KiB dictionary at 0x110000 (the BR25 mask ROM), so inflating it needs a ROM dump. We keep the stock uboot, so this is not needed.

## Container layout (file offsets)
| Range | Contents | Status |
|---|---|---|
| 0x000000–0x000414 | UFW outer header. Decoded with 0xFFFF it gives `u16 834e, u16 a806, u32 0x77240 (=length up to trailer), …, "AC636N"`. The rest is not decoded | **unknown**, needed only for building OTA files |
| 0x000414 | JLFS image 0: flash header, `uboot.boot`, `isd_config.ini`, `app_dir_head` (+0x1000), `key_mac` @flash 0x3F000 | verified |
| 0x001414–0x0255B0 | image 0 app area (app_area_head, app.bin, cfg_tool.bin) | verified |
| 0x027234 | OTA loader directory (unencrypted JLFS list, index counts 0..6): edr_ota2, uart_update, ble_ota, sd_update2, usb_update2, ble_app_ota, uart_user | verified CRCs |
| 0x051D74 | JLFS image 1: same uboot/app (app.bin CRC identical), but `block_align=1` and VM at 0x25400, key_mac 0x100 @0x3FF00 | verified |
| 0x077174–0x077238 | 0xC4 bytes of unknown data, likely a signature or hash for the OTA auth | **unknown** |
| 0x077244 | `JLUFW` trailer | observed |

## Image 0 app area (flash map)
| Entry | Offset | Size | Meaning |
|---|---|---|---|
| app_area_head | entry 0x01E00120 | 0x2419C | entry point VA; data CRC over the area |
| app.bin | app+0x120 → **VA 0x01E00120** | 0x23D1C | code, mapped at SFC base 0x01E00000 |
| cfg_tool.bin | app+0x23E3C | 0x360 | SDK cfg-tool block (BT name list `AC696X_1..20`, etc.) |
| PRCT | flash 0x0–0x26000 | | protected area |
| VM | flash 0x26000 | 0x17000 | settings and presets storage (not in the OTA file, device-specific) |
| BTIF / EXIF | flash 0x3D000 / 0x3E000 | 0x1000 each | BT info / extra info |
| key_mac | flash 0x3F000 | 0x1000 | chip key and MAC (device-specific) |

## Interesting app.bin locations (app.bin file offset → VA = 0x01E00120 + off)
| What | app.bin off | VA |
|---|---|---|
| USB device descriptor (`12 01 10 01 … 53 43 4d 4b …`, VID 0x4353, PID 0x4B4D) | 0x1683C | 0x01E1695C |
| HID report descriptor, 297 bytes (matches lsusb `wDescriptorLength 297`): touch digitizer (ID 1), keyboard (ID 3), mouse (ID 4), consumer control (ID 6) | 0x16AB8 | 0x01E16BD8 |
| UTF-16 strings `USB-Midi`, `SINCO`, `Jieli Technology` | see `strings -el` | |
| Task names `midi_route`, `rcsp_task`, `multi_conn`, `ble device` | | |

## isd_config.ini (SYS_CFG_PARAM)
`SPI=2_3_0_0`, `UTRX=PB05` (debug UART TX), `RESET=PB01_00_0` (long-press reset pin PB01), `UPDATE_JUMP`, `VLVD=4`.
These are preceded by a 34-byte opaque prefix that is not decoded yet.
