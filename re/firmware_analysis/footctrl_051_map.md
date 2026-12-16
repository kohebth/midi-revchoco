# `FootCtrl_051` Static Reverse-Engineering Map

Target binary: decrypted `img0/app.bin` from `FootCtrl_051.fwsc` (146,716 bytes / `0x23D1C`), mapped at `0x01E00120` in Ghidra (`pi32v2` LE). Full container metadata is in [`stock_051_manifest.json`](stock_051_manifest.json).

## Memory & Entry Layout (Stock `FootCtrl_051`)
- **Code/RODATA (`app.bin`):** `0x01E00120` (`_start` entry point)
- **RAM layout (from `_start`):** `SP = 0x00011200`, `.data @ 0x00011200`, `.bss @ 0x00011F60`, `.data_code @ 0x00015F80`
- **SFC root key:** `0x980F` (`38927`)
- **Boot config (`isd_config.ini`):** `SPI=2_3_0_0`, `UTRX=PB05`, `RESET=PB01_00_0`, `VLVD=04000000`

## Key Recovered Symbols & Tables

| Address | Name / Role | Provenance |
|---|---|---|
| `0x01E00B00` | `port_table[4]` (`JL_PORTA..D`: `0x1E5000`, `0x1E5040`, `0x1E5080`, `0x1E50C0`) | Direct MMIO literal scan |
| `0x01E00816` | `gpio_get_port_reg(pin)` -> `JL_PORTx*` | XREF to `0x01E00B00` |
| `0x01E00A04` | `gpio_direction_output(pin, val)` | Called in `0x01E10C16` |
| `0x01E00AC6` | `gpio_read(pin)` | Called in `0x01E10C16` switch loop |
| `0x01E1099C` | `vm_preset_load_or_default(flag)` — VM struct `0x744` B @ `0x00015186`, magic `0x3AA3` | Called by `midi_route_state_machine` |
| `0x01E10B0E` | `trs_mode_switch(mode)` — `0`: `AD_CH_PC2` (ch 10) ADC; `1`: `UART1` (`0x1E2100`) on `PC02` | Decompiled in Ghidra |
| `0x01E10C16` | `hw_scan_5ms()` — 7-seg shift-reg multiplex (`PB01`/`PB07`/`PB05`/`PB06`), `PA00` LED, `AD_CH_PC2` pedal, 4-switch debounce/long-press/combos | Registered at 5 ms in `0x01E124AC` |
| `0x01E11106` | `display_set_chars(left, right, blink)` — writes 16-bit glyph mask to `0x00013502` | Called by mode init handlers |
| `0x01E11198` | `timer_10ms()` — Tuner/UI update timer | Registered at 10 ms in `0x01E124AC` |
| `0x01E12376` | `midi_route_state_machine()` — main application startup | `app_info` @ `0x01E165B0` |
| `0x01E12574` | `midi_route_event_handler()` — BT/HCI/system event handler | `app_info` @ `0x01E165B0` |
| `0x01E165B0` | `application_operation` struct for `"midi_route"` (`0x01E167B9`) | String XREF |
| `0x01E16784` | 7-segment digit font table `'0'..'9'` (10 bytes) | Indexed by `0x01E11106` |
| `0x01E168CC` | Footswitch GPIO table `uint32_t[4]` = `{PB03, PB02, PA02, PA03}` | Indexed by `0x01E10C16` |
| `0x01E169F8` | 7-segment letter font table `'A'..'Z'` (26 bytes) | Indexed by `0x01E11106` |
| `0x01E16AF4` | 12-mode init function pointer table (`0x01E11C72`..`0x01E11D18`) | Dispatched in `0x01E10C16` |
| `0x01E16B24` | 12-mode event handler pointer table (`0x01E112FE`..`0x01E11BC2`) | Dispatched in `0x01E10C16` |

## Embedded `ota.bin` Loader Comparison (Why Stock Cannot Flash Over USB)

| Loader | Stock `FootCtrl_051.fwsc` (7 loaders) | BR25 SDK `ota.bin` (10 loaders, used by `midi-revchoco`) |
|---|---|---|
| `ble_app_ota.bin` | Present | Present (58,418 B) |
| `usb_hid_ota.bin` | **Missing** | **Present (25,270 B, `4d4a:4155`)** |
| `edr_ota2.bin`, `ble_ota.bin`, `uart_update.bin`, `uart_user.bin`, `sd_*`, `usb_update2.bin`, `usb_sec_ota.bin` | Partial (6 others) | Full set (8 others) |

## Reproducing the Ghidra Analysis
All headless scripts used to recover the above map are under [`tools/ghidra/`](../../tools/ghidra/). Load a decrypted `app.bin` at `0x01E00120` with the `ghidra-jieli` `pi32v2` language module and run `SurveyFootCtrl.java`, `MapRamAndSurvey.java`, `DecompileSincoInit.java`, `DecompileTimersAndGpio.java`, and `Find7SegFont.java`.
