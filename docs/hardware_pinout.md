# M-VAVE Chocolate / SINCO FootCtrl Hardware Pinout (AC636N / BR25)

All pins, electrical polarities, timings, and segment bit orders below were recovered directly from `FootCtrl_051` (`app.bin` mapped at `0x01E00120` in Ghidra).

## MCU & Boot Configuration
- **SoC:** Jieli AC636N (BR25 family, `pi32v2` 32-bit core, 256 KiB internal SPI flash)
- **Crystal:** 24 MHz external crystal (`TCFG_CLOCK_OSC_HZ = 24000000`), internal LRC (`OSC_TYPE_LRC`)
- **Reset / Boot (`isd_config.ini`):** `RESET=PB01_00_0` (long-press reset disabled so `PB01` is free as GPIO), `UTRX=PB05`, `SPI=2_3_0_0`, `VLVD=4`
- **MMIO Base Addresses (`br25.h`):**
  - `JL_PORTA = 0x001E5000`, `JL_PORTB = 0x001E5040`, `JL_PORTC = 0x001E5080`, `JL_PORTD = 0x001E50C0`
  - `JL_ADC = 0x001E3100`, `JL_UART1 = 0x001E2100`, `JL_IOMAP = 0x001E5100`, `JL_USB = 0x001E1800`
  - Stock `port_table[4]` in `FootCtrl_051`: `0x01E00B00`

## Complete GPIO & Peripheral Map

| Function | Pin | BR25 ID | Direction / Mode | Provenance in `FootCtrl_051` |
|---|---|---|---|---|
| **Footswitch A (SW0)** | `PB03` | `0x13` (19) | Input, pull-up, active-LOW | `0x01E168CC[0]`, scanned in `0x01E10C16` |
| **Footswitch B (SW1)** | `PB02` | `0x12` (18) | Input, pull-up, active-LOW | `0x01E168CC[1]`, A+B combo -> event 4 |
| **Footswitch C (SW2)** | `PA02` | `0x02` (2) | Input, pull-up, active-LOW | `0x01E168CC[2]` |
| **Footswitch D (SW3)** | `PA03` | `0x03` (3) | Input, pull-up, active-LOW | `0x01E168CC[3]`, C+D combo -> event 5 |
| **7-Seg Digit 0 EN (Right)** | `PB01` | `0x11` (17) | Output, active-HIGH common | `0x01E10C16` (`DAT_000135C8 == 0`) |
| **7-Seg Digit 1 EN (Left)** | `PB07` | `0x17` (23) | Output, active-HIGH common | `0x01E10C16` (`DAT_000135C8 == 1`) |
| **7-Seg Shift Clock (SRCLK)** | `PB05` | `0x15` (21) | Output, rising-edge latch (8 pulses/digit) | `0x01E10C16` |
| **7-Seg Shift Data (SER)** | `PB06` | `0x16` (22) | Output, active-LOW segment bit | `0x01E10C16` (`((1 << (digit*8+bit)) & disp) == 0`) |
| **Status / BLE LED** | `PA00` | `0x00` (0) | Output, active-HIGH (blink 400 ms / solid) | `0x01E10C16` |
| **Expression Pedal / TRS MIDI** | `PC02` | `0x22` (34) | Dual-mode: `AD_CH_PC2` (ch 10) OR `UART1` | `0x01E10B0E` & `0x01E10C16` |
| **USB D+ / D-** | `DP`/`DM` | `USB0` | Full-Speed USB device | `0x01E136A6` |

## 2× 7-Segment Display Bit Order & Font Table
Driven by an 8-bit serial-in shift register (`PB05` clock, `PB06` active-LOW data) multiplexed across Digit 0 (`PB01`, right char = low byte) and Digit 1 (`PB07`, left char = high byte) every 5 ms (100 Hz per digit).

- `bit 0 (0x01)` = **d** (bottom)
- `bit 1 (0x02)` = **e** (bottom-left)
- `bit 2 (0x04)` = **c** (bottom-right)
- `bit 3 (0x08)` = **b** (top-right)
- `bit 4 (0x10)` = **g** (middle)
- `bit 5 (0x20)` = **dp** (decimal point)
- `bit 6 (0x40)` = **a** (top)
- `bit 7 (0x80)` = **f** (top-left)

Stock font tables in `FootCtrl_051`:
- Digits `'0'..'9'` @ `0x01E16784`: `0xCF, 0x0C, 0x5B, 0x5D, 0x9C, 0xD5, 0xD7, 0x4C, 0xDF, 0xDD`
- Letters `'A'..'Z'` @ `0x01E169F8`: `0xDE, 0x97, 0xC3, 0x1F, 0xD3, 0xD2, 0xDD, 0x96, 0x04, 0x0D, 0x00, 0x83, 0x00, 0x16, 0x17, 0xDA, 0xDC, 0x12, 0xD5, 0x93, 0x07, 0x00, 0x00, 0x00, 0x9C, 0x00`

## Footswitch & Expression Pedal Timings (from `0x01E10C16`)
- **Scan rate:** 5 ms
- **Debounce:** 4 ticks = 20 ms
- **Long press:** 200 ticks = 1000 ms
- **Combos:** `A + B` -> Bank Down (event 4); `C + D` -> Bank Up (event 5)
- **Expression pedal (`AD_CH_PC2` = 10):** 10-bit ADC (`0..1023`), hysteresis `±4`, 10-sample settle, mapped to `0x7F - (adc >> 3)` (MIDI CC `0..127`).
