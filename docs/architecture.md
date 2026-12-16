# Architecture & Memory Map

## System Overview
`midi-revchoco` runs on the **Jieli AC636N (BR25 family, `pi32v2` 32-bit core, 256 KiB internal SPI flash, ~135 KiB usable SRAM)** on top of Jieli's official `fw-AC63_BT_SDK` (trimmed with Classic BT/EDR and UART0 debug disabled).

### Firmware Module Responsibilities
| Module | Execution Context | Responsibility |
|---|---|---|
| `firmware/src/chocolate_hw.c` | 5 ms `sys_hi_timer` ISR + 20 ms `app_core` `sys_timer` | 100 Hz/digit 7-segment shift-register scan, `PA00` status LED blink/solid, 4-switch debounce/long-press/combo engine (ISR -> lock-free ring buffer), `PC02` (`AD_CH_PC2`) expression pedal ADC sampling, MIDI dispatch |
| `firmware/src/chocolate_usb_midi.c` | `app_core` task + USB EP1 OUT ISR | USB MIDI 1.0 composite class (Interfaces 1 & 2, EP1 Bulk IN/OUT 64 B) + unified `chocolate_midi_send_*()` router (USB MIDI + BLE MIDI) |
| `firmware/src/chocolate_usb_ota.c` | USB EP4 OUT ISR + 20 ms `app_core` `sys_timer` | 64-byte `JL`..`0xED` Custom HID OTA framing on Interface 0 (EP4 Int), ISR ring buffer -> `rcsp_init()` + `rcsp_dev_select_v1(RCSP_HID)` -> `USB_HID_UPDATA` |
| `ble_trans.c` / `ble_trans_profile.h` (SDK patch) | `btstack` / `rcsp_task` | BLE MIDI service (`03b80e5a-...` / `7772e5db-...`), BLE RCSP OTA service (`0xAE00`, `ae01`/`ae02`), connection LED callback |

---

## Memory Partitions (Verified on `ChocolateFW_004`)

### 256 KiB SPI Flash (`0x000000`–`0x03FFFF`, single-bank)
`.ufw` images contain both `img0` (4 KiB sector-aligned) and `img1` (256 B page-aligned). Ranges below show `img0` (`img1` differences in parentheses):

| Flash Range | Size | Partition | Contents |
|---|---|---|---|
| `0x000000`–`0x000FFF` | 4 KiB | **Boot / Dir** | JLFS root directory, `uboot.boot` (`0x00A0`–`0x0EEB`), `isd_config.ini` (`0x0EEC`–`0x0F4E`) |
| `0x001000`–`0x022753` | 133.8 KiB | **App Area (used)** | `app_dir_head`, `app.bin` (`0x212D4` = 135,892 B), `cfg_tool.bin` (864 B); SFC-encrypted with root key `0x980F` |
| `0x022754`–`0x025FFF` | 14.2 KiB (11.2 KiB in `img1`) | **App Area (free)** | Remaining code/rodata headroom inside `PRCT` (`0x000000`–`0x025FFF` / `0x025400`) |
| `0x026000`–`0x03CFFF` | 92 KiB (98.75 KiB in `img1`) | **`VM`** | Jieli Virtual Memory key-value store (BLE bonds, persistent user config) |
| `0x03D000`–`0x03DFFF` | 4 KiB | **`BTIF`** | Factory Bluetooth MAC & RF trim (`0x03DF00` in `img1`) |
| `0x03E000`–`0x03EFFF` | 4 KiB | **`EXIF`** | OTA handoff parameters (`0x03EF00` in `img1`) |
| `0x03F000`–`0x03FFFF` | 4 KiB | **`key_mac`** | Protected factory key/MAC sector (`0x03FF00`, 256 B in `img1`) |

### Internal SRAM (`0x010000`–`0x031AE0`, 134.7 KiB usable)

| RAM Range | Size | Section | Purpose |
|---|---|---|---|
| `0x010000`–`0x0109BF` | 2,496 B | `.mmu_tlb` | Flash cache / MMU translation table |
| `0x0109C0`–`0x0109FF` | 64 B | `.boot_info` | Bootloader handoff struct |
| `0x010A00`–`0x0111FF` | 2,048 B | `.irq_stack` | Interrupt stack |
| `0x011200`–`0x01202F` | 3,632 B | `.data` | Initialized globals |
| `0x012040`–`0x014863` | 10,276 B | `.bss` | Zero-initialized globals (USB DMA, BLE/RCSP, ring buffers) |
| `0x014880`–`0x0163EF` | 7,024 B | `.data_code` | RAM-resident code (SFC/IRQ hot routines) |
| `0x016400`–`0x01748B` | 4,236 B | `.vir_timer` + `.overlay_*` | Timers & audio overlay |
| `0x01748C`–`0x031ADF` | ~105.6 KiB | **Heap + Task Stacks** | Free dynamic RAM (`zalloc`/`malloc`, RTOS stacks) |
| `0x031AE0`+ | — | `UPDATA_BEG` | Reserved OTA handoff & MaskROM RAM |

## Dual-Transport Safety Model
- At boot, `rcsp_init()` defaults to `RCSP_BLE` (`0xAE00`), keeping BLE OTA reachable even if USB is unplugged or misconfigured.
- Sending the USB HID preparation reset frame (`JL 00 00 00 01 01 ED`) on Interface 0 switches RCSP to `RCSP_HID` (`USB_HID_UPDATA`), runs 2-phase single-bank OTA (`usb_hid_ota.bin` -> full flash), and reboots.
