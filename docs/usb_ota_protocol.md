# SINCO / Jieli USB OTA Protocol (Verified from `M-UPGRADE.dmg`)

Every byte layout, constant, and test vector below was extracted directly from
`M-UPGRADE.app/Contents/MacOS/upgrade_core` (Mach-O x86_64 slice, unstripped C++ symbols).

---

## Stage 1: Runtime USB MIDI (`4353:4b4d`, `/dev/snd/midiC*D*`)

### 1.1 SysEx 7-bit Bitstream Codec (`MidiProtocol::encode` / `decode`)
- Raw 8-bit packet bytes are packed into 7-bit MIDI data bytes LSB-first:
  - For each input byte `b`: `acc |= b << bits; bits += 8`; while `bits >= 7`: emit `acc & 0x7F`, `acc >>= 7`, `bits -= 7`.
  - After all input bytes: if `bits > 0`, emit `acc & 0x7F`.
- Wrapped with `0xF0` prefix and `0xF7` suffix.
- `decode` reverses this and rejects any payload byte `>= 0x80` or nonzero leftover bits.

### 1.2 Packet Framing (`MidiProtocol::packet`)
```text
[0x00, 0x59, cmd, len_lo, len_mid, len_hi, payload..., checksum]
```
- `len` is 24-bit little-endian `len(payload)`.
- `checksum = (~sum(payload)) & 0xFF` (`0xFF` when payload is empty).

### 1.3 Commands
| Action | Wire bytes | Notes |
|---|---|---|
| Identity query | `encode(packet(0x11, b""))` = `F0 00 32 23 02 00 00 7E 03 F7` | Device replies with 34-byte (`0x22`) decoded packet: `00 59 11 1B 00 00 <25-byte name/info> <2 bytes> <checksum>` where `sum(payload) + checksum == 0xFF (mod 256)`. |
| Enter upgrade mode | `F0 22 24 35 7F F7` | Literal 6-byte SysEx (`0x352422f0`, `0xf77f`). Triggers reboot into Jieli USB HID OTA mode (`4d4a:4155`) or MIDI bootloader. |

---

## Stage 2: Jieli USB HID OTA (`4d4a:4155`, Interface 0, `/dev/hidraw*`)

### 2.1 USB Device Match (`MacHid::devices`)
- `idVendor = 0x4D4A`
- `idProduct = 0x4155`
- `bInterfaceNumber = 0`
- Report size: 64 bytes (`0x40`). On Linux `hidraw`, `write()` prepends report ID `0x00` when writing 64-byte reports if the descriptor has no numbered reports (65 bytes total: `0x00 + 64-byte report`).

### 2.2 HID Frame Transport (`HidTransport::send` / `receive`)
```text
[0x4A, 0x4C, (channel << 4), 0x00, len_hi, len_lo, sub_type, payload..., 0xED]
```
- `len = len(payload) + 1` (16-bit big-endian, includes `sub_type`).
- Single-report frame when `len(payload) <= 56` (`0x38`): 7-byte header + payload + `0xED`, zero-padded to 64 bytes.
- Multi-report frame when `len(payload) > 56`:
  - First 64-byte report: 7-byte header + first 57 (`0x39`) bytes of payload.
  - Subsequent 64-byte reports: remaining payload bytes + `0xED`, chunked in 64-byte slices (last slice zero-padded to 64 bytes).

### 2.3 RCSP Packet Framing (`rcspCommand`, `rcspResponse`, `parseRcsp`)
- Prefix: `FE DC BA`
- Trailer: `EF`
- **Command** (`is_cmd=1`, `need_resp=1` -> flags `0xC0`; `need_resp=0` -> `0x80`):
  `FE DC BA <flags> <opcode> <body_len_be16> <sn> <payload...> EF`
  where `body_len = 1 + len(payload)`.
- **Response** (`is_cmd=0` -> flags `0x00`):
  `FE DC BA 0x00 <opcode> <body_len_be16> <status> <sn> <payload...> EF`
  where `body_len = 2 + len(payload)`.

### 2.4 RCSP Authentication (`authEncrypt`, SAFER+ / Bluetooth E1)
- `AUTH_ADDRESS = bytes.fromhex("112233332211")` (6 bytes)
- `AUTH_LINK_KEY = bytes.fromhex("06775F87918DD423005DF1D8CF0C142B")` (16 bytes)
- `addConstants = [0xE9, 0xDF, 0xB3, 0x95]`, `xorConstants = [0xE5, 0xC1, 0xA7, 0x83]`
- SAFER+ `exp_tab[i] = 45^i mod 257` (`& 0xFF`), `log_tab[exp_tab[i]] = i`.
- Golden self-test vector (`JieliHidOta::protocolSelfTest`):
  `authEncrypt(bytes(range(16))) == bytes.fromhex("E5807E887BDE07630B4D0E715B3E8991")`

### 2.5 Full HID OTA Sequence (`JieliHidOta::upgradeFirmware`)
1. **HID Prep Reset:** send empty payload on `channel=0, sub_type=1` (`4A 4C 00 00 00 01 01 ED`). Expect reply on `channel=1`.
2. **RCSP Auth Reset:** send `FE DC BA C0 06 00 02 00 01 EF` on `channel=2, sub_type=0`. Sleep 50 ms (`0x02FAF080` ns).
3. **Host Challenge:** generate 16 random bytes `R`, send `0x00 + R` on `channel=2, sub_type=0`.
4. **Verify Device Ciphertext:** receive `0x01 + C` on `channel=2`; verify `C == authEncrypt(R)`.
5. **Confirm Device:** send `02 70 61 73 73` (`\x02pass`) on `channel=2, sub_type=0`.
6. **Reverse Auth:** receive `0x00 + R_dev` (17 bytes); reply `0x01 + authEncrypt(R_dev)` on `channel=2, sub_type=0`; expect `02 70 61 73 73`.
7. **RCSP `0xE1` (sn=1, empty):** device returns 6 bytes: `be32(offset), be16(length)` pointing to the firmware identity slice inside the `.fwsc` file.
8. **RCSP `0xE2` (sn=2, `fw[offset:offset+length]`):** device returns `b"\x00"` if firmware is accepted.
9. **RCSP `0xE3` (sn=3, empty):** enter update mode.
10. **Transfer Loop (30 s inactivity timeout):**
    - Receive `0xE5` command (`be32(offset), be16(length)` where `length < 0xFFF5`): reply with `rcspResponse(0xE5, sn, fw[offset:offset+length], status=0)` on `channel=2, sub_type=0`.
    - Receive `0xE8` command (update status/reboot): reply `rcspResponse(0xE8, sn, b"", status=0)`.
    - When HID disconnects after `>= 1` `0xE5` block has been sent, treat transfer as complete and wait for device reboot back to `4353:4b4d`.
