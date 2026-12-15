"""Standalone Jieli AC636N (BR25) .ufw container builder (pure Python).

Builds a complete, CRC-verified single-bank .ufw directly from open SDK files
(app.bin, uboot.boot, cfg_tool.bin, ota.bin) with zero dependency on any
proprietary vendor .fwsc template.
"""
from __future__ import annotations

import struct
from typing import Optional

from .jlcrypt import HEADER_KEY, crc16, enc_crypt, sfc_crypt
from .jlfs import ENTRY_SIZE, FileEntry

# Default BR25 / AC636N board TLV records for M-VAVE Chocolate (PB01 reset disabled, PB05 UTRX)
DEFAULT_ISD_CONFIG_TLVS = (
    b"\x07SPI\x002_3_0_0"
    b"\x04UTRX\x00PB05"
    b"\tRESET\x00PB01_00_0"
    b"\x04UPDATE_JUMP\x00\x00\x00\x00\x00"
    b"\x04VLVD\x00\x04\x00\x00\x00"
)

# 34-byte isd_config.ini prefix (matches standard BR25 SDK header)
DEFAULT_ISD_PREFIX = bytes.fromhex(
    "203413d65997fa2e6f41768928f01eb81c4bb54a24a58a869e094c5757a3f8221d1c"
)


def _pack_entry(e: FileEntry) -> bytes:
    name = e.name.encode("latin1")[:15]
    name_padded = name + b"\x00" + b"\xff" * (16 - len(name) - 1)
    body = struct.pack("<HIIBBH16s", e.data_crc, e.offset, e.size, e.attr, e.resvd, e.index, name_padded)
    hcrc = crc16(body)
    return struct.pack("<H", hcrc) + body


def _pack_flash_header(
    flash_size: int,
    align_unit: int,
    pid: str = "AC636N_TRANS",
    vid: bytes = b"0.01",
    burner: int = 0x0220,
    fs_ver: int = 3,
    opt: int = 0xA4,
) -> bytes:
    """Build the 32-byte encrypted JLFS root header (vid & pid are plaintext on flash)."""
    vid4 = vid[:4].ljust(4, b"\x00")
    pid16 = pid.encode("latin1")[:16].ljust(16, b"\x00")
    ks = enc_crypt(bytes(ENTRY_SIZE), HEADER_KEY)

    plain = bytearray(ENTRY_SIZE)
    struct.pack_into("<H", plain, 2, burner)
    # vid (4..8) and pid (16..32) appear plaintext in the on-flash raw bytes
    for i in range(4):
        plain[4 + i] = vid4[i] ^ ks[4 + i]
    struct.pack_into("<IBBBB", plain, 8, flash_size, fs_ver, align_unit, opt, 0)
    for i in range(16):
        plain[16 + i] = pid16[i] ^ ks[16 + i]

    hcrc = crc16(bytes(plain[2:ENTRY_SIZE]))
    struct.pack_into("<H", plain, 0, hcrc)
    return enc_crypt(bytes(plain), HEADER_KEY)


def _build_jlfs_image(
    app_bin: bytes,
    uboot_boot: bytes,
    cfg_tool_bin: bytes,
    isd_config_bin: bytes,
    root_key: int,
    *,
    flash_size: int,
    align_unit: int,
    prct_size: int,
    vm_off: int,
    vm_size: int,
    btif_off: int,
    exif_off: int,
    key_mac_off: int,
    key_mac_size: int,
    pid: str = "AC636N_TRANS",
) -> bytes:
    """Build one complete JLFS image (img0 with 4 KiB align, or img1 with 256 B align)."""
    uboot_off = 0x00A0
    isd_off = uboot_off + len(uboot_boot)
    app_off = 0x1000
    if isd_off + len(isd_config_bin) > app_off:
        raise ValueError(
            f"uboot.boot ({len(uboot_boot)}) + isd_config.ini ({len(isd_config_bin)}) exceeds 0x1000 boot area"
        )

    # Bank header (16B) and bank0 body are each encrypted independently with HEADER_KEY from offset 0
    uboot_enc = enc_crypt(uboot_boot[:16], HEADER_KEY) + enc_crypt(uboot_boot[16:], HEADER_KEY)

    out = bytearray(b"\xff" * prct_size)
    out[0x00:0x20] = _pack_flash_header(flash_size, align_unit, pid=pid)

    root_entries = [
        FileEntry(0, crc16(uboot_boot), uboot_off, len(uboot_boot), 0x40, 0x00, 0x0000, "uboot.boot"),
        FileEntry(0, crc16(isd_config_bin), isd_off, len(isd_config_bin), 0x02, 0xFF, 0x0000, "isd_config.ini"),
        FileEntry(0, 0xFFFF, app_off, 0xFFFFFFFF, 0x81, 0xFF, 0x0000, "app_dir_head"),
        FileEntry(0, 0xFFFF, key_mac_off, key_mac_size, 0x12, 0x01, 0xFFFF, "key_mac"),
    ]
    for idx, e in enumerate(root_entries, start=1):
        out[idx * ENTRY_SIZE:(idx + 1) * ENTRY_SIZE] = enc_crypt(_pack_entry(e), HEADER_KEY)

    out[uboot_off:uboot_off + len(uboot_enc)] = uboot_enc
    out[isd_off:isd_off + len(isd_config_bin)] = isd_config_bin

    # Build app area (plaintext before SFC encryption)
    app_rel_off = 0x0120  # -> VA 0x01E00120
    cfg_rel_off = app_rel_off + len(app_bin)
    area_size = cfg_rel_off + len(cfg_tool_bin)
    if app_off + area_size > prct_size:
        raise ValueError(
            f"app.bin ({len(app_bin):#x}) + cfg_tool.bin ({len(cfg_tool_bin):#x}) "
            f"exceeds PRCT slot ({prct_size - app_off - app_rel_off:#x} available)"
        )

    area = bytearray(b"\xff" * area_size)
    area[app_rel_off:app_rel_off + len(app_bin)] = app_bin
    if cfg_tool_bin:
        area[cfg_rel_off:cfg_rel_off + len(cfg_tool_bin)] = cfg_tool_bin

    app_entries = [
        FileEntry(0, crc16(app_bin), app_rel_off, len(app_bin), 0x82, 0xFF, 0x0000, "app.bin"),
        FileEntry(0, crc16(cfg_tool_bin), cfg_rel_off, len(cfg_tool_bin), 0x82, 0xFF, 0x0000, "cfg_tool.bin"),
        FileEntry(0, 0xFFFF, vm_off, vm_size, 0x12, 0x80, 0x0000, "VM"),
        FileEntry(0, 0xFFFF, 0, prct_size, 0x92, 0x82, 0x0000, "PRCT"),
        FileEntry(0, 0xFFFF, btif_off, 0x1000, 0x92, 0x81, 0x0000, "BTIF"),
        FileEntry(0, 0xFFFF, exif_off, 0x1000, 0x92, 0x81, 0x0001, "EXIF"),
    ]
    for idx, e in enumerate(app_entries, start=1):
        area[idx * ENTRY_SIZE:(idx + 1) * ENTRY_SIZE] = _pack_entry(e)

    head_crc = crc16(bytes(area[ENTRY_SIZE:area_size]))
    head = FileEntry(0, head_crc, 0x01E00120, area_size, 0x83, 0xFF, 0x0000, "app_area_head")
    area[0:ENTRY_SIZE] = _pack_entry(head)

    out[app_off:app_off + area_size] = sfc_crypt(bytes(area), root_key, 0)
    return bytes(out)


def build_ufw(
    app_bin: bytes,
    uboot_boot: bytes,
    ota_bin: bytes,
    cfg_tool_bin: bytes = b"",
    *,
    root_key: int = 0x980F,
    pid: str = "AC636N_TRANS",
    chip: str = "AC636N",
    isd_config_bin: Optional[bytes] = None,
) -> bytes:
    """Build a standalone AC636N (BR25) .ufw container ready for USB HID / BLE OTA."""
    isd = isd_config_bin if isd_config_bin is not None else (DEFAULT_ISD_PREFIX + DEFAULT_ISD_CONFIG_TLVS)

    img0 = _build_jlfs_image(
        app_bin, uboot_boot, cfg_tool_bin, isd, root_key,
        flash_size=0x3F000, align_unit=0x10, prct_size=0x26000,
        vm_off=0x26000, vm_size=0x17000, btif_off=0x3D000, exif_off=0x3E000,
        key_mac_off=0x3F000, key_mac_size=0x1000, pid=pid,
    )
    img1 = _build_jlfs_image(
        app_bin, uboot_boot, cfg_tool_bin, isd, root_key,
        flash_size=0x3FF00, align_unit=0x01, prct_size=0x25400,
        vm_off=0x25400, vm_size=0x18B00, btif_off=0x3DF00, exif_off=0x3EF00,
        key_mac_off=0x3FF00, key_mac_size=0x0100, pid=pid,
    )

    ota_alsz = (len(ota_bin) + 0x1F) & ~0x1F
    ota_padded = ota_bin.ljust(ota_alsz, b"\xff")

    trailer = bytearray(0x40)
    trailer[0x30:0x35] = b"JLUFW"
    trailer_bytes = bytes(trailer)

    # Outer entries: img0 (0x0000), ota.bin (0x0064), img1 (0x0020), JLUFW trailer (0x00FF)
    items = [
        (0x0000, 0, img0, img0),
        (0x0064, 1, ota_bin, ota_padded),
        (0x0020, 2, img1, img1),
        (0x00FF, 3, trailer_bytes, trailer_bytes),
    ]
    nent = len(items)

    out = bytearray(b"\xff" * 0x400)
    cur = 0x400
    for idx, (typ, res, raw_for_crc, padded) in enumerate(items):
        ent = bytearray(0x50)
        struct.pack_into("<HHHHIII", ent, 0, typ, res, crc16(raw_for_crc), 0, cur, len(raw_for_crc), len(padded))
        out[0x40 + idx * 0x50:0x40 + (idx + 1) * 0x50] = enc_crypt(bytes(ent), HEADER_KEY)
        out += padded
        cur += len(padded)

    hdr = bytearray(0x40)
    bcrc = crc16(bytes(out[0x40:0x40 + nent * 0x50]))
    struct.pack_into("<HIHHHH", hdr, 2, bcrc, len(out), nent, 0x0004, 0x0200, 0x0000)
    chip_b = chip.encode("latin1")[:16]
    hdr[16:16 + len(chip_b)] = chip_b
    hcrc = crc16(bytes(hdr[2:]))
    struct.pack_into("<H", hdr, 0, hcrc)
    out[0:0x40] = enc_crypt(bytes(hdr), HEADER_KEY)
    return bytes(out)
