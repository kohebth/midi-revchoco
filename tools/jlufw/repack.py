"""Repack a custom app.bin into a verified Jieli .ufw template (pure Python).

Preserves the stock uboot.boot, isd_config.ini, ota.bin loaders, script.ver,
and chip root key, while replacing app.bin inside both img0 (4 KiB align) and
img1 (256 B align), updating all JLFS and outer UFW CRCs.
"""
from __future__ import annotations

import struct
from typing import Optional

from .jlcrypt import HEADER_KEY, crc16, enc_crypt, sfc_crypt
from .jlfs import ENTRY_SIZE, FileEntry, parse_entry
from .ufw import parse_ufw, unpack_fwsc


def _pack_entry(e: FileEntry) -> bytes:
    name = e.name.encode("latin1")[:15]
    name_padded = name + b"\x00" + b"\xff" * (16 - len(name) - 1)
    body = struct.pack("<HIIBBH16s", e.data_crc, e.offset, e.size, e.attr, e.resvd, e.index, name_padded)
    hcrc = crc16(body)
    return struct.pack("<H", hcrc) + body


def _rebuild_image(img_blob: bytes, new_app: bytes, root_key: int) -> bytes:
    """Replace app.bin inside a single JLFS image (img0 or img1) without changing
    its total padded container size."""
    out = bytearray(img_blob)
    # Locate app_dir_head offset from top-level entries
    app_off = None
    for i in range(1, 16):
        plain = enc_crypt(bytes(out[i * ENTRY_SIZE:(i + 1) * ENTRY_SIZE]), HEADER_KEY)
        e = parse_entry(plain)
        if e.name == "app_dir_head":
            app_off = e.offset
            break
    if app_off is None:
        raise ValueError("app_dir_head not found in JLFS image")

    # Decrypt existing app_area entries to grab cfg_tool.bin and special areas
    entries: list[FileEntry] = []
    raw_entry_plains: list[bytes] = []
    pos = 0
    while pos < 0x120:
        plain = sfc_crypt(bytes(out[app_off + pos:app_off + pos + ENTRY_SIZE]), root_key, pos)
        if crc16(plain[2:]) != struct.unpack_from("<H", plain)[0]:
            break
        entries.append(parse_entry(plain))
        raw_entry_plains.append(plain)
        pos += ENTRY_SIZE
        if entries[-1].index != 0:
            break

    head = entries[0]
    app_e = next(e for e in entries if e.name == "app.bin")
    cfg_e = next((e for e in entries if e.name == "cfg_tool.bin"), None)
    cfg_data = b""
    if cfg_e is not None:
        cfg_raw = bytes(out[app_off + cfg_e.offset:app_off + cfg_e.offset + cfg_e.size])
        cfg_data = sfc_crypt(cfg_raw, root_key, cfg_e.offset)

    # Preserve any resource block (e.g. config.dat / JCRT) immediately following old app_area_head
    old_area_size = head.size
    tail_raw = bytes(out[app_off + old_area_size:])
    tail_dec = sfc_crypt(tail_raw, root_key, old_area_size)
    # Trim trailing raw 0xFF (unencrypted erased flash) from tail_raw
    raw_end = len(tail_raw)
    while raw_end > 0 and tail_raw[raw_end - 1] == 0xFF:
        raw_end -= 1
    res_plain = tail_dec[:raw_end]

    # Check available space in the image container (up to PRCT / len(img_blob))
    max_app_area = len(img_blob) - app_off
    new_app_off = app_e.offset  # 0x120 -> VA 0x01E00120
    new_cfg_off = new_app_off + len(new_app)
    new_area_size = new_cfg_off + len(cfg_data)
    if new_area_size + len(res_plain) > max_app_area:
        raise ValueError(
            f"new app.bin ({len(new_app):#x}) + cfg_tool ({len(cfg_data):#x}) + res ({len(res_plain):#x}) "
            f"exceeds image slot ({max_app_area - new_app_off:#x} available)"
        )

    # Build plaintext app area buffer
    area = bytearray(b"\xff" * new_area_size)
    # Fill file data
    area[new_app_off:new_app_off + len(new_app)] = new_app
    if cfg_e is not None:
        area[new_cfg_off:new_cfg_off + len(cfg_data)] = cfg_data

    # Rebuild entries[1:]: update app.bin and cfg_tool.bin, preserve special entries verbatim
    app_e = FileEntry(0, crc16(new_app), new_app_off, len(new_app), app_e.attr, app_e.resvd, app_e.index, app_e.name)
    for idx, e in enumerate(entries[1:], start=1):
        if e.name == "app.bin":
            area[idx * ENTRY_SIZE:(idx + 1) * ENTRY_SIZE] = _pack_entry(app_e)
        elif cfg_e is not None and e.name == "cfg_tool.bin":
            ce = FileEntry(0, crc16(cfg_data), new_cfg_off, len(cfg_data), e.attr, e.resvd, e.index, e.name)
            area[idx * ENTRY_SIZE:(idx + 1) * ENTRY_SIZE] = _pack_entry(ce)
        else:
            area[idx * ENTRY_SIZE:(idx + 1) * ENTRY_SIZE] = raw_entry_plains[idx]

    # Compute app_area_head data_crc over area[0x20:new_area_size]
    head_crc = crc16(bytes(area[ENTRY_SIZE:new_area_size]))
    new_head = FileEntry(0, head_crc, head.offset, new_area_size, head.attr, head.resvd, head.index, head.name)
    area[0:ENTRY_SIZE] = _pack_entry(new_head)

    # Encrypt new app area + resource tail with SFC root_key, pad remainder with 0xFF
    full_plain = bytes(area) + res_plain
    enc_area = sfc_crypt(full_plain, root_key, 0)
    out[app_off:app_off + len(enc_area)] = enc_area
    if app_off + len(enc_area) < len(out):
        out[app_off + len(enc_area):] = b"\xff" * (len(out) - (app_off + len(enc_area)))
    return bytes(out)


def repack_ufw(
    template_bytes: bytes,
    new_app_bin: bytes,
    root_key: int = 0x980F,
    ota_bin: Optional[bytes] = None,
) -> bytes:
    """Replace app.bin (and optionally entry [3] ota.bin) inside a pure .ufw (or .fwsc)
    template and update all JLFS + outer UFW CRCs.

    Returns a pure .ufw byte string ready for BLE/HID OTA flashing.
    """
    if len(template_bytes) > 0x77240 and template_bytes[-16:-11] == b"JLUFW":
        ufw_bytes, _ = unpack_fwsc(template_bytes)
    else:
        ufw_bytes = template_bytes

    hdr = bytearray(enc_crypt(ufw_bytes[:0x40], HEADER_KEY))
    hcrc, _bcrc, _flen, nent = struct.unpack_from("<HHIH", hdr, 0)
    if crc16(bytes(hdr[2:])) != hcrc:
        raise ValueError("template outer UFW header CRC invalid")

    # Decode all outer entries and their payloads
    entries_meta: list[bytearray] = []
    payloads: list[bytes] = []
    for i in range(nent):
        e_off = 0x40 + i * 0x50
        ent = bytearray(enc_crypt(ufw_bytes[e_off:e_off + 0x50], HEADER_KEY))
        typ, _res, _dcrc, _zero, off, sz, alsz = struct.unpack_from("<HHHHIII", ent, 0)
        blob = ufw_bytes[off:off + alsz]
        if typ in (0x0000, 0x0020) and sz > 0x1000:
            rebuilt = _rebuild_image(ufw_bytes[off:off + sz], new_app_bin, root_key)
            blob = rebuilt.ljust(alsz, b"\xff")
            struct.pack_into("<H", ent, 4, crc16(rebuilt))
        elif typ == 0x0064 and ota_bin is not None:
            new_sz = len(ota_bin)
            new_alsz = (new_sz + 0x1F) & ~0x1F
            blob = ota_bin.ljust(new_alsz, b"\xff")
            struct.pack_into("<H", ent, 4, crc16(ota_bin))
            struct.pack_into("<II", ent, 12, new_sz, new_alsz)
        entries_meta.append(ent)
        payloads.append(blob)

    # Reassemble sequentially starting at 0x400 (preserving exact template offsets when sizes unchanged)
    out = bytearray(b"\xff" * 0x400)
    cur = 0x400
    for i, (ent, blob) in enumerate(zip(entries_meta, payloads)):
        struct.pack_into("<I", ent, 8, cur)
        out[0x40 + i * 0x50:0x40 + (i + 1) * 0x50] = enc_crypt(bytes(ent), HEADER_KEY)
        out += blob
        cur += len(blob)

    # Preserve template header padding (0x40 + nent*0x50 .. 0x400)
    pad_start = 0x40 + nent * 0x50
    out[pad_start:0x400] = ufw_bytes[pad_start:0x400]

    # Update total file length, bcrc (over encrypted entry table), and hcrc
    struct.pack_into("<I", hdr, 4, len(out))
    new_bcrc = crc16(bytes(out[0x40:0x40 + nent * 0x50]))
    struct.pack_into("<H", hdr, 2, new_bcrc)
    new_hcrc = crc16(bytes(hdr[2:]))
    struct.pack_into("<H", hdr, 0, new_hcrc)
    out[0:0x40] = enc_crypt(bytes(hdr), HEADER_KEY)
    return bytes(out)
