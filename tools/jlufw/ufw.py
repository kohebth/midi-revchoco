"""Jieli UFW upgrade container: locate embedded JLFS images and OTA loader directories.

The outer UFW header (container offset 0) is only partly understood; its decoded
fields are reported as 'tentative' and nothing here depends on them.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

from .jlcrypt import HEADER_KEY, crc16, enc_crypt
from .jlfs import (ENTRY_SIZE, FileEntry, JlfsImage, header_crc_ok, parse_entry,
                   parse_image, walk_entries)

TRAILER_MAGIC = b"JLUFW"
FWSC_STRIDE = 48
FWSC_SLOTS = 20
_KS = enc_crypt(bytes(ENTRY_SIZE), HEADER_KEY)


def unpack_fwsc(blob: bytes) -> tuple[bytes, bytes]:
    """Strip Sinco's 20 inserted metadata bytes (1 byte after every 47 real bytes,
    over the first 960 bytes) from a .fwsc file to recover the pure Jieli .ufw image.

    Verified against SincoOTA.apk Tools.unpackFWSCFile().
    Returns (ufw_bytes, raw_meta_20_bytes).
    """
    if len(blob) < FWSC_STRIDE * FWSC_SLOTS:
        raise ValueError("file too short to be a .fwsc container")
    out = bytearray()
    meta = bytearray()
    pos = 0
    for _ in range(FWSC_SLOTS):
        out += blob[pos:pos + FWSC_STRIDE - 1]
        meta.append(blob[pos + FWSC_STRIDE - 1])
        pos += FWSC_STRIDE
    out += blob[pos:]
    return bytes(out), bytes(meta)


def pack_fwsc(ufw_blob: bytes, label: str) -> bytes:
    """Wrap a pure Jieli .ufw image into Sinco's .fwsc format with encoded label metadata."""
    if len(ufw_blob) < (FWSC_STRIDE - 1) * FWSC_SLOTS:
        raise ValueError("ufw image too short for .fwsc wrapping")
    raw_label = label.encode("ascii")
    if len(raw_label) > FWSC_SLOTS:
        raise ValueError("label exceeds 20 bytes")
    meta = bytearray(b"@" * FWSC_SLOTS)
    for i, b in enumerate(raw_label):
        meta[i] = (b + i + 1) & 0xFF
    out = bytearray()
    pos = 0
    for i in range(FWSC_SLOTS):
        out += ufw_blob[pos:pos + FWSC_STRIDE - 1]
        out.append(meta[i])
        pos += FWSC_STRIDE - 1
    out += ufw_blob[pos:]
    return bytes(out)


def _dec_hdr(blob: bytes, pos: int) -> bytes:
    return bytes(a ^ b for a, b in zip(blob[pos:pos + ENTRY_SIZE], _KS))


@dataclass
class LoaderDir:
    file_pos: int
    entries: list[FileEntry]


@dataclass
class Ufw:
    blob: bytes
    images: list[JlfsImage] = field(default_factory=list)
    loader_dirs: list[LoaderDir] = field(default_factory=list)
    trailer_pos: Optional[int] = None
    outer_tentative: dict = field(default_factory=dict)


def _is_image_start(blob: bytes, pos: int) -> bool:
    if not header_crc_ok(_dec_hdr(blob, pos)):
        return False
    nxt = _dec_hdr(blob, pos + ENTRY_SIZE)
    return header_crc_ok(nxt)


def _scan_loader_dirs(blob: bytes) -> list[LoaderDir]:
    """Unencrypted JLFS lists with >=2 entries whose offsets are relative to the list start
    and point at a matching unencrypted per-file header."""
    out = []
    pos = 0
    n = len(blob) - 2 * ENTRY_SIZE
    while pos < n:
        if header_crc_ok(blob[pos:pos + ENTRY_SIZE]) and header_crc_ok(blob[pos + ENTRY_SIZE:pos + 2 * ENTRY_SIZE]):
            ents = walk_entries(lambda p: blob[p:p + ENTRY_SIZE], pos, stop_on_index=False)
            # loader directories number their entries 0,1,2,...; the first file's own header
            # follows the table directly and restarts at 0, which ends the table.
            seq = []
            for i, e in enumerate(ents):
                if e.index != i:
                    break
                seq.append(e)
            ents = seq
            first = ents[0]
            tgt = pos + first.offset
            if len(ents) >= 2 and tgt + ENTRY_SIZE <= len(blob) and header_crc_ok(blob[tgt:tgt + ENTRY_SIZE]) \
                    and parse_entry(blob[tgt:tgt + ENTRY_SIZE]).name == first.name:
                out.append(LoaderDir(pos, ents))
                pos += ENTRY_SIZE * len(ents)
                continue
        pos += 1
    return out


def parse_ufw(blob: bytes, root_key: Optional[int] = None) -> Ufw:
    u = Ufw(blob)
    t = blob.rfind(TRAILER_MAGIC)
    u.trailer_pos = t if t >= 0 else None

    pos = 0
    limit = len(blob) - 2 * ENTRY_SIZE
    while pos < limit:
        if _is_image_start(blob, pos):
            img = parse_image(blob, pos, root_key)
            if img is not None and img.entries[0].name == "uboot.boot":
                u.images.append(img)
                if root_key is None and img.app is not None:
                    root_key = img.app.root_key
                pos += ENTRY_SIZE * (1 + len(img.entries))
                continue
        pos += 1
    u.loader_dirs = _scan_loader_dirs(blob)

    head = enc_crypt(blob[:0x30], HEADER_KEY)
    u.outer_tentative = {
        "field0_u16": struct.unpack_from("<H", head, 0)[0],
        "field2_u16": struct.unpack_from("<H", head, 2)[0],
        "length_u32": struct.unpack_from("<I", head, 4)[0],
        "chip": head[16:32].split(b"\0")[0].decode("latin1", "replace"),
        "note": "decoded with key 0xFFFF; CRC coverage not yet identified",
    }
    return u


def crc_report(u: Ufw) -> list[tuple[str, int, int, bool]]:
    """(label, stored_crc, computed_crc, ok) for every data CRC we know how to check."""
    from .jlfs import app_file_data, parse_bankcb, top_file_data
    rep = []
    for i, img in enumerate(u.images):
        isd = img.entry("isd_config.ini")
        if isd:
            c = crc16(top_file_data(u.blob, img, isd))
            rep.append((f"img{i}/isd_config.ini", isd.data_crc, c, c == isd.data_crc))
        if img.app:
            app = img.app
            head = app.head
            body = app_body(u.blob, img)
            c = crc16(body)
            rep.append((f"img{i}/app_area_head", head.data_crc, c, c == head.data_crc))
            for e in app.entries[1:]:
                if e.is_special or e.data_crc == 0xFFFF:
                    continue
                c = crc16(app_file_data(u.blob, app, e))
                rep.append((f"img{i}/{e.name}", e.data_crc, c, c == e.data_crc))
        ub = img.entry("uboot.boot")
        if ub:
            raw = top_file_data(u.blob, img, ub)
            banks = parse_bankcb(raw)
            if banks:
                m = banks[0]
                c = crc16(enc_crypt(raw[m.offset:m.offset + m.size], HEADER_KEY))
                rep.append((f"img{i}/uboot.boot[bank0]", m.data_crc, c, c == m.data_crc))
    for d in u.loader_dirs:
        for e in d.entries:
            sub = d.file_pos + e.offset
            c = crc16(u.blob[sub:sub + e.size])
            rep.append((f"loader@{d.file_pos:#x}/{e.name}", e.data_crc, c, c == e.data_crc))
    return rep


def app_body(blob: bytes, img: JlfsImage) -> bytes:
    """Decrypted app area from the first entry after app_area_head up to head.size."""
    from .jlcrypt import sfc_crypt
    app = img.app
    n = app.head.size - ENTRY_SIZE
    raw = blob[app.file_pos + ENTRY_SIZE:app.file_pos + ENTRY_SIZE + n]
    return sfc_crypt(raw, app.root_key, ENTRY_SIZE)
