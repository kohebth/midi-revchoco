"""JLFS (Jieli 'new firmware format') parsing.

Layout references: third_party/jielie/datafmt/jlfs.md, newfw.md, bankcb.md.
Verified on FootCtrl_051.fwsc (AC636N / BR25): every header and data CRC listed
in docs/ufw_format.md checks out with this code.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

from .jlcrypt import HEADER_KEY, crc16, enc_crypt, sfc_crypt

ENTRY_SIZE = 32
MAX_ENTRIES = 64            # bound for any header walk

ATTR_TYPE_MASK = 0x0F
ATTR_SPECIAL = 0x10         # offset is a flash-absolute special area (VM, BTIF, key_mac...)
ATTR_COMPRESSED = 0x40      # uboot.boot is LZ4-compressed
ATTR_APP = 0x80


@dataclass
class FlashHeader:
    hdr_crc: int
    burner_size: int
    vid_raw: bytes          # stored unencrypted in the image
    flash_size: int
    fs_ver: int
    block_align: int
    special_opt: int
    pid_raw: bytes          # stored unencrypted in the image

    @property
    def pid(self) -> str:
        return self.pid_raw.split(b"\0")[0].rstrip(b"\xff").decode("latin1")


@dataclass
class FileEntry:
    hdr_crc: int
    data_crc: int
    offset: int
    size: int
    attr: int
    resvd: int
    index: int
    name: str
    file_pos: int = 0       # absolute position of this header in the container

    @property
    def is_special(self) -> bool:
        return bool(self.attr & ATTR_SPECIAL)


def header_crc_ok(plain: bytes) -> bool:
    return len(plain) >= ENTRY_SIZE and crc16(plain[2:ENTRY_SIZE]) == struct.unpack_from("<H", plain)[0]


def parse_entry(plain: bytes, file_pos: int = 0) -> FileEntry:
    h, dc, off, sz, attr, res, idx, name = struct.unpack("<HHIIBBH16s", plain[:ENTRY_SIZE])
    return FileEntry(h, dc, off, sz, attr, res, idx, name.split(b"\0")[0].decode("latin1"), file_pos)


def parse_flash_header(raw: bytes) -> Optional[FlashHeader]:
    plain = enc_crypt(raw[:ENTRY_SIZE], HEADER_KEY)
    if not header_crc_ok(plain):
        return None
    crc, burner, _vid, fsz, fsv, align, _r, opt, _pid = struct.unpack("<HH4sIBBBB16s", plain)
    return FlashHeader(crc, burner, raw[4:8], fsz, fsv, align, opt, raw[16:32])


@dataclass
class AppArea:
    file_pos: int                     # container position of app area start
    root_key: int
    entries: list[FileEntry] = field(default_factory=list)

    @property
    def head(self) -> FileEntry:
        return self.entries[0]

    @property
    def entry_point(self) -> int:
        return self.head.offset


@dataclass
class JlfsImage:
    file_pos: int
    header: FlashHeader
    entries: list[FileEntry]
    app: Optional[AppArea] = None

    def entry(self, name: str) -> Optional[FileEntry]:
        return next((e for e in self.entries if e.name == name), None)


def walk_entries(read_plain, start: int, stop_on_index: bool = True) -> list[FileEntry]:
    """Walk CRC-valid 32-byte entries starting at 'start'. read_plain(pos)->32 plaintext bytes.

    Stops at the first CRC failure, and (if stop_on_index) after an entry with a nonzero
    index, which images use as the last-entry marker. OTA loader directories instead count
    the index upwards, so they are walked with stop_on_index=False.
    """
    out: list[FileEntry] = []
    pos = start
    for _ in range(MAX_ENTRIES):
        plain = read_plain(pos)
        if not header_crc_ok(plain):
            break
        e = parse_entry(plain, pos)
        out.append(e)
        pos += ENTRY_SIZE
        if stop_on_index and e.index != 0:
            break
    return out


def find_root_key(blob: bytes, app_pos: int) -> Optional[int]:
    """Recover the 16-bit SFC root key from the app_area_head entry (first block, addr 0).

    CRC alone is not enough: because both the CRC and the keystream are linear, some wrong
    keys also yield CRC-valid garbage (seen: 0x2D34 next to the real 0x980F). The decrypted
    name field must therefore read exactly 'app_area_head', and the result must be unique.
    """
    first = blob[app_pos:app_pos + ENTRY_SIZE]
    if len(first) < ENTRY_SIZE:
        return None
    hits = []
    for root in range(0x10000):
        p = sfc_crypt(first, root, 0)
        if header_crc_ok(p) and parse_entry(p).name == "app_area_head":
            hits.append(root)
    return hits[0] if len(hits) == 1 else None


def parse_image(blob: bytes, pos: int, root_key: Optional[int] = None) -> Optional[JlfsImage]:
    hdr = parse_flash_header(blob[pos:pos + ENTRY_SIZE])
    if hdr is None:
        return None
    entries = walk_entries(lambda p: enc_crypt(blob[p:p + ENTRY_SIZE], HEADER_KEY), pos + ENTRY_SIZE)
    if not entries:
        return None
    img = JlfsImage(pos, hdr, entries)
    adh = img.entry("app_dir_head")
    if adh is not None:
        app_pos = pos + adh.offset
        key = root_key if root_key is not None else find_root_key(blob, app_pos)
        if key is not None:
            app_entries = walk_entries(
                lambda p: sfc_crypt(blob[p:p + ENTRY_SIZE], key, p - app_pos), app_pos)
            if app_entries and app_entries[0].name == "app_area_head":
                img.app = AppArea(app_pos, key, app_entries)
    return img


def app_file_data(blob: bytes, app: AppArea, e: FileEntry) -> bytes:
    """Decrypted contents of a non-special file inside the app area."""
    if e.is_special:
        raise ValueError(f"{e.name} is a special area, not a stored file")
    raw = blob[app.file_pos + e.offset:app.file_pos + e.offset + e.size]
    if len(raw) != e.size:
        raise ValueError(f"{e.name}: truncated ({len(raw)} of {e.size} bytes)")
    return sfc_crypt(raw, app.root_key, e.offset)


def top_file_data(blob: bytes, img: JlfsImage, e: FileEntry) -> bytes:
    """Raw (as stored) contents of a top-level file (uboot.boot, isd_config.ini)."""
    if e.size == 0xFFFFFFFF or e.is_special:
        raise ValueError(f"{e.name} has no stored data")
    raw = blob[img.file_pos + e.offset:img.file_pos + e.offset + e.size]
    if len(raw) != e.size:
        raise ValueError(f"{e.name}: truncated")
    return raw


def _isd_records(data: bytes, pos: int) -> Optional[list[tuple[str, bytes]]]:
    out = []
    while pos < len(data):
        n = data[pos]
        end = data.find(b"\0", pos + 1)
        if end < 0 or end == pos + 1 or end + 1 + n > len(data):
            return None
        key = data[pos + 1:end]
        if not all(0x20 < c < 0x7F for c in key):
            return None
        out.append((key.decode("ascii"), data[end + 1:end + 1 + n]))
        pos = end + 1 + n
    return out


def parse_isd_config(data: bytes) -> tuple[bytes, list[tuple[str, bytes]]]:
    """[SYS_CFG_PARAM] records: u8 size, NUL-terminated key, 'size' bytes of value.

    On this build the records are preceded by an opaque prefix (0x22 bytes on
    FootCtrl_051) that is not yet decoded. Returns (prefix, records) where the records
    chain exactly to the end of the data from the smallest possible start offset.
    """
    for start in range(0, min(len(data), 128)):
        recs = _isd_records(data, start)
        if recs:
            return data[:start], recs
    return data, []


@dataclass
class BankHeader:
    count: int
    size: int
    load: int
    offset: int
    data_crc: int
    hdr_crc: int


def parse_bankcb(data: bytes) -> list[BankHeader]:
    """BANKCB headers (16 bytes each, individually scrambled with key 0xFFFF)."""
    out = []
    first = enc_crypt(data[:16], HEADER_KEY)
    if crc16(first[:14]) != struct.unpack_from("<H", first, 14)[0]:
        return out
    m = BankHeader(*struct.unpack("<HHIIHH", first))
    out.append(m)
    for i in range(1, min(m.count, MAX_ENTRIES) + 1):
        h = enc_crypt(data[i * 16:(i + 1) * 16], HEADER_KEY)
        if len(h) < 16 or crc16(h[:14]) != struct.unpack_from("<H", h, 14)[0]:
            break
        out.append(BankHeader(*struct.unpack("<HHIIHH", h)))
    return out
