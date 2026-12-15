"""Jieli scrambling primitives and CRC16.

References: third_party/jielie/misc/cipher.md, periph/enc.md.
All functions are pure.
"""
from __future__ import annotations

HEADER_KEY = 0xFFFF          # key used for JLFS flash header and file entries
SFC_BLOCK = 32               # SFC/ENC block size; key resets every block

_CRC_TABLE = []
for _i in range(256):
    _c = _i << 8
    for _ in range(8):
        _c = ((_c << 1) ^ 0x1021) if _c & 0x8000 else (_c << 1)
        _c &= 0xFFFF
    _CRC_TABLE.append(_c)


def crc16(data: bytes, crc: int = 0) -> int:
    """CRC16-CCITT (poly 0x1021, init 0, no reflection, no xorout) as used by Jieli."""
    for b in data:
        crc = ((crc << 8) & 0xFFFF) ^ _CRC_TABLE[(crc >> 8) ^ b]
    return crc


def enc_crypt(data: bytes, key: int) -> bytes:
    """ENC stream cipher: XOR with low byte of a CRC16-CCITT LFSR seeded with key. Symmetric."""
    out = bytearray(data)
    key &= 0xFFFF
    for i in range(len(out)):
        out[i] ^= key & 0xFF
        key = ((key << 1) ^ (0x1021 if key & 0x8000 else 0)) & 0xFFFF
    return bytes(out)


def sfc_block_key(root_key: int, addr: int) -> int:
    """Per-block key for SFC-mapped data. addr is relative to the start of the app area."""
    return (root_key ^ (addr >> 2)) & 0xFFFF


def sfc_crypt(data: bytes, root_key: int, base_addr: int = 0) -> bytes:
    """Encrypt/decrypt a run of SFC data that starts at app-area offset base_addr.

    base_addr need not be block-aligned; the keystream is positioned correctly.
    """
    out = bytearray()
    pos = 0
    addr = base_addr
    while pos < len(data):
        blk = addr & ~(SFC_BLOCK - 1)
        skip = addr - blk
        take = min(SFC_BLOCK - skip, len(data) - pos)
        ks = enc_crypt(bytes(SFC_BLOCK), sfc_block_key(root_key, blk))
        out += bytes(d ^ k for d, k in zip(data[pos:pos + take], ks[skip:skip + take]))
        pos += take
        addr += take
    return bytes(out)


_CRC_MAGIC = bytes([0xC3, 0xCF, 0xC0, 0xE8, 0xCE, 0xD2, 0xB0, 0xAE,
                    0xC4, 0xE3, 0xA3, 0xAC, 0xD3, 0xF1, 0xC1, 0xD6])


def crc_cipher(data: bytes, key: int = 0xFFFFFFFF) -> bytes:
    """'CrcDecode' cipher (chip key / loader scrambling). Symmetric."""
    def step(v: int, c: int) -> int:
        return ((c << 8) & 0xFFFF) ^ _CRC_TABLE[(c >> 8) ^ v]
    c = key & 0xFFFF
    c = step((key >> 16) & 0xFF, c)
    c = step((key >> 24) & 0xFF, c)
    out = bytearray(data)
    for i in range(len(out)):
        c = step(_CRC_MAGIC[i % 16], c)
        out[i] ^= c & 0xFF
    return bytes(out)
