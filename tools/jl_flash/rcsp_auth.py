"""Jieli RCSP authentication cipher (SAFER+ / Bluetooth E1).

Ported directly from M-UPGRADE upgrade_core (authEncrypt @ 0x100024a30,
makeRoundKeys @ 0x10002a970, arTransform @ 0x10002a330).
All functions are pure.
"""
from __future__ import annotations

AUTH_ADDRESS = bytes.fromhex("112233332211")
AUTH_LINK_KEY = bytes.fromhex("06775F87918DD423005DF1D8CF0C142B")

_ADD_CONSTANTS = (0xE9, 0xDF, 0xB3, 0x95)
_XOR_CONSTANTS = (0xE5, 0xC1, 0xA7, 0x83)

# 17 x 16 = 272-byte SAFER+ bias table from keyConstants() @ 0x10002abe0
_KEY_CONSTANTS_RAW = bytes.fromhex(
    "77F156247E471B86BD708E1E3B73160364AC285AC9B337C50A10B7A3BAB19746"
    "3D05DC666EF69AF80D589567C6AAABECA0689B96D4EBBF434936E96A89D8C38A"
    "946399BC7BBEC122BB5C71D51F92575D8F44411D51E64017FBFD193234B8612A"
    "CA236FDA39F7A2017FD631E7DE8004DD2C5982AFA8E00FCDA1123E30D11CD03A"
    "33722E4F9002130675CE87C2EFB2AD7D3815E1529F7A6C2F27C4E281A9CF8DC0"
    "D7DFFF6076148C5E5509E408C74220FCD25091D94C629EE8B9A6F91A00210BFA"
    "359C4E4B6948CB0EC8A45BEA8407B418F4AE6BDBA7CC3F8B4A0C3C25E5544D45"
    "83ED11F0B05393F27426B59D6D7CF32DF156247E471B86BD708E1E3B731603B6"
    "AC285AC9B337C50A10B7A3BAB1974688"
)
# Each 16-byte row is stored in reverse order in keyConstants()::constants
_KEY_CONSTANTS: list[bytes] = [
    bytes(_KEY_CONSTANTS_RAW[r * 16:(r + 1) * 16][::-1]) for r in range(17)
]


def _build_tables() -> tuple[list[int], list[int]]:
    exp_tab = [0] * 256
    log_tab = [0] * 256
    v = 1
    for i in range(256):
        exp_tab[i] = v & 0xFF
        v = (v * 45) % 257
    for i in range(256):
        log_tab[exp_tab[i]] = i
    return exp_tab, log_tab


_EXP_TAB, _LOG_TAB = _build_tables()

# Byte positions that use XOR on odd round-key step (0, 3, 4, 7, 8, 11, 12, 15)
_XOR_MASK = (True, False, False, True, True, False, False, True,
             True, False, False, True, True, False, False, True)


def _make_round_keys(key16: bytes) -> list[list[int]]:
    state = list(key16)
    parity = 0
    for b in state:
        parity ^= b
    state.append(parity & 0xFF)  # 17 bytes
    rkeys: list[list[int]] = [list(key16)]
    for r in range(1, 17):
        for i in range(17):
            v = state[i]
            state[i] = ((v << 3) | (v >> 5)) & 0xFF
        bias = _KEY_CONSTANTS[r]
        rk = [(state[(i + r) % 17] + bias[i]) & 0xFF for i in range(16)]
        rkeys.append(rk)
    return rkeys


def _ar_transform(block: list[int], rkeys: list[list[int]], feed_forward: bool) -> list[int]:
    orig = list(block)
    x = list(block)
    for r in range(8):
        if r == 2 and feed_forward:
            for i in range(16):
                x[i] = (x[i] ^ orig[i]) if _XOR_MASK[i] else ((x[i] + orig[i]) & 0xFF)
        k1 = rkeys[2 * r]
        for i in range(16):
            x[i] = (x[i] ^ k1[i]) if _XOR_MASK[i] else ((x[i] + k1[i]) & 0xFF)
        for i in range(16):
            x[i] = _EXP_TAB[x[i]] if _XOR_MASK[i] else _LOG_TAB[x[i]]
        k2 = rkeys[2 * r + 1]
        for i in range(16):
            x[i] = ((x[i] + k2[i]) & 0xFF) if _XOR_MASK[i] else (x[i] ^ k2[i])
        # SAFER+ 3-layer Armenian Shuffle + PHT (verified against arTransform @ 0x10002a330)
        # Layer 1 (PHT on pairs)
        p0 = (2 * x[0] + x[1]) & 0xFF
        p1 = (x[0] + x[1]) & 0xFF
        p2 = (2 * x[2] + x[3]) & 0xFF
        p3 = (x[2] + x[3]) & 0xFF
        p4 = (2 * x[4] + x[5]) & 0xFF
        p5 = (x[4] + x[5]) & 0xFF
        p6 = (2 * x[6] + x[7]) & 0xFF
        p7 = (x[6] + x[7]) & 0xFF
        p8 = (2 * x[8] + x[9]) & 0xFF
        p9 = (x[8] + x[9]) & 0xFF
        p10 = (2 * x[10] + x[11]) & 0xFF
        p11 = (x[10] + x[11]) & 0xFF
        p12 = (2 * x[12] + x[13]) & 0xFF
        p13 = (x[12] + x[13]) & 0xFF
        p14 = (2 * x[14] + x[15]) & 0xFF
        p15 = (x[14] + x[15]) & 0xFF

        # Layer 2 (shuffled PHT)
        q0 = (2 * p8 + p11) & 0xFF
        q1 = (p8 + p11) & 0xFF
        q2 = (2 * p12 + p15) & 0xFF
        q3 = (p12 + p15) & 0xFF
        q4 = (2 * p2 + p1) & 0xFF
        q5 = (p2 + p1) & 0xFF
        q6 = (2 * p6 + p5) & 0xFF
        q7 = (p6 + p5) & 0xFF
        q8 = (2 * p10 + p9) & 0xFF
        q9 = (p10 + p9) & 0xFF
        q10 = (2 * p14 + p13) & 0xFF
        q11 = (p14 + p13) & 0xFF
        q12 = (2 * p0 + p7) & 0xFF
        q13 = (p0 + p7) & 0xFF
        q14 = (2 * p4 + p3) & 0xFF
        q15 = (p4 + p3) & 0xFF

        # Layer 3 (shuffled PHT)
        r0 = (2 * q8 + q11) & 0xFF
        r1 = (q8 + q11) & 0xFF
        r2 = (2 * q12 + q15) & 0xFF
        r3 = (q12 + q15) & 0xFF
        r4 = (2 * q2 + q1) & 0xFF
        r5 = (q2 + q1) & 0xFF
        r6 = (2 * q6 + q5) & 0xFF
        r7 = (q6 + q5) & 0xFF
        r8 = (2 * q10 + q9) & 0xFF
        r9 = (q10 + q9) & 0xFF
        r10 = (2 * q14 + q13) & 0xFF
        r11 = (q14 + q13) & 0xFF
        r12 = (2 * q0 + q7) & 0xFF
        r13 = (q0 + q7) & 0xFF
        r14 = (2 * q4 + q3) & 0xFF
        r15 = (q4 + q3) & 0xFF

        # Final shuffle + PHT
        x = [
            (2 * r8 + r11) & 0xFF, (r8 + r11) & 0xFF,
            (2 * r12 + r15) & 0xFF, (r12 + r15) & 0xFF,
            (2 * r2 + r1) & 0xFF, (r2 + r1) & 0xFF,
            (2 * r6 + r5) & 0xFF, (r6 + r5) & 0xFF,
            (2 * r10 + r9) & 0xFF, (r10 + r9) & 0xFF,
            (2 * r14 + r13) & 0xFF, (r14 + r13) & 0xFF,
            (2 * r0 + r7) & 0xFF, (r0 + r7) & 0xFF,
            (2 * r4 + r3) & 0xFF, (r4 + r3) & 0xFF,
        ]
    k_last = rkeys[16]
    for i in range(16):
        x[i] = (x[i] ^ k_last[i]) if _XOR_MASK[i] else ((x[i] + k_last[i]) & 0xFF)
    return x


def auth_encrypt(challenge: bytes,
                 link_key: bytes = AUTH_LINK_KEY,
                 address: bytes = AUTH_ADDRESS) -> bytes:
    """Compute the 16-byte Jieli RCSP authentication response for a 16-byte challenge."""
    if len(challenge) != 16 or len(link_key) != 16 or len(address) != 6:
        raise ValueError("challenge(16), link_key(16), address(6) required")
    rkeys1 = _make_round_keys(link_key)
    out = _ar_transform(list(challenge), rkeys1, feed_forward=False)
    for i in range(16):
        out[i] = ((challenge[i] ^ out[i]) + address[i % 6]) & 0xFF
    key2 = bytearray(16)
    for i in range(16):
        b = link_key[i]
        if i < 8:
            b = (b + _ADD_CONSTANTS[i >> 1]) & 0xFF if (i & 1) == 0 else (b ^ _XOR_CONSTANTS[i >> 1])
        else:
            idx = (i - 8) >> 1
            b = (b ^ _ADD_CONSTANTS[idx]) if (i & 1) == 0 else ((b + _XOR_CONSTANTS[idx]) & 0xFF)
        key2[i] = b
    rkeys2 = _make_round_keys(bytes(key2))
    out = _ar_transform(out, rkeys2, feed_forward=True)
    return bytes(out)
