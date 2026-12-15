"""SINCO USB MIDI SysEx codec and Linux ALSA raw MIDI transport (/dev/snd/midi*).

Protocol ported from M-UPGRADE upgrade_core (MidiProtocol::packet/encode/decode/identityName,
MidiSession::identity, midiStage). Zero external dependencies.
"""
from __future__ import annotations

import os
import select
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

RUNTIME_VID = 0x4353
RUNTIME_PID = 0x4B4D

CMD_IDENTITY = 0x11
CMD_OTA = 0x30
ENTER_UPGRADE_SYSEX = bytes([0xF0, 0x22, 0x24, 0x35, 0x7F, 0xF7])
OTA_SUCCESS_ACK = b"success\x00"
MAX_MIDI_OTA_BLOCK = 0xFFF0


def encode_sysex(raw: bytes) -> bytes:
    """Pack 8-bit bytes into 7-bit LSB-first MIDI SysEx (0xF0 ... 0xF7)."""
    out = bytearray([0xF0])
    acc = 0
    bits = 0
    for b in raw:
        acc |= b << bits
        bits += 8
        while bits >= 7:
            out.append(acc & 0x7F)
            acc >>= 7
            bits -= 7
    if bits > 0:
        out.append(acc & 0x7F)
    out.append(0xF7)
    return bytes(out)


def decode_sysex(sysex: bytes) -> bytes:
    """Unpack 7-bit LSB-first MIDI SysEx (0xF0 ... 0xF7) back to 8-bit bytes."""
    if len(sysex) < 3 or sysex[0] != 0xF0 or sysex[-1] != 0xF7:
        raise ValueError("not a complete SysEx frame")
    out = bytearray()
    acc = 0
    bits = 0
    for b in sysex[1:-1]:
        if b & 0x80:
            raise ValueError(f"invalid SysEx data byte {b:#04x}")
        acc |= b << bits
        bits += 7
        while bits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            bits -= 8
    if acc != 0:
        raise ValueError("nonzero trailing bits in SysEx")
    return bytes(out)


def build_packet(cmd: int, payload: bytes = b"") -> bytes:
    """Build SINCO MIDI inner packet: [0x00, 0x59, cmd, len_le24, payload, ~sum(payload)]."""
    n = len(payload)
    chk = (~sum(payload)) & 0xFF
    return bytes([0x00, 0x59, cmd & 0xFF, n & 0xFF, (n >> 8) & 0xFF, (n >> 16) & 0xFF]) + payload + bytes([chk])


def parse_packet(raw: bytes) -> tuple[int, bytes]:
    """Validate SINCO MIDI inner packet header, length, and checksum. Returns (cmd, payload)."""
    if len(raw) < 7 or raw[0] != 0x00 or raw[1] != 0x59:
        raise ValueError("invalid SINCO MIDI packet header")
    cmd = raw[2]
    n = raw[3] | (raw[4] << 8) | (raw[5] << 16)
    if len(raw) != 7 + n:
        raise ValueError(f"packet length mismatch: expected {7 + n}, got {len(raw)}")
    payload = raw[6:6 + n]
    chk = raw[6 + n]
    if ((sum(payload) + chk) & 0xFF) != 0xFF:
        raise ValueError(f"packet checksum mismatch (got {chk:#04x})")
    return cmd, payload


def parse_identity_name(raw: bytes) -> str:
    """Extract the 25-byte identity string from a CMD_IDENTITY (0x11) reply."""
    cmd, payload = parse_packet(raw)
    if cmd != CMD_IDENTITY or len(payload) < 25:
        raise ValueError(f"unexpected identity reply: cmd={cmd:#04x}, len={len(payload)}")
    return payload[:25].split(b"\0", 1)[0].decode("latin1").strip()


def find_sinco_midi_devices(vid: int = RUNTIME_VID, pid: int = RUNTIME_PID) -> list[tuple[str, str]]:
    """Return [(dev_path, card_name), ...] for Linux ALSA raw MIDI devices matching VID:PID."""
    found: list[tuple[str, str]] = []
    snd = Path("/sys/class/sound")
    if not snd.exists():
        return found
    for entry in sorted(snd.glob("midiC*D*")):
        dev_dir = entry / "device"
        if not dev_dir.exists():
            continue
        # Walk up sysfs to find USB idVendor/idProduct
        cur = dev_dir.resolve()
        matched = False
        label = entry.name
        for _ in range(6):
            vf = cur / "idVendor"
            pf = cur / "idProduct"
            if vf.exists() and pf.exists():
                try:
                    v = int(vf.read_text().strip(), 16)
                    p = int(pf.read_text().strip(), 16)
                    if v == vid and p == pid:
                        matched = True
                        prod = (cur / "product").read_text().strip() if (cur / "product").exists() else ""
                        label = f"{prod} ({v:04x}:{p:04x})" if prod else f"{v:04x}:{p:04x}"
                except OSError:
                    pass
                break
            if cur.parent == cur:
                break
            cur = cur.parent
        if matched:
            dev_path = f"/dev/snd/{entry.name}"
            if os.path.exists(dev_path):
                found.append((dev_path, label))
    return found


class AlsaRawMidi:
    """Blocking/timeout raw MIDI I/O over /dev/snd/midiC*D*."""

    def __init__(self, dev_path: str):
        self.dev_path = dev_path
        self.fd: Optional[int] = None

    def __enter__(self) -> "AlsaRawMidi":
        self.fd = os.open(self.dev_path, os.O_RDWR | os.O_NONBLOCK)
        self.drain()
        return self

    def __exit__(self, *exc) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def drain(self) -> None:
        assert self.fd is not None
        while True:
            r, _, _ = select.select([self.fd], [], [], 0.0)
            if not r:
                break
            try:
                if not os.read(self.fd, 1024):
                    break
            except BlockingIOError:
                break

    def send(self, data: bytes) -> None:
        assert self.fd is not None
        view = memoryview(data)
        sent = 0
        deadline = time.monotonic() + 2.0
        while sent < len(data):
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("MIDI write timed out")
            _, w, _ = select.select([], [self.fd], [], rem)
            if not w:
                continue
            try:
                n = os.write(self.fd, view[sent:])
                sent += n
            except BlockingIOError:
                continue

    def recv_sysex(self, timeout: float = 2.0) -> bytes:
        """Read until a complete 0xF0..0xF7 SysEx message arrives."""
        assert self.fd is not None
        buf = bytearray()
        in_sysex = False
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("MIDI SysEx receive timed out")
            r, _, _ = select.select([self.fd], [], [], rem)
            if not r:
                continue
            try:
                chunk = os.read(self.fd, 1024)
            except BlockingIOError:
                continue
            if not chunk:
                raise ConnectionError("MIDI device disconnected")
            for b in chunk:
                if b == 0xF0:
                    buf = bytearray([0xF0])
                    in_sysex = True
                elif in_sysex:
                    if b == 0xF7:
                        buf.append(0xF7)
                        return bytes(buf)
                    if b >= 0xF8:
                        continue  # ignore MIDI realtime clock bytes
                    if b & 0x80:
                        in_sysex = False
                        buf.clear()
                    else:
                        buf.append(b)


def probe_identity(dev_path: str, timeout: float = 2.0) -> tuple[str, bytes]:
    """Query device identity over MIDI SysEx 0x11. Returns (identity_name, raw_decoded_packet)."""
    query = encode_sysex(build_packet(CMD_IDENTITY, b""))
    with AlsaRawMidi(dev_path) as midi:
        time.sleep(0.15)  # matches MidiSession::identity 150ms settle
        midi.send(query)
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("Identity query timed out")
            sysex = midi.recv_sysex(timeout=rem)
            try:
                raw = decode_sysex(sysex)
                cmd, _ = parse_packet(raw)
                if cmd == CMD_IDENTITY:
                    return parse_identity_name(raw), raw
            except ValueError:
                continue


def build_ota_response(seq: int, offset: int, data: bytes) -> bytes:
    """Build encoded SysEx 0x30 response (matches MidiProtocol::response @ 0x10000a710)."""
    n = len(data)
    body = bytes([seq & 0xFF]) + struct.pack("<I", offset & 0xFFFFFFFF) + bytes([
        n & 0xFF, (n >> 8) & 0xFF, (n >> 16) & 0xFF
    ]) + data
    return encode_sysex(build_packet(CMD_OTA, body))


@dataclass
class MidiOtaResult:
    bytes_sent: int
    blocks_sent: int
    final_offset: int


def run_midi_ota_session(
    midi: AlsaRawMidi,
    firmware: bytes,
    send_enter: bool = True,
    progress_cb: Optional[Callable[[int, int, int], None]] = None,
    read_timeout: float = 30.0,
) -> MidiOtaResult:
    """Run SINCO MIDI SysEx 0x30 OTA loop (matches upgrade_core midiStage @ 0x100008ca0)."""
    if not firmware:
        raise ValueError("firmware is empty")
    if send_enter:
        midi.send(ENTER_UPGRADE_SYSEX)
        time.sleep(2.0)

    blocks = 0
    seen_end = 0
    while True:
        sysex = midi.recv_sysex(timeout=read_timeout)
        try:
            raw = decode_sysex(sysex)
            cmd, _payload = parse_packet(raw)
        except ValueError:
            continue
        if cmd != CMD_OTA:
            continue
        if len(raw) < 14:
            raise ValueError(f"truncated 0x30 OTA request ({len(raw)} bytes)")

        seq = raw[6]
        offset = struct.unpack_from("<I", raw, 7)[0]
        length = raw[11] | (raw[12] << 8) | (raw[13] << 16)
        top_byte = raw[10]

        if (offset & 0xEFFFFFFF) == 0xE0000000:
            return MidiOtaResult(min(len(firmware), seen_end), blocks, offset)

        if (top_byte & 0xF0) == 0xC0 or top_byte == 0xD0:
            midi.send(build_ota_response(seq, offset, OTA_SUCCESS_ACK))
            if top_byte == 0xD0:
                stage = raw[8]
                err = raw[7]
                raise RuntimeError(f"Device validation failed: stage={stage}, error={err:#04x}")
            continue

        if offset > len(firmware) or length > MAX_MIDI_OTA_BLOCK or length > len(firmware) - offset:
            raise RuntimeError(
                f"MIDI OTA request out of bounds: offset={offset:#x} len={length:#x} fw={len(firmware):#x}"
            )
        chunk = firmware[offset:offset + length]
        midi.send(build_ota_response(seq, offset, chunk))
        blocks += 1
        seen_end = max(seen_end, offset + length)
        if progress_cb:
            progress_cb(min(len(firmware), seen_end), len(firmware), blocks)


def send_enter_upgrade(dev_path: str) -> None:
    """Send the 6-byte SINCO enter-upgrade SysEx command (F0 22 24 35 7F F7)."""
    with AlsaRawMidi(dev_path) as midi:
        midi.send(ENTER_UPGRADE_SYSEX)
