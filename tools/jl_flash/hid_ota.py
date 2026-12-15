"""Jieli USB HID OTA transport, RCSP framing, and upgrade state machine.

Ported directly from M-UPGRADE upgrade_core (JieliHidOta::upgradeFirmware,
HidTransport::send/receive/transact, parseRcsp, rcspCommand, rcspResponse).
Uses Linux /dev/hidraw* with zero external dependencies.
"""
from __future__ import annotations

import errno
import os
import select
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .rcsp_auth import auth_encrypt

HID_OTA_VID = 0x4D4A
HID_OTA_PID = 0x4155
HID_OTA_IFACE = 0
HID_REPORT_SIZE = 64

RCSP_PREFIX = b"\xFE\xDC\xBA"
RCSP_TRAILER = 0xEF
RCSP_AUTH_RESET = bytes.fromhex("FEDCBAC00600020001EF")
AUTH_PASS = b"\x02pass"

MAX_E5_BLOCK = 0xFFF5  # verified bound from upgradeFirmware @ 0x100026580


@dataclass
class RcspPacket:
    is_cmd: bool
    need_resp: bool
    opcode: int
    status: int
    sn: int
    payload: bytes


def rcsp_command(opcode: int, sn: int, payload: bytes = b"", need_resp: bool = True) -> bytes:
    flags = 0xC0 if need_resp else 0x80
    body_len = 1 + len(payload)
    return (
        RCSP_PREFIX
        + struct.pack(">BBHB", flags, opcode & 0xFF, body_len, sn & 0xFF)
        + payload
        + bytes([RCSP_TRAILER])
    )


def rcsp_response(opcode: int, sn: int, payload: bytes = b"", status: int = 0) -> bytes:
    body_len = 2 + len(payload)
    return (
        RCSP_PREFIX
        + struct.pack(">BBHBB", 0x00, opcode & 0xFF, body_len, status & 0xFF, sn & 0xFF)
        + payload
        + bytes([RCSP_TRAILER])
    )


def parse_rcsp(data: bytes) -> RcspPacket:
    if len(data) < 9 or not data.startswith(RCSP_PREFIX) or data[-1] != RCSP_TRAILER:
        raise ValueError(f"invalid RCSP frame ({len(data)} bytes)")
    flags = data[3]
    opcode = data[4]
    body_len = struct.unpack_from(">H", data, 5)[0]
    if len(data) != body_len + 8:
        raise ValueError(f"RCSP length mismatch: header={body_len}, frame={len(data)}")
    is_cmd = bool(flags & 0x80)
    need_resp = bool(flags & 0x40)
    if is_cmd:
        if body_len < 1:
            raise ValueError("RCSP command body is empty")
        return RcspPacket(True, need_resp, opcode, 0, data[7], data[8:-1])
    if body_len < 2:
        raise ValueError("RCSP response body is incomplete")
    return RcspPacket(False, False, opcode, data[7], data[8], data[9:-1])


def encode_hid_reports(payload: bytes, channel: int = 2, sub_type: int = 0) -> list[bytes]:
    """Split a JL HID OTA frame into 64-byte HID reports (matches HidTransport::send)."""
    if len(payload) >= 0xFFFF:
        raise ValueError("HID frame payload exceeds 65534 bytes")
    inner_len = len(payload) + 1
    hdr = struct.pack(">2sBBHB", b"JL", (channel & 0x0F) << 4, 0, inner_len, sub_type & 0xFF)
    if len(payload) <= 0x38:
        frame = hdr + payload + bytes([0xED])
        return [frame.ljust(HID_REPORT_SIZE, b"\x00")]
    first = hdr + payload[:0x39]
    assert len(first) == HID_REPORT_SIZE
    reports = [first]
    rest = payload[0x39:] + bytes([0xED])
    for i in range(0, len(rest), HID_REPORT_SIZE):
        reports.append(rest[i:i + HID_REPORT_SIZE].ljust(HID_REPORT_SIZE, b"\x00"))
    return reports


def decode_hid_report(report: bytes) -> Optional[tuple[int, int, bytes]]:
    """Decode a single JL HID OTA response report. Returns (channel, sub_type, payload) or None."""
    if len(report) > HID_REPORT_SIZE:
        report = report[1:]  # strip optional leading Report ID 0x00
    if len(report) < 8 or report[:2] != b"JL":
        return None
    inner_len = struct.unpack_from(">H", report, 4)[0]
    if inner_len == 0 or inner_len + 6 >= len(report):
        return None
    if report[6 + inner_len] != 0xED:
        return None
    channel = (report[2] >> 4) & 0x0F
    sub_type = report[6]
    return channel, sub_type, report[7:6 + inner_len]


def find_hid_ota_devices(vid: int = HID_OTA_VID, pid: int = HID_OTA_PID,
                         iface: int = HID_OTA_IFACE) -> list[str]:
    """Find Linux /dev/hidraw* paths matching VID, PID, and USB bInterfaceNumber."""
    matches: list[str] = []
    root = Path("/sys/class/hidraw")
    if not root.exists():
        return matches
    for entry in sorted(root.glob("hidraw*")):
        uevent = entry / "device" / "uevent"
        if not uevent.exists():
            continue
        try:
            txt = uevent.read_text()
        except OSError:
            continue
        hid_id = ""
        for line in txt.splitlines():
            if line.startswith("HID_ID="):
                hid_id = line.split("=", 1)[1].strip()
                break
        parts = hid_id.split(":")
        if len(parts) != 3:
            continue
        try:
            v = int(parts[1], 16)
            p = int(parts[2], 16)
        except ValueError:
            continue
        if v != vid or p != pid:
            continue
        # Check bInterfaceNumber on parent USB interface
        cur = (entry / "device").resolve()
        iface_ok = False
        for _ in range(5):
            bf = cur / "bInterfaceNumber"
            if bf.exists():
                try:
                    iface_ok = int(bf.read_text().strip(), 16) == iface
                except ValueError:
                    iface_ok = False
                break
            if cur.parent == cur:
                break
            cur = cur.parent
        if iface_ok:
            dev_path = f"/dev/{entry.name}"
            if os.path.exists(dev_path):
                matches.append(dev_path)
    return matches


class HidRawDevice:
    """Linux /dev/hidraw* wrapper for 64-byte HID reports."""

    def __init__(self, dev_path: str):
        self.dev_path = dev_path
        self.fd: Optional[int] = None
        self.disconnected = False

    def open(self) -> None:
        try:
            self.fd = os.open(self.dev_path, os.O_RDWR | os.O_NONBLOCK)
        except PermissionError as exc:
            raise PermissionError(
                f"Cannot open {self.dev_path}: permission denied. "
                f"Install tools/jl_flash/99-sinco-jieli-ota.rules or run with sudo."
            ) from exc
        self.disconnected = False

    def close(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None

    def write_report(self, report64: bytes) -> None:
        assert self.fd is not None and len(report64) == HID_REPORT_SIZE
        # Linux hidraw write expects leading 1-byte Report ID (0x00 when unnumbered)
        buf = b"\x00" + report64
        try:
            n = os.write(self.fd, buf)
            if n != len(buf):
                raise IOError(f"short HID write: {n}/{len(buf)}")
        except OSError as exc:
            if exc.errno in (errno.ENODEV, errno.EIO, errno.ESHUTDOWN, errno.ENXIO):
                self.disconnected = True
                raise ConnectionError("HID device disconnected") from exc
            raise

    def read_report(self, timeout_ms: int) -> Optional[bytes]:
        assert self.fd is not None
        r, _, _ = select.select([self.fd], [], [], max(timeout_ms, 1) / 1000.0)
        if not r:
            return None
        try:
            data = os.read(self.fd, 128)
        except BlockingIOError:
            return None
        except OSError as exc:
            if exc.errno in (errno.ENODEV, errno.EIO, errno.ESHUTDOWN, errno.ENXIO):
                self.disconnected = True
                raise ConnectionError("HID device disconnected") from exc
            raise
        if not data:
            self.disconnected = True
            raise ConnectionError("HID device disconnected")
        return data


class HidTransport:
    """JL HID OTA framed transport over any HidRawDevice-like object."""

    def __init__(self, dev: HidRawDevice):
        self.dev = dev

    def send(self, payload: bytes, channel: int = 2, sub_type: int = 0) -> None:
        for rpt in encode_hid_reports(payload, channel=channel, sub_type=sub_type):
            self.dev.write_report(rpt)

    def receive(self, timeout_ms: int = 2000) -> tuple[int, int, bytes]:
        deadline = time.monotonic() + timeout_ms / 1000.0
        while True:
            rem_ms = int((deadline - time.monotonic()) * 1000)
            if rem_ms <= 0:
                raise TimeoutError("HID receive timed out")
            rpt = self.dev.read_report(rem_ms)
            if rpt is None:
                continue
            parsed = decode_hid_report(rpt)
            if parsed is not None:
                return parsed

    def transact(self, opcode: int, sn: int, payload: bytes = b"", timeout_ms: int = 3000) -> RcspPacket:
        self.send(rcsp_command(opcode, sn, payload, need_resp=True), channel=2, sub_type=0)
        ch, _sub, raw = self.receive(timeout_ms=timeout_ms)
        if ch != 2:
            raise RuntimeError(f"RCSP response arrived on unexpected HID channel {ch}")
        pkt = parse_rcsp(raw)
        if pkt.is_cmd or pkt.opcode != opcode or pkt.sn != sn or pkt.status != 0:
            raise RuntimeError(
                f"RCSP 0x{opcode:02x} mismatch: is_cmd={pkt.is_cmd} op=0x{pkt.opcode:02x} "
                f"sn={pkt.sn} status=0x{pkt.status:02x}"
            )
        return pkt


@dataclass
class UpgradeResult:
    bytes_sent: int
    blocks_sent: int
    completed: bool
    loader_downloaded: bool = False


def run_hid_ota(
    transport: HidTransport,
    firmware: bytes,
    stage_cb: Optional[Callable[[str], None]] = None,
    progress_cb: Optional[Callable[[int, int, int], None]] = None,
    rng: Callable[[int], bytes] = os.urandom,
) -> UpgradeResult:
    """Execute the full Jieli HID OTA handshake and E5 transfer loop."""
    if not firmware:
        raise ValueError("firmware is empty")
    emit = stage_cb or (lambda _s: None)

    # 1. HID preparation reset (channel 0, sub_type 1, empty payload -> expect channel 1)
    emit("auth")
    # Drain any stale HID reports left over from a previous session
    while True:
        try:
            transport.receive(timeout_ms=20)
        except TimeoutError:
            break
    transport.send(b"", channel=0, sub_type=1)
    ch, _sub, _raw = transport.receive(timeout_ms=2000)
    if ch != 1:
        raise RuntimeError(f"Unexpected HID preparation channel {ch} (expected 1)")

    # 2. RCSP auth reset + 50ms pause. If the device replies with an RCSP 0x06 response,
    # it is already authenticated from a previous session and will accept 0xE1 directly.
    transport.send(RCSP_AUTH_RESET, channel=2, sub_type=0)
    already_authed = False
    try:
        ch, _sub, msg = transport.receive(timeout_ms=150)
        if ch == 2 and msg.startswith(RCSP_PREFIX):
            pkt = parse_rcsp(msg)
            if not pkt.is_cmd and pkt.opcode == 0x06 and pkt.status == 0:
                already_authed = True
    except TimeoutError:
        pass

    # 3-5. Bidirectional auth (handles both sequential and simultaneous ordering)
    if not already_authed:
        host_rand = rng(16)
        expected = b"\x01" + auth_encrypt(host_rand)
        transport.send(b"\x00" + host_rand, channel=2, sub_type=0)

        host_authed_dev = False
        dev_authed_host = False
        auth_deadline = time.monotonic() + 5.0
        while not (host_authed_dev and dev_authed_host):
            rem_ms = int((auth_deadline - time.monotonic()) * 1000)
            if rem_ms <= 0:
                raise TimeoutError("HID authentication timed out")
            ch, _sub, msg = transport.receive(timeout_ms=rem_ms)
            if ch != 2:
                continue
            if len(msg) == 17 and msg[0] == 0x01:
                if msg != expected:
                    raise RuntimeError("Device authentication ciphertext mismatch")
                transport.send(AUTH_PASS, channel=2, sub_type=0)
                host_authed_dev = True
            elif len(msg) == 17 and msg[0] == 0x00:
                transport.send(b"\x01" + auth_encrypt(msg[1:]), channel=2, sub_type=0)
            elif msg == AUTH_PASS:
                dev_authed_host = True
            elif msg.startswith(RCSP_PREFIX):
                continue
            else:
                raise RuntimeError(f"Unexpected HID auth frame: {msg.hex()}")

    # 6. RCSP E1 (get identity offset/len) -> E2 (verify firmware) -> E3 (enter update)
    emit("prepare")
    e1 = transport.transact(0xE1, sn=1, payload=b"")
    if len(e1.payload) != 6:
        raise RuntimeError(f"E1 payload length invalid: {len(e1.payload)}")
    id_off, id_len = struct.unpack(">IH", e1.payload)
    if id_off > len(firmware) or id_len > len(firmware) - id_off:
        raise RuntimeError(f"E1 identity range out of bounds: off={id_off} len={id_len} fw={len(firmware)}")

    # On single-bank runtime firmware (id_len == 0), data[0] selects the update channel
    # (0x00=RCSP_BLE, 0x01=RCSP_SPP, 0x02=RCSP_HID) so the device downloads usb_hid_ota.bin.
    e2_payload = firmware[id_off:id_off + id_len] if id_len > 0 else b"\x02"
    e2 = transport.transact(0xE2, sn=2, payload=e2_payload)
    if e2.payload != b"\x00":
        raise RuntimeError(f"Device rejected firmware in E2: {e2.payload.hex()}")

    if id_len > 0:
        transport.transact(0xE3, sn=3, payload=b"")

    # 7. E5 block transfer loop
    emit("transfer")
    blocks = 0
    covered = 0
    seen_end = 0
    last_activity = time.monotonic()

    while time.monotonic() - last_activity < 30.0:
        rem_ms = min(8000, max(1, int((30.0 - (time.monotonic() - last_activity)) * 1000)))
        try:
            ch, _sub, raw = transport.receive(timeout_ms=rem_ms)
        except TimeoutError:
            continue
        except ConnectionError:
            if blocks > 0:
                return UpgradeResult(covered, blocks, True)
            raise RuntimeError("HID disconnected before any firmware block was transferred")

        if ch != 2:
            continue
        pkt = parse_rcsp(raw)
        if not pkt.is_cmd:
            continue
        last_activity = time.monotonic()

        if pkt.opcode == 0xE5:
            if len(pkt.payload) != 6:
                transport.send(rcsp_response(0xE5, pkt.sn, b"", status=0), channel=2, sub_type=0)
                continue
            off, length = struct.unpack(">IH", pkt.payload)
            if off == 0 and length == 0:
                # End of E5 transfer -> query E6 status, then send 0x0B (switch/reboot)
                transport.send(rcsp_response(0xE5, pkt.sn, b"", status=0), channel=2, sub_type=0)
                emit("verify")
                e6 = transport.transact(0xE6, sn=4, payload=b"", timeout_ms=10000)
                sta = e6.payload[0] if e6.payload else 0
                if sta == 0x80:
                    try:
                        transport.send(rcsp_command(0x0B, sn=5, payload=b"\x00", need_resp=True), channel=2, sub_type=0)
                        try:
                            transport.receive(timeout_ms=1500)
                        except (TimeoutError, ConnectionError):
                            pass
                    except ConnectionError:
                        pass
                    return UpgradeResult(covered, blocks, completed=False, loader_downloaded=True)
                if sta != 0x00:
                    raise RuntimeError(f"Device reported OTA verify error in E6: status=0x{sta:02x}")
                emit("reboot")
                try:
                    transport.send(rcsp_command(0x0B, sn=5, payload=b"\x00", need_resp=True), channel=2, sub_type=0)
                    try:
                        transport.receive(timeout_ms=1500)
                    except (TimeoutError, ConnectionError):
                        pass
                except ConnectionError:
                    pass
                return UpgradeResult(covered, blocks, completed=True, loader_downloaded=False)
            if off > len(firmware) or length > len(firmware) - off:
                raise RuntimeError(f"Device requested out-of-bounds E5 block: off={off} len={length}")
            if length >= MAX_E5_BLOCK:
                raise RuntimeError(f"Device requested oversized E5 block: len={length}")
            chunk = firmware[off:off + length]
            try:
                transport.send(rcsp_response(0xE5, pkt.sn, chunk, status=0), channel=2, sub_type=0)
            except ConnectionError:
                if blocks > 0:
                    return UpgradeResult(covered, blocks, True)
                raise
            blocks += 1
            seen_end = max(seen_end, off + length)
            covered = min(len(firmware), seen_end)
            if progress_cb:
                progress_cb(covered, len(firmware), blocks)
        elif pkt.opcode == 0xE6:
            emit("verify")
            status = pkt.payload[0] if pkt.payload else 0xFF
            try:
                transport.send(rcsp_response(0xE6, pkt.sn, b"\x00", status=0), channel=2, sub_type=0)
            except ConnectionError:
                pass
            if status == 0x80:
                return UpgradeResult(covered, blocks, completed=False, loader_downloaded=True)
            if status != 0x00:
                raise RuntimeError(f"Device reported OTA verify error in E6: status=0x{status:02x}")
            emit("reboot")
            try:
                transport.send(rcsp_command(0x0B, sn=4, payload=b"\x00", need_resp=True), channel=2, sub_type=0)
                try:
                    transport.receive(timeout_ms=1500)
                except (TimeoutError, ConnectionError):
                    pass
            except ConnectionError:
                pass
            return UpgradeResult(covered, blocks, completed=True, loader_downloaded=False)
        elif pkt.opcode == 0xE8:
            try:
                transport.send(rcsp_response(0xE8, pkt.sn, b"", status=0), channel=2, sub_type=0)
            except ConnectionError:
                if blocks > 0:
                    return UpgradeResult(covered, blocks, True)
                raise
        else:
            transport.send(rcsp_response(pkt.opcode, pkt.sn, b"", status=0), channel=2, sub_type=0)

    raise TimeoutError("Device did not finish/reboot within 30s of last activity")
