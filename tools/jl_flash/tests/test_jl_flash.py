"""Unit tests for tools/jl_flash (zero hardware required).

Run from tools/:
    python3 -m unittest discover -s jl_flash/tests -t . -v
"""
from __future__ import annotations

import struct
import unittest
from collections import deque

from jl_flash.ble_ota import RcspStreamParser, run_ble_ota
from jl_flash.hid_ota import (
    AUTH_PASS,
    HID_REPORT_SIZE,
    RCSP_AUTH_RESET,
    HidTransport,
    decode_hid_report,
    encode_hid_reports,
    parse_rcsp,
    rcsp_command,
    rcsp_response,
    run_hid_ota,
)
from jl_flash.midi_proto import (
    CMD_IDENTITY,
    CMD_OTA,
    ENTER_UPGRADE_SYSEX,
    OTA_SUCCESS_ACK,
    build_ota_response,
    build_packet,
    decode_sysex,
    encode_sysex,
    parse_identity_name,
    parse_packet,
    run_midi_ota_session,
)
from jl_flash.rcsp_auth import auth_encrypt


class TestRcspAuth(unittest.TestCase):
    def test_protocol_self_test_vector(self):
        # Exact golden vector from M-UPGRADE upgrade_core JieliHidOta::protocolSelfTest @ 0x100023d20
        expected = bytes.fromhex("E5807E887BDE07630B4D0E715B3E8991")
        self.assertEqual(auth_encrypt(bytes(range(16))), expected)

    def test_invalid_lengths_rejected(self):
        with self.assertRaises(ValueError):
            auth_encrypt(b"\x00" * 15)


class TestMidiProto(unittest.TestCase):
    def test_sysex_roundtrip_all_bytes(self):
        with self.assertRaises(ValueError):
            decode_sysex(encode_sysex(b""))
        for n in (1, 2, 7, 8, 13, 34, 256):
            raw = bytes(i & 0xFF for i in range(n))
            enc = encode_sysex(raw)
            self.assertEqual(enc[0], 0xF0)
            self.assertEqual(enc[-1], 0xF7)
            self.assertTrue(all(b < 0x80 for b in enc[1:-1]))
            self.assertEqual(decode_sysex(enc), raw)

    def test_packet_and_identity(self):
        q = build_packet(CMD_IDENTITY, b"")
        self.assertEqual(q, bytes([0x00, 0x59, 0x11, 0x00, 0x00, 0x00, 0xFF]))
        self.assertEqual(parse_packet(q), (CMD_IDENTITY, b""))

        name_payload = b"FootCtrl_051".ljust(25, b"\x00") + b"\x01\x02"
        reply = build_packet(CMD_IDENTITY, name_payload)
        self.assertEqual(len(reply), 0x22)
        self.assertEqual(parse_identity_name(reply), "FootCtrl_051")

        # Corrupt checksum must fail
        bad = bytearray(reply)
        bad[-1] ^= 0x01
        with self.assertRaises(ValueError):
            parse_packet(bytes(bad))


class TestRcspAndHidFraming(unittest.TestCase):
    def test_rcsp_command_and_response_self_test_vectors(self):
        # Exact vectors from JieliHidOta::protocolSelfTest
        payload = bytes.fromhex("000010000200")
        cmd = rcsp_command(0xE5, 7, payload)
        pkt = parse_rcsp(cmd)
        self.assertTrue(pkt.is_cmd)
        self.assertTrue(pkt.need_resp)
        self.assertEqual(pkt.opcode, 0xE5)
        self.assertEqual(pkt.sn, 7)
        self.assertEqual(pkt.payload, payload)

        rsp = rcsp_response(0xE5, 7, b"abc", status=0)
        pkt2 = parse_rcsp(rsp)
        self.assertFalse(pkt2.is_cmd)
        self.assertEqual(pkt2.opcode, 0xE5)
        self.assertEqual(pkt2.sn, 7)
        self.assertEqual(pkt2.status, 0)
        self.assertEqual(pkt2.payload, b"abc")

    def test_hid_report_single_and_multi_packet(self):
        small = encode_hid_reports(b"hello", channel=2, sub_type=0)
        self.assertEqual(len(small), 1)
        self.assertEqual(len(small[0]), HID_REPORT_SIZE)
        self.assertEqual(decode_hid_report(small[0]), (2, 0, b"hello"))
        # Also test with leading Report ID 0x00 (65 bytes)
        self.assertEqual(decode_hid_report(b"\x00" + small[0]), (2, 0, b"hello"))

        big_payload = bytes(i & 0xFF for i in range(130))
        big = encode_hid_reports(big_payload, channel=2, sub_type=0)
        self.assertEqual(len(big), 3)
        self.assertTrue(all(len(r) == HID_REPORT_SIZE for r in big))
        reassembled = big[0][7:] + big[1] + big[2]
        self.assertEqual(reassembled[:len(big_payload)], big_payload)
        self.assertEqual(reassembled[len(big_payload)], 0xED)


class _MockHidDevice:
    """Simulates a Jieli HID OTA bootloader responding to host reports."""

    def __init__(self, firmware: bytes):
        self.fw = firmware
        self.rx_queue: deque[bytes] = deque()
        self.state = "prep"
        self.pending_len = 0
        self.pending_buf = bytearray()
        self.dev_rand = bytes(range(0x10, 0x20))
        self.received_fw = bytearray(len(firmware))
        self.e5_chunks = [(0, 128), (128, 128)]
        self.e5_idx = 0
        self.disconnected = False

    def _enqueue(self, payload: bytes, channel: int = 2, sub_type: int = 0) -> None:
        for rpt in encode_hid_reports(payload, channel=channel, sub_type=sub_type):
            self.rx_queue.append(rpt)

    def write_report(self, report64: bytes) -> None:
        if self.pending_len > 0:
            self.pending_buf += report64
            if len(self.pending_buf) >= self.pending_len + 1:
                payload = bytes(self.pending_buf[:self.pending_len])
                assert self.pending_buf[self.pending_len] == 0xED
                self.pending_len = 0
                self.pending_buf.clear()
                self._on_frame(2, 0, payload)
            return
        assert report64[:2] == b"JL"
        ch = (report64[2] >> 4) & 0x0F
        inner_len = struct.unpack_from(">H", report64, 4)[0]
        sub = report64[6]
        pay_len = inner_len - 1
        if pay_len <= 0x38:
            assert report64[7 + pay_len] == 0xED
            self._on_frame(ch, sub, report64[7:7 + pay_len])
        else:
            self.pending_len = pay_len
            self.pending_buf = bytearray(report64[7:])

    def _on_frame(self, ch: int, sub: int, payload: bytes) -> None:
        if self.state == "prep":
            assert ch == 0 and sub == 1 and payload == b""
            self._enqueue(b"", channel=1, sub_type=1)
            self.state = "auth_reset"
        elif self.state == "auth_reset":
            assert ch == 2 and payload == RCSP_AUTH_RESET
            self.state = "host_chal"
        elif self.state == "host_chal":
            assert len(payload) == 17 and payload[0] == 0
            self._enqueue(b"\x01" + auth_encrypt(payload[1:]))
            self.state = "host_confirm"
        elif self.state == "host_confirm":
            assert payload == AUTH_PASS
            self._enqueue(b"\x00" + self.dev_rand)
            self.state = "rev_reply"
        elif self.state == "rev_reply":
            assert payload == b"\x01" + auth_encrypt(self.dev_rand)
            self._enqueue(AUTH_PASS)
            self.state = "rcsp"
        elif self.state == "rcsp":
            pkt = parse_rcsp(payload)
            if pkt.is_cmd and pkt.opcode == 0xE1:
                self._enqueue(rcsp_response(0xE1, pkt.sn, struct.pack(">IH", 0, 16)))
            elif pkt.is_cmd and pkt.opcode == 0xE2:
                assert pkt.payload == self.fw[:16]
                self._enqueue(rcsp_response(0xE2, pkt.sn, b"\x00"))
            elif pkt.is_cmd and pkt.opcode == 0xE3:
                self._enqueue(rcsp_response(0xE3, pkt.sn, b""))
                off, ln = self.e5_chunks[0]
                self._enqueue(rcsp_command(0xE5, 10, struct.pack(">IH", off, ln)))
            elif not pkt.is_cmd and pkt.opcode == 0xE5:
                off, ln = self.e5_chunks[self.e5_idx]
                assert pkt.payload == self.fw[off:off + ln]
                self.received_fw[off:off + ln] = pkt.payload
                self.e5_idx += 1
                if self.e5_idx < len(self.e5_chunks):
                    noff, nln = self.e5_chunks[self.e5_idx]
                    self._enqueue(rcsp_command(0xE5, 10 + self.e5_idx, struct.pack(">IH", noff, nln)))
                else:
                    self._enqueue(rcsp_command(0xE8, 99, b""))
            elif not pkt.is_cmd and pkt.opcode == 0xE8:
                self.disconnected = True

    def read_report(self, _timeout_ms: int):
        if self.rx_queue:
            return self.rx_queue.popleft()
        if self.disconnected:
            raise ConnectionError("simulated reboot disconnect")
        return None


class TestMockedOtaSession(unittest.TestCase):
    def test_full_ota_session(self):
        fw = bytes((i * 13 + 7) & 0xFF for i in range(256))
        mock = _MockHidDevice(fw)
        stages: list[str] = []
        res = run_hid_ota(
            HidTransport(mock),  # type: ignore[arg-type]
            fw,
            stage_cb=stages.append,
            rng=lambda n: bytes(range(n)),
        )
        self.assertTrue(res.completed)
        self.assertEqual(res.blocks_sent, 2)
        self.assertEqual(res.bytes_sent, 256)
        self.assertEqual(bytes(mock.received_fw), fw)
        self.assertEqual(stages, ["auth", "prepare", "transfer"])


class _MockMidiOta:
    def __init__(self, fw: bytes):
        self.fw = fw
        self.rx: deque[bytes] = deque()
        self.got = bytearray(len(fw))
        self.chunks = [(0, 64), (64, 64)]
        self.idx = 0

    def _req(self, seq: int, offset: int, length: int) -> bytes:
        body = bytes([seq]) + struct.pack("<I", offset) + bytes([length & 0xFF, (length >> 8) & 0xFF, (length >> 16) & 0xFF])
        return encode_sysex(build_packet(CMD_OTA, body))

    def send(self, data: bytes) -> None:
        if data == ENTER_UPGRADE_SYSEX:
            self.rx.append(self._req(1, 0, 64))
            return
        raw = decode_sysex(data)
        cmd, payload = parse_packet(raw)
        assert cmd == CMD_OTA
        seq = payload[0]
        off = struct.unpack_from("<I", payload, 1)[0]
        ln = payload[5] | (payload[6] << 8) | (payload[7] << 16)
        body = payload[8:]
        assert len(body) == ln
        if (off >> 24) == 0xC0:
            assert body == OTA_SUCCESS_ACK
            self.rx.append(self._req(seq + 1, 0xE0000000, 0))
            return
        self.got[off:off + ln] = body
        self.idx += 1
        if self.idx < len(self.chunks):
            noff, nln = self.chunks[self.idx]
            self.rx.append(self._req(seq + 1, noff, nln))
        else:
            self.rx.append(self._req(seq + 1, 0xC0000001, 0))

    def recv_sysex(self, timeout: float = 2.0) -> bytes:
        return self.rx.popleft()


class TestMockedMidiOta(unittest.TestCase):
    def test_midi_ota_session(self):
        fw = bytes((i * 5 + 3) & 0xFF for i in range(128))
        mock = _MockMidiOta(fw)
        mock.send(ENTER_UPGRADE_SYSEX)
        res = run_midi_ota_session(mock, fw, send_enter=False)  # type: ignore[arg-type]
        self.assertEqual(res.blocks_sent, 2)
        self.assertEqual(res.bytes_sent, 128)
        self.assertEqual(res.final_offset, 0xE0000000)
        self.assertEqual(bytes(mock.got), fw)


class _MockBleLink:
    def __init__(self, fw: bytes):
        self.fw = fw
        self.rx: deque[bytes] = deque()
        self.state = "host_chal"
        self.dev_rand = bytes(range(0x20, 0x30))
        self.got = bytearray(len(fw))
        self.chunks = [(0, 64), (64, 64)]
        self.idx = 0

    def send(self, payload: bytes) -> None:
        if self.state == "host_chal":
            assert len(payload) == 17 and payload[0] == 0
            self.rx.append(b"\x01" + auth_encrypt(payload[1:]))
            self.state = "host_confirm"
        elif self.state == "host_confirm":
            assert payload == AUTH_PASS
            self.rx.append(b"\x00" + self.dev_rand)
            self.state = "rev_reply"
        elif self.state == "rev_reply":
            assert payload == b"\x01" + auth_encrypt(self.dev_rand)
            self.rx.append(AUTH_PASS)
            self.state = "rcsp"
        elif self.state == "rcsp":
            pkt = parse_rcsp(payload)
            if pkt.is_cmd and pkt.opcode == 0xE1:
                self.rx.append(rcsp_response(0xE1, pkt.sn, struct.pack(">IH", 0, 16)))
            elif pkt.is_cmd and pkt.opcode == 0xE2:
                assert pkt.payload == self.fw[:16]
                self.rx.append(rcsp_response(0xE2, pkt.sn, b"\x00"))
            elif pkt.is_cmd and pkt.opcode == 0xE3:
                self.rx.append(rcsp_response(0xE3, pkt.sn, b"\x00"))
                off, ln = self.chunks[0]
                self.rx.append(rcsp_command(0xE5, 10, struct.pack(">IH", off, ln)))
            elif not pkt.is_cmd and pkt.opcode == 0xE5:
                if self.idx < len(self.chunks):
                    off, ln = self.chunks[self.idx]
                    assert pkt.payload == self.fw[off:off + ln]
                    self.got[off:off + ln] = pkt.payload
                    self.idx += 1
                    if self.idx < len(self.chunks):
                        noff, nln = self.chunks[self.idx]
                        self.rx.append(rcsp_command(0xE5, 10 + self.idx, struct.pack(">IH", noff, nln)))
                    else:
                        self.rx.append(rcsp_command(0xE5, 20, struct.pack(">IH", 0, 0)))
            elif pkt.is_cmd and pkt.opcode == 0xE6:
                self.rx.append(rcsp_response(0xE6, pkt.sn, b"\x00"))
            elif pkt.is_cmd and pkt.opcode == 0x0B:
                self.rx.append(rcsp_response(0x0B, pkt.sn, b"\x00"))

    def receive(self, timeout_ms: int = 3000) -> bytes:
        return self.rx.popleft()


class TestBleOta(unittest.TestCase):
    def test_stream_parser_fragmentation(self):
        p = RcspStreamParser()
        pkt = rcsp_command(0xE5, 7, bytes.fromhex("000010000200"))
        # Feed 3 bytes at a time
        got = []
        for i in range(0, len(pkt), 3):
            got.extend(p.feed(pkt[i:i + 3]))
        self.assertEqual(got, [pkt])

    def test_mocked_ble_ota_session(self):
        fw = bytes((i * 11 + 1) & 0xFF for i in range(128))
        mock = _MockBleLink(fw)
        stages: list[str] = []
        res = run_ble_ota(mock, fw, stage_cb=stages.append, rng=lambda n: bytes(range(n)))
        self.assertTrue(res.completed)
        self.assertEqual(res.blocks_sent, 2)
        self.assertEqual(bytes(mock.got), fw)
        self.assertEqual(stages, ["auth", "prepare", "transfer", "verify", "reboot"])


if __name__ == "__main__":
    unittest.main()
