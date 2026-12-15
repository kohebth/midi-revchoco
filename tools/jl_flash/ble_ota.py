"""Jieli BLE RCSP OTA transport and state machine over Linux BlueZ D-Bus.

Uses system Python `dbus` + `gi.repository.GLib` (zero pip dependencies).
Verified against SincoOTA.apk:
  Service: 0000ae00-0000-1000-8000-00805f9b34fb (fallback ae40)
  Write  : 0000ae01-0000-1000-8000-00805f9b34fb (fallback ae41)
  Notify : 0000ae02-0000-1000-8000-00805f9b34fb (fallback ae42)
  Auth   : identical SAFER+ auth_encrypt (AUTH_ADDRESS + AUTH_LINK_KEY in libjl_ota_auth.so)
"""
from __future__ import annotations

import os
import queue
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

from .hid_ota import (
    AUTH_PASS,
    MAX_E5_BLOCK,
    RCSP_PREFIX,
    RCSP_TRAILER,
    RcspPacket,
    UpgradeResult,
    parse_rcsp,
    rcsp_command,
    rcsp_response,
)
from .rcsp_auth import auth_encrypt

UUID_PAIRS = (
    ("0000ae01-0000-1000-8000-00805f9b34fb", "0000ae02-0000-1000-8000-00805f9b34fb"),
    ("0000ae41-0000-1000-8000-00805f9b34fb", "0000ae42-0000-1000-8000-00805f9b34fb"),
)


class RcspStreamParser:
    """Reassemble BLE notification fragments into complete RCSP packets or raw auth frames."""

    def __init__(self) -> None:
        self.buf = bytearray()

    def feed(self, chunk: bytes) -> list[bytes]:
        self.buf += chunk
        out: list[bytes] = []
        while self.buf:
            if self.buf.startswith(RCSP_PREFIX):
                if len(self.buf) < 8:
                    break
                body_len = struct.unpack_from(">H", self.buf, 5)[0]
                total = body_len + 8
                if len(self.buf) < total:
                    break
                if self.buf[total - 1] == RCSP_TRAILER:
                    out.append(bytes(self.buf[:total]))
                    del self.buf[:total]
                    continue
                # Bad trailer: drop first byte and resync
                del self.buf[:1]
            elif self.buf[0] in (0x00, 0x01) and len(self.buf) >= 17:
                out.append(bytes(self.buf[:17]))
                del self.buf[:17]
            elif self.buf.startswith(AUTH_PASS):
                out.append(bytes(self.buf[:len(AUTH_PASS)]))
                del self.buf[:len(AUTH_PASS)]
            elif self.buf[0] in (0x00, 0x01, 0x02) and len(self.buf) < 17:
                # Could be an incomplete auth frame; wait for more bytes unless prefix is inside
                idx = self.buf.find(RCSP_PREFIX, 1)
                if idx > 0:
                    del self.buf[:idx]
                else:
                    break
            else:
                idx = self.buf.find(RCSP_PREFIX, 1)
                if idx > 0:
                    del self.buf[:idx]
                else:
                    # Keep last 2 bytes in case FE DC is split across notifications
                    if len(self.buf) > 2:
                        del self.buf[:-2]
                    break
        return out


class BluezBleLink:
    """BlueZ D-Bus GATT client for Jieli RCSP BLE (AE01 write / AE02 notify)."""

    def __init__(self, mac: str, adapter: str = "hci0"):
        self.mac = mac.upper()
        self.adapter = adapter
        self._bus = None
        self._loop = None
        self._thread: Optional[threading.Thread] = None
        self._dev_path = f"/org/bluez/{adapter}/dev_{self.mac.replace(':', '_')}"
        self._write_char = None
        self._notify_char = None
        self._notify_path: Optional[str] = None
        self._mtu = 20
        self._rx_chunks: queue.Queue[Optional[bytes]] = queue.Queue()
        self._parser = RcspStreamParser()
        self._rx_frames: queue.Queue[Optional[bytes]] = queue.Queue()
        self.disconnected = False

    def connect(self, timeout: float = 25.0) -> tuple[str, str, int]:
        import dbus
        import dbus.mainloop.glib
        from gi.repository import GLib

        dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
        self._bus = dbus.SystemBus()
        self._loop = GLib.MainLoop()

        om = dbus.Interface(self._bus.get_object("org.bluez", "/"), "org.freedesktop.DBus.ObjectManager")
        if self._dev_path not in om.GetManagedObjects():
            adapter_obj = self._bus.get_object("org.bluez", f"/org/bluez/{self.adapter}")
            adapter = dbus.Interface(adapter_obj, "org.bluez.Adapter1")
            started = False
            try:
                adapter.StartDiscovery()
                started = True
            except Exception:
                pass
            try:
                scan_end = time.monotonic() + min(timeout, 8.0)
                while time.monotonic() < scan_end:
                    if self._dev_path in om.GetManagedObjects():
                        break
                    time.sleep(0.2)
                else:
                    raise TimeoutError(f"BLE device {self.mac} not found during scan")
            finally:
                if started:
                    try:
                        adapter.StopDiscovery()
                    except Exception:
                        pass
                    time.sleep(0.4)

        dev_obj = self._bus.get_object("org.bluez", self._dev_path)
        dev_iface = dbus.Interface(dev_obj, "org.bluez.Device1")
        props = dbus.Interface(dev_obj, "org.freedesktop.DBus.Properties")

        if not bool(props.Get("org.bluez.Device1", "Connected")):
            last_exc = None
            for attempt in range(4):
                try:
                    dev_iface.Connect(timeout=25)
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
                    time.sleep(0.8)
            if last_exc is not None:
                raise last_exc

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if bool(props.Get("org.bluez.Device1", "ServicesResolved")):
                break
            time.sleep(0.15)
        else:
            raise TimeoutError(f"GATT ServicesResolved timed out for {self.mac}")

        # Discover AE01/AE02 under service 0xAE00 (avoid colliding with trans_data 0xAE30 loopback)
        om = dbus.Interface(self._bus.get_object("org.bluez", "/"), "org.freedesktop.DBus.ObjectManager")
        objs = om.GetManagedObjects()
        svc_uuids: dict[str, str] = {}
        for path, ifaces in objs.items():
            if not str(path).startswith(self._dev_path + "/"):
                continue
            svc = ifaces.get("org.bluez.GattService1")
            if svc:
                svc_uuids[str(path)] = str(svc["UUID"]).lower()

        ae00_chars: dict[str, tuple[str, dict]] = {}
        any_chars: dict[str, tuple[str, dict]] = {}
        for path, ifaces in objs.items():
            if not str(path).startswith(self._dev_path + "/"):
                continue
            ch = ifaces.get("org.bluez.GattCharacteristic1")
            if ch:
                u = str(ch["UUID"]).lower()
                parent_svc = svc_uuids.get(str(ch.get("Service", "")), "")
                if parent_svc == "0000ae00-0000-1000-8000-00805f9b34fb":
                    ae00_chars[u] = (str(path), ch)
                any_chars[u] = (str(path), ch)

        write_path = notify_path = None
        write_uuid = notify_uuid = ""
        for table in (ae00_chars, any_chars):
            for wu, nu in UUID_PAIRS:
                if wu in table and nu in table:
                    write_uuid, notify_uuid = wu, nu
                    write_path = table[wu][0]
                    notify_path = table[nu][0]
                    mtu_val = table[wu][1].get("MTU")
                    if mtu_val is not None:
                        self._mtu = max(20, int(mtu_val) - 3)
                    break
            if write_path:
                break
        if not write_path or not notify_path:
            raise RuntimeError(f"Jieli RCSP characteristics (AE01/AE02) not found; saw {sorted(any_chars)}")

        self._write_char = dbus.Interface(self._bus.get_object("org.bluez", write_path), "org.bluez.GattCharacteristic1")
        self._notify_char = dbus.Interface(self._bus.get_object("org.bluez", notify_path), "org.bluez.GattCharacteristic1")
        self._notify_path = notify_path

        def on_props_changed(iface, changed, _invalidated, path=None):
            if iface == "org.bluez.GattCharacteristic1" and path == self._notify_path and "Value" in changed:
                raw = bytes(changed["Value"])
                for frame in self._parser.feed(raw):
                    self._rx_frames.put(frame)
            elif iface == "org.bluez.Device1" and path == self._dev_path and "Connected" in changed:
                if not bool(changed["Connected"]):
                    self.disconnected = True
                    self._rx_frames.put(None)

        self._bus.add_signal_receiver(
            on_props_changed,
            signal_name="PropertiesChanged",
            dbus_interface="org.freedesktop.DBus.Properties",
            path_keyword="path",
        )
        self._notify_char.StartNotify()
        self._thread = threading.Thread(target=self._loop.run, daemon=True)
        self._thread.start()
        return write_uuid, notify_uuid, self._mtu

    def close(self) -> None:
        if self._notify_char is not None:
            try:
                self._notify_char.StopNotify()
            except Exception:
                pass
        if self._loop is not None:
            try:
                self._loop.quit()
            except Exception:
                pass
        if self._bus is not None:
            try:
                dev = self._bus.get_object("org.bluez", self._dev_path)
                import dbus
                dbus.Interface(dev, "org.bluez.Device1").Disconnect()
            except Exception:
                pass
            self._bus = None

    def send(self, payload: bytes) -> None:
        import dbus
        assert self._write_char is not None
        step = max(20, self._mtu)
        for i in range(0, len(payload), step):
            chunk = payload[i:i + step]
            try:
                self._write_char.WriteValue(
                    dbus.Array([dbus.Byte(b) for b in chunk], signature="y"),
                    {"type": "command"},
                )
            except Exception as exc:
                self.disconnected = True
                raise ConnectionError(f"BLE write failed: {exc}") from exc

    def receive(self, timeout_ms: int = 3000) -> bytes:
        try:
            item = self._rx_frames.get(timeout=max(timeout_ms, 1) / 1000.0)
        except queue.Empty:
            raise TimeoutError("BLE receive timed out")
        if item is None:
            raise ConnectionError("BLE device disconnected")
        return item


def ble_authenticate(link, rng: Callable[[int], bytes] = os.urandom) -> None:
    """Run Jieli bidirectional BLE RCSP authentication (libjl_ota_auth.so).

    Handles both sequential auth (device replies 0x01 then sends 0x00) and
    simultaneous auth (device sends its 0x00 challenge before replying 0x01).
    """
    host_rand = rng(16)
    expected = b"\x01" + auth_encrypt(host_rand)
    link.send(b"\x00" + host_rand)

    host_authed_dev = False
    dev_authed_host = False
    deadline = time.monotonic() + 5.0
    while not (host_authed_dev and dev_authed_host):
        rem = int((deadline - time.monotonic()) * 1000)
        if rem <= 0:
            raise TimeoutError("BLE authentication timed out")
        msg = link.receive(timeout_ms=rem)
        if len(msg) == 17 and msg[0] == 0x01:
            if msg != expected:
                raise RuntimeError(f"BLE auth ciphertext mismatch: got={msg.hex()} exp={expected.hex()}")
            link.send(AUTH_PASS)
            host_authed_dev = True
        elif len(msg) == 17 and msg[0] == 0x00:
            if msg[1:] == host_rand:
                raise RuntimeError("BLE auth saw echoed host challenge (wrong GATT service, e.g. AE30 loopback)")
            link.send(b"\x01" + auth_encrypt(msg[1:]))
        elif msg == AUTH_PASS:
            dev_authed_host = True
        else:
            raise RuntimeError(f"Unexpected BLE auth frame: {msg.hex()}")


def ble_transact(link, opcode: int, sn: int, payload: bytes = b"", timeout_ms: int = 8000, retries: int = 8) -> RcspPacket:
    per_try_ms = max(1200, timeout_ms // max(1, retries))
    sent_sns: set[int] = set()
    for attempt in range(retries):
        cur_sn = (sn + attempt) & 0xFF
        sent_sns.add(cur_sn)
        link.send(rcsp_command(opcode, cur_sn, payload, need_resp=True))
        deadline = time.monotonic() + per_try_ms / 1000.0
        while True:
            rem = int((deadline - time.monotonic()) * 1000)
            if rem <= 0:
                break
            try:
                raw = link.receive(timeout_ms=rem)
            except TimeoutError:
                break
            if not raw.startswith(RCSP_PREFIX):
                continue
            pkt = parse_rcsp(raw)
            if not pkt.is_cmd and pkt.opcode == opcode and pkt.sn in sent_sns:
                if pkt.status != 0:
                    raise RuntimeError(f"BLE RCSP 0x{opcode:02x} failed with status={pkt.status:#04x}")
                return pkt
    raise TimeoutError(f"BLE RCSP 0x{opcode:02x} timed out")


def run_ble_ota(
    link,
    firmware: bytes,
    stage_cb: Optional[Callable[[str], None]] = None,
    progress_cb: Optional[Callable[[int, int, int], None]] = None,
    rng: Callable[[int], bytes] = os.urandom,
    authenticate: bool = True,
) -> UpgradeResult:
    """Run Jieli BLE RCSP OTA transfer on an open BLE link."""
    if not firmware:
        raise ValueError("firmware is empty")
    emit = stage_cb or (lambda _s: None)

    if authenticate:
        emit("auth")
        ble_authenticate(link, rng=rng)
        time.sleep(0.1)

    emit("prepare")
    e1 = ble_transact(link, 0xE1, sn=1, payload=b"")
    if len(e1.payload) != 6:
        raise RuntimeError(f"E1 payload length invalid: {len(e1.payload)}")
    id_off, id_len = struct.unpack(">IH", e1.payload)
    if id_off > len(firmware) or id_len > len(firmware) - id_off:
        raise RuntimeError(f"E1 identity range out of bounds: off={id_off} len={id_len}")

    e2_payload = firmware[id_off:id_off + id_len] if id_len > 0 else b"\x00"
    e2 = ble_transact(link, 0xE2, sn=2, payload=e2_payload)
    if e2.payload != b"\x00":
        raise RuntimeError(f"Device rejected firmware in E2: {e2.payload.hex()}")

    # On single-backup runtime firmware (id_len == 0), the device immediately starts
    # requesting ble_app_ota.bin via 0xE5 right after 0xE2 without expecting 0xE3
    # (see fw-AC63_BT_SDK rcsp_user_update.c:426). On dual-bank or inside the OTA loader
    # (id_len > 0), send 0xE3 to enter update mode.
    queued_cmd: Optional[RcspPacket] = None
    if id_len > 0:
        link.send(rcsp_command(0xE3, 3, b"", need_resp=True))
        deadline = time.monotonic() + 4.0
        while time.monotonic() < deadline:
            try:
                raw = link.receive(timeout_ms=int((deadline - time.monotonic()) * 1000))
            except ConnectionError:
                return UpgradeResult(0, 0, False)
            if not raw.startswith(RCSP_PREFIX):
                continue
            pkt = parse_rcsp(raw)
            if pkt.is_cmd:
                queued_cmd = pkt
                break
            if pkt.opcode == 0xE3 and pkt.sn == 3:
                if pkt.status != 0 or (pkt.payload and pkt.payload[0] != 0):
                    raise RuntimeError(f"Device rejected E3: status={pkt.status:#x} payload={pkt.payload.hex()}")
                break

    emit("transfer")
    blocks = 0
    seen_end = 0
    last_activity = time.monotonic()

    while time.monotonic() - last_activity < 30.0:
        if queued_cmd is not None:
            pkt = queued_cmd
            queued_cmd = None
        else:
            rem_ms = min(5000, max(1, int((30.0 - (time.monotonic() - last_activity)) * 1000)))
            try:
                raw = link.receive(timeout_ms=rem_ms)
            except TimeoutError:
                continue
            except ConnectionError:
                if blocks > 0:
                    return UpgradeResult(min(len(firmware), seen_end), blocks, True)
                return UpgradeResult(0, 0, False)

            if not raw.startswith(RCSP_PREFIX):
                continue
            pkt = parse_rcsp(raw)
            if not pkt.is_cmd:
                continue
        last_activity = time.monotonic()

        if pkt.opcode == 0xE5:
            if len(pkt.payload) != 6:
                link.send(rcsp_response(0xE5, pkt.sn, b"", status=0))
                continue
            off, length = struct.unpack(">IH", pkt.payload)
            if off == 0 and length == 0:
                # Jieli BLE OTA signals end of E5 transfer with (0, 0), followed by E6 query + 0x0B reboot
                link.send(rcsp_response(0xE5, pkt.sn, b"", status=0))
                emit("verify")
                e6 = ble_transact(link, 0xE6, sn=4, payload=b"", timeout_ms=10000)
                sta = e6.payload[0] if e6.payload else 0
                if sta == 0x80:
                    # DEVICE_UPDATE_STA_LOADER_DOWNLOAD_SUCC: single-bank Phase 1 complete.
                    # Send JL_OPCODE_SWITCH_DEVICE (0x0B) to tell the runtime app to disconnect
                    # and jump into ble_app_ota.bin for Phase 2.
                    try:
                        link.send(rcsp_command(0x0B, sn=5, payload=b"\x00", need_resp=True))
                        try:
                            link.receive(timeout_ms=1500)
                        except (TimeoutError, ConnectionError):
                            pass
                    except ConnectionError:
                        pass
                    return UpgradeResult(min(len(firmware), seen_end), blocks, False)
                if sta != 0:
                    raise RuntimeError(f"Device reported OTA verify error in E6: {e6.payload.hex()}")
                emit("reboot")
                try:
                    ble_transact(link, 0x0B, sn=5, payload=b"\x00", timeout_ms=3000)
                except (TimeoutError, ConnectionError):
                    pass
                return UpgradeResult(min(len(firmware), seen_end), blocks, True)

            if off > len(firmware) or length > len(firmware) - off:
                raise RuntimeError(f"Out-of-bounds E5 block: off={off} len={length}")
            if length >= MAX_E5_BLOCK:
                raise RuntimeError(f"Oversized E5 block: len={length}")
            chunk = firmware[off:off + length]
            try:
                link.send(rcsp_response(0xE5, pkt.sn, chunk, status=0))
            except ConnectionError:
                if blocks > 0:
                    return UpgradeResult(min(len(firmware), seen_end), blocks, True)
                raise
            blocks += 1
            seen_end = max(seen_end, off + length)
            if progress_cb:
                progress_cb(min(len(firmware), seen_end), len(firmware), blocks)
        elif pkt.opcode == 0xE8:
            try:
                link.send(rcsp_response(0xE8, pkt.sn, b"", status=0))
            except ConnectionError:
                if blocks > 0:
                    return UpgradeResult(min(len(firmware), seen_end), blocks, True)
                raise
        else:
            link.send(rcsp_response(pkt.opcode, pkt.sn, b"", status=0))

    raise TimeoutError("BLE OTA timed out waiting for device")
