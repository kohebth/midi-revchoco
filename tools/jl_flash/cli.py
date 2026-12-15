"""Linux USB firmware flasher CLI for SINCO / Jieli AC636N devices.

Usage (from tools/):
    python3 -m jl_flash probe
    python3 -m jl_flash hid-probe
    python3 -m jl_flash enter-ota
    python3 -m jl_flash flash ../FootCtrl_051.fwsc
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Optional

from .ble_ota import BluezBleLink, ble_authenticate, ble_transact, run_ble_ota
from .hid_ota import (
    HID_OTA_PID,
    HID_OTA_VID,
    HidRawDevice,
    HidTransport,
    find_hid_ota_devices,
    run_hid_ota,
)
from .midi_proto import (
    AlsaRawMidi,
    ENTER_UPGRADE_SYSEX,
    find_sinco_midi_devices,
    probe_identity,
    run_midi_ota_session,
    send_enter_upgrade,
)


def _pick_midi(explicit: Optional[str]) -> str:
    if explicit:
        return explicit
    devs = find_sinco_midi_devices()
    if not devs:
        raise RuntimeError("No SINCO MIDI device (4353:4b4d) found in /dev/snd/midi*")
    if len(devs) > 1:
        raise RuntimeError(f"Multiple SINCO MIDI devices found: {devs}; specify --midi")
    return devs[0][0]


def _wait_for_hid_ota(timeout: float = 15.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        devs = find_hid_ota_devices()
        if len(devs) == 1:
            return devs[0]
        if len(devs) > 1:
            raise RuntimeError(f"Multiple HID OTA devices found: {devs}")
        time.sleep(0.1)
    raise TimeoutError(
        f"Timed out waiting {timeout:.0f}s for HID OTA device {HID_OTA_VID:04x}:{HID_OTA_PID:04x}"
    )


def _wait_for_midi_return(timeout: float = 15.0) -> Optional[str]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        devs = find_sinco_midi_devices()
        if devs:
            return devs[0][0]
        time.sleep(0.2)
    return None


def _verify_firmware_file(path: Path) -> bytes:
    data = path.read_bytes()
    if not data:
        raise ValueError(f"{path} is empty")
    try:
        from jlufw.ufw import crc_report, parse_ufw, unpack_fwsc
    except ImportError:
        print("WARN: jlufw not importable; skipping UFW CRC pre-check", file=sys.stderr)
        return data
    if path.suffix.lower() == ".fwsc":
        data, meta = unpack_fwsc(data)
        name_len = len(path.stem)
        decoded = bytes((b - i - 1) & 0xFF for i, b in enumerate(meta[:name_len])).decode("latin1")
        print(f"Unpacked .fwsc -> pure .ufw ({len(data)} bytes, embedded tag={decoded!r})")
    u = parse_ufw(data, root_key=0x980F)
    rep = crc_report(u)
    bad = [r for r in rep if not r[3]]
    if not u.images or bad:
        raise ValueError(
            f"{path} failed jlufw verification (images={len(u.images)}, bad_crcs={len(bad)}). "
            f"Pass --force to bypass."
        )
    pids = sorted({img.header.pid for img in u.images})
    print(f"Verified {path.name}: {len(data)} bytes, {len(rep)}/{len(rep)} CRCs OK, pid={pids}")
    return data


def cmd_probe(a) -> int:
    devs = find_sinco_midi_devices()
    if not devs and not a.midi:
        print("No SINCO MIDI device (4353:4b4d) found.")
        hid_devs = find_hid_ota_devices()
        if hid_devs:
            print(f"Note: HID OTA device ({HID_OTA_VID:04x}:{HID_OTA_PID:04x}) IS present at {hid_devs}")
        return 1
    dev = _pick_midi(a.midi)
    name, raw = probe_identity(dev, timeout=a.timeout)
    print(f"MIDI device : {dev}")
    print(f"Identity    : {name!r}")
    print(f"Raw reply   : {raw.hex(' ')}")
    return 0


def cmd_hid_probe(_a) -> int:
    devs = find_hid_ota_devices()
    if not devs:
        print(f"No HID OTA device ({HID_OTA_VID:04x}:{HID_OTA_PID:04x}, iface 0) present.")
        return 1
    for d in devs:
        print(f"HID OTA device present: {d}")
    return 0


def cmd_enter_ota(a) -> int:
    existing = find_hid_ota_devices()
    if existing:
        print(f"Already in HID OTA mode: {existing[0]}")
        return 0
    dev = _pick_midi(a.midi)
    name, _ = probe_identity(dev)
    print(f"Connected: {name!r} on {dev}")
    print("Sending enter-upgrade SysEx (F0 22 24 35 7F F7)...")
    send_enter_upgrade(dev)
    hid_dev = _wait_for_hid_ota(timeout=a.timeout)
    print(f"HID OTA device enumerated at {hid_dev}")
    return 0


def _run_hid_flash_phases(hid_path: str, fw: bytes, on_stage, on_progress, last_pct: list, timeout: float):
    dev = HidRawDevice(hid_path)
    dev.open()
    try:
        res = run_hid_ota(HidTransport(dev), fw, stage_cb=on_stage, progress_cb=on_progress)
    finally:
        dev.close()
    if not res.loader_downloaded:
        return res
    print(f"\nPhase 1 finished ({res.bytes_sent} bytes, {res.blocks_sent} blocks); waiting for USB HID OTA loader...")
    # Wait for USB re-enumeration into usb_hid_ota.bin (4d4a:4155)
    time.sleep(2.0)
    hid_path2 = _wait_for_hid_ota(timeout=max(timeout, 15.0))
    print(f"Reconnected to USB HID OTA loader: {hid_path2}")
    last_pct[0] = -1
    dev2 = HidRawDevice(hid_path2)
    dev2.open()
    try:
        return run_hid_ota(HidTransport(dev2), fw, stage_cb=on_stage, progress_cb=on_progress)
    finally:
        dev2.close()


def cmd_flash(a) -> int:
    fw_path = Path(a.firmware)
    fw = fw_path.read_bytes() if a.force else _verify_firmware_file(fw_path)

    last_pct = [-1]

    def on_stage(stage: str) -> None:
        print(f"[stage] {stage}")

    def on_progress(sent: int, total: int, blocks: int) -> None:
        pct = int(sent * 100 / total) if total else 100
        if pct != last_pct[0]:
            last_pct[0] = pct
            print(f"\r[flash] {pct:3d}% ({sent}/{total} bytes, {blocks} blocks)", end="", flush=True)

    hid_devs = find_hid_ota_devices()
    if hid_devs and a.mode in ("auto", "hid"):
        if len(hid_devs) > 1:
            raise RuntimeError(f"Multiple HID OTA devices connected: {hid_devs}")
        hid_path = hid_devs[0]
        print(f"Device already in HID OTA mode: {hid_path}")
        if a.dry_run:
            print(f"Dry-run OK: HID OTA device ready at {hid_path}. Stopping before flashing.")
            return 0
        res = _run_hid_flash_phases(hid_path, fw, on_stage, on_progress, last_pct, a.timeout)
        print(f"\nHID transfer finished: {res.bytes_sent} bytes in {res.blocks_sent} blocks.")
    elif a.mode == "hid":
        if a.skip_midi:
            print("Waiting for HID OTA device (--skip-midi)...")
            hid_path = _wait_for_hid_ota(timeout=a.timeout)
        else:
            midi_dev = _pick_midi(a.midi)
            name, _ = probe_identity(midi_dev)
            print(f"Runtime device: {name!r} on {midi_dev}")
            if a.dry_run:
                print("Dry-run OK: firmware verified and live MIDI identity confirmed. Stopping before enter-upgrade.")
                return 0
            print("Switching device to HID OTA mode...")
            send_enter_upgrade(midi_dev)
            hid_path = _wait_for_hid_ota(timeout=a.timeout)
            print(f"HID OTA device enumerated: {hid_path}")
        res = _run_hid_flash_phases(hid_path, fw, on_stage, on_progress, last_pct, a.timeout)
        print(f"\nHID transfer finished: {res.bytes_sent} bytes in {res.blocks_sent} blocks.")
    else:
        # MIDI SysEx 0x30 OTA (with automatic fallback to HID OTA if device switches to 4d4a:4155)
        midi_dev = _pick_midi(a.midi)
        name, _ = probe_identity(midi_dev)
        print(f"Runtime device: {name!r} on {midi_dev}")
        if a.dry_run:
            print("Dry-run OK: firmware verified and live MIDI identity confirmed. Stopping before enter-upgrade.")
            return 0
        print("Starting MIDI SysEx OTA (sending F0 22 24 35 7F F7)...")
        try:
            with AlsaRawMidi(midi_dev) as midi:
                res = run_midi_ota_session(midi, fw, send_enter=True, progress_cb=on_progress)
            print(f"\nMIDI OTA finished: {res.bytes_sent} bytes in {res.blocks_sent} blocks (final={res.final_offset:#x}).")
        except ConnectionError:
            if a.mode == "midi":
                raise
            print("\nMIDI disconnected after enter-upgrade; checking for HID OTA (4d4a:4155)...")
            hid_path = _wait_for_hid_ota(timeout=a.timeout)
            print(f"HID OTA device enumerated: {hid_path}")
            res = _run_hid_flash_phases(hid_path, fw, on_stage, on_progress, last_pct, a.timeout)
            print(f"\nHID transfer finished: {res.bytes_sent} bytes in {res.blocks_sent} blocks.")

    print("Waiting for device to reboot...")
    time.sleep(2.5)
    ret_hid = find_hid_ota_devices()
    ret_midi = _wait_for_midi_return(timeout=5.0) if not ret_hid else None
    if ret_hid:
        print(f"Reboot confirmed: USB HID OTA ready on {ret_hid[0]}")
    elif ret_midi:
        try:
            name, _ = probe_identity(ret_midi, timeout=3.0)
            print(f"Reboot confirmed: {name!r} on {ret_midi}")
        except Exception as exc:
            print(f"Device returned on {ret_midi} (identity probe note: {exc})")
    else:
        print("WARN: device did not re-enumerate within timeout (check lsusb).")
    return 0


def cmd_ble_probe(a) -> int:
    link = BluezBleLink(a.mac, adapter=a.adapter)
    wu, nu, mtu = link.connect(timeout=a.timeout)
    print(f"BLE connected: {a.mac}  write={wu}  notify={nu}  chunk={mtu}B")
    try:
        ble_authenticate(link)
        print("BLE RCSP auth: OK")
        e1 = ble_transact(link, 0xE1, sn=1, payload=b"")
        print(f"BLE RCSP 0xE1: {e1.payload.hex()} (len={len(e1.payload)})")
        if len(e1.payload) == 6:
            import struct
            off, ln = struct.unpack(">IH", e1.payload)
            print(f"  identity slice requested: offset={off:#x}, length={ln:#x}")
    finally:
        link.close()
    return 0


def cmd_ble_flash(a) -> int:
    fw_path = Path(a.firmware)
    fw = fw_path.read_bytes() if a.force else _verify_firmware_file(fw_path)

    last_pct = [-1]

    def on_stage(stage: str) -> None:
        print(f"[stage] {stage}")

    def on_progress(sent: int, total: int, blocks: int) -> None:
        pct = int(sent * 100 / total) if total else 100
        if pct != last_pct[0]:
            last_pct[0] = pct
            print(f"\r[ble-flash] {pct:3d}% ({sent}/{total} bytes, {blocks} blocks)", end="", flush=True)

    link = BluezBleLink(a.mac, adapter=a.adapter)
    wu, nu, mtu = link.connect(timeout=a.timeout)
    print(f"BLE connected: {a.mac}  write={wu}  notify={nu}  chunk={mtu}B")
    try:
        res = run_ble_ota(link, fw, stage_cb=on_stage, progress_cb=on_progress)
    finally:
        link.close()

    if (not res.completed) or (res.bytes_sent < len(fw) * 0.9):
        # Single-bank AC636N downloads ble_app_ota.bin in phase 1, then disconnects and
        # reboots into the OTA loader for phase 2 (full flash write).
        # Remove any BlueZ bond before reconnecting: ble_app_ota.bin has no LTK/HID service.
        print(f"\nPhase 1 finished ({res.bytes_sent} bytes, {res.blocks_sent} blocks); waiting for BLE OTA loader...")
        try:
            import dbus
            bus = dbus.SystemBus()
            adapter = dbus.Interface(bus.get_object("org.bluez", f"/org/bluez/{a.adapter}"), "org.bluez.Adapter1")
            adapter.RemoveDevice(f"/org/bluez/{a.adapter}/dev_{a.mac.upper().replace(':', '_')}")
        except Exception:
            pass
        time.sleep(2.0)
        parts = [int(x, 16) for x in a.mac.split(":")]
        alt_mac = ":".join(f"{b:02X}" for b in [(parts[0] + 1) & 0xFF] + parts[1:])
        alt_mac_last = ":".join(f"{b:02X}" for b in parts[:-1] + [(parts[-1] + 1) & 0xFF])
        reconnected = None
        last_pct[0] = -1
        for cand in (a.mac, alt_mac, alt_mac_last):
            try:
                link2 = BluezBleLink(cand, adapter=a.adapter)
                wu, nu, mtu = link2.connect(timeout=10.0)
                print(f"Reconnected to OTA loader: {cand} (chunk={mtu}B)")
                reconnected = link2
                break
            except Exception as exc:
                print(f"  reconnect {cand}: {exc}")
        if reconnected is None:
            raise RuntimeError(f"Could not reconnect to BLE OTA loader ({a.mac}, {alt_mac}, {alt_mac_last})")
        try:
            res = run_ble_ota(reconnected, fw, stage_cb=on_stage, progress_cb=on_progress)
        finally:
            reconnected.close()

    print(f"\nBLE OTA finished: {res.bytes_sent} bytes in {res.blocks_sent} blocks.")
    print("Waiting for device to reboot into runtime USB MIDI mode...")
    time.sleep(2.5)
    ret_midi = _wait_for_midi_return(timeout=15.0)
    if ret_midi:
        try:
            name, _ = probe_identity(ret_midi, timeout=3.0)
            print(f"Reboot confirmed over USB MIDI: {name!r} on {ret_midi}")
        except Exception as exc:
            print(f"Device returned on {ret_midi} (identity probe note: {exc})")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="jl_flash", description="Linux USB OTA flasher for SINCO/Jieli devices")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("probe", help="Read-only MIDI identity query")
    s.add_argument("--midi", default=None, help="Explicit /dev/snd/midiC*D* path")
    s.add_argument("--timeout", type=float, default=2.0)
    s.set_defaults(fn=cmd_probe)

    s = sub.add_parser("hid-probe", help="Check if HID OTA device (4d4a:4155) is present")
    s.set_defaults(fn=cmd_hid_probe)

    s = sub.add_parser("enter-ota", help="Send MIDI enter-upgrade and wait for HID OTA")
    s.add_argument("--midi", default=None)
    s.add_argument("--timeout", type=float, default=15.0)
    s.set_defaults(fn=cmd_enter_ota)

    s = sub.add_parser("flash", help="Verify and flash a .fwsc/.ufw image via USB MIDI or HID OTA")
    s.add_argument("firmware", help="Path to .fwsc / .ufw file")
    s.add_argument("--midi", default=None)
    s.add_argument("--mode", choices=("auto", "midi", "hid"), default="auto")
    s.add_argument("--timeout", type=float, default=15.0)
    s.add_argument("--skip-midi", action="store_true", help="Wait directly for 4d4a:4155 without sending MIDI enter-upgrade")
    s.add_argument("--force", action="store_true", help="Skip jlufw CRC pre-verification")
    s.add_argument("--dry-run", action="store_true", help="Verify image and probe device without writing")
    s.set_defaults(fn=cmd_flash)

    s = sub.add_parser("ble-probe", help="Read-only BLE RCSP auth + 0xE1 probe via BlueZ")
    s.add_argument("mac", help="BLE MAC address (e.g. AA:BB:CC:DD:EE:FF)")
    s.add_argument("--adapter", default="hci0")
    s.add_argument("--timeout", type=float, default=15.0)
    s.set_defaults(fn=cmd_ble_probe)

    s = sub.add_parser("ble-flash", help="Verify and flash a .fwsc/.ufw image via BLE RCSP OTA")
    s.add_argument("mac", help="BLE MAC address (e.g. AA:BB:CC:DD:EE:FF)")
    s.add_argument("firmware", help="Path to .fwsc / .ufw file")
    s.add_argument("--adapter", default="hci0")
    s.add_argument("--timeout", type=float, default=15.0)
    s.add_argument("--force", action="store_true", help="Skip jlufw CRC pre-verification")
    s.set_defaults(fn=cmd_ble_flash)

    a = p.parse_args(argv)
    try:
        return a.fn(a)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
