"""jlufw command line: info / extract / verify for Jieli UFW containers.

    python -m jlufw info    FootCtrl_051.fwsc
    python -m jlufw verify  FootCtrl_051.fwsc
    python -m jlufw extract FootCtrl_051.fwsc work/stock_051
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .jlcrypt import HEADER_KEY, enc_crypt
from .jlfs import app_file_data, parse_bankcb, parse_isd_config, top_file_data
from .ufw import app_body, crc_report, parse_ufw


def _load(path: str, root_key):
    blob = Path(path).read_bytes()
    return parse_ufw(blob, root_key)


def cmd_info(a) -> int:
    u = _load(a.file, a.root_key)
    print(f"container: {a.file}  size={len(u.blob):#x}  trailer(JLUFW)@{u.trailer_pos:#x}" if u.trailer_pos is not None
          else f"container: {a.file}  size={len(u.blob):#x}  (no JLUFW trailer)")
    print(f"outer header (tentative): {u.outer_tentative}")
    for i, img in enumerate(u.images):
        h = img.header
        print(f"\n[img{i}] @{img.file_pos:#x} pid={h.pid!r} vid={h.vid_raw!r} flash_size={h.flash_size:#x} "
              f"fs_ver={h.fs_ver} align={h.block_align}x256 burner={h.burner_size:#x}")
        for e in img.entries:
            print(f"   {e.name:16s} off={e.offset:#010x} size={e.size:#010x} attr={e.attr:#04x} "
                  f"idx={e.index:#06x} dcrc={e.data_crc:#06x}")
        ub = img.entry("uboot.boot")
        if ub:
            for b in parse_bankcb(top_file_data(u.blob, img, ub)):
                print(f"   uboot bank: count={b.count} size={b.size:#x} load={b.load:#x} off={b.offset:#x}")
        isd = img.entry("isd_config.ini")
        if isd:
            prefix, recs = parse_isd_config(top_file_data(u.blob, img, isd))
            print(f"   isd_config: opaque prefix {len(prefix)} bytes; " +
                  ", ".join(f"{k}={v.rstrip(bytes(1)).decode('latin1') if all(32 <= c < 127 for c in v.rstrip(bytes(1))) else v.hex()}"
                            for k, v in recs))
        if img.app:
            print(f"   app area @file {img.app.file_pos:#x}  root_key={img.app.root_key:#06x}  "
                  f"entry={img.app.entry_point:#x}")
            for e in img.app.entries:
                kind = "special(flash abs)" if e.is_special else "file(app rel)"
                print(f"     {e.name:16s} off={e.offset:#010x} size={e.size:#010x} attr={e.attr:#04x} "
                      f"res={e.resvd:#04x} dcrc={e.data_crc:#06x}  {kind}")
        else:
            print("   app area: NOT decoded (root key not found)")
    for d in u.loader_dirs:
        print(f"\n[loader dir] @{d.file_pos:#x}")
        for e in d.entries:
            print(f"   {e.name:16s} off={e.offset:#08x} size={e.size:#08x} attr={e.attr:#04x} idx={e.index}")
    return 0


def cmd_verify(a) -> int:
    u = _load(a.file, a.root_key)
    rep = crc_report(u)
    bad = 0
    for label, stored, calc, ok in rep:
        print(f"{'OK ' if ok else 'BAD'} {label:40s} stored={stored:#06x} calc={calc:#06x}")
        bad += not ok
    if not u.images or any(img.app is None for img in u.images):
        print("BAD  not every image has a decoded app area")
        bad += 1
    print(f"{len(rep) - bad if bad <= len(rep) else 0}/{len(rep)} CRCs ok")
    return 1 if bad else 0


def cmd_extract(a) -> int:
    u = _load(a.file, a.root_key)
    out = Path(a.outdir)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"source": a.file, "images": [], "loader_dirs": []}
    for i, img in enumerate(u.images):
        d = out / f"img{i}"
        d.mkdir(exist_ok=True)
        m = {"file_pos": img.file_pos, "pid": img.header.pid, "flash_size": img.header.flash_size,
             "block_align": img.header.block_align, "files": {}}
        ub = img.entry("uboot.boot")
        if ub:
            raw = top_file_data(u.blob, img, ub)
            (d / "uboot.boot.raw").write_bytes(raw)
            banks = parse_bankcb(raw)
            if banks:
                b = banks[0]
                (d / "uboot.bank0.lz4hdr+lz4.bin").write_bytes(enc_crypt(raw[b.offset:b.offset + b.size], HEADER_KEY))
            m["files"]["uboot.boot"] = {"note": "LZ4 with 32 KiB maskROM dictionary; needs BR25 ROM dump to inflate"}
        isd = img.entry("isd_config.ini")
        if isd:
            (d / "isd_config.bin").write_bytes(top_file_data(u.blob, img, isd))
        if img.app:
            app = img.app
            m["app"] = {"file_pos": app.file_pos, "root_key": app.root_key, "entry_point": app.entry_point,
                        "map_base": app.entry_point - app.entries[1].offset if len(app.entries) > 1 else None,
                        "addr_kind": "offsets are app-area relative; special areas are flash absolute",
                        "entries": []}
            (d / "app_area.dec.bin").write_bytes(_app_area_plain(u.blob, img))
            for e in app.entries:
                m["app"]["entries"].append({"name": e.name, "offset": e.offset, "size": e.size,
                                            "attr": e.attr, "resvd": e.resvd, "data_crc": e.data_crc})
                if not e.is_special and e.name != "app_area_head":
                    (d / e.name).write_bytes(app_file_data(u.blob, app, e))
        manifest["images"].append(m)
    for di in u.loader_dirs:
        ld = out / f"loaders_{di.file_pos:x}"
        ld.mkdir(exist_ok=True)
        ents = []
        for e in di.entries:
            sub = di.file_pos + e.offset
            (ld / e.name).write_bytes(u.blob[sub:sub + e.size])
            ents.append({"name": e.name, "offset": e.offset, "size": e.size, "attr": e.attr})
        manifest["loader_dirs"].append({"file_pos": di.file_pos, "entries": ents})
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print(f"extracted to {out}")
    return 0


def _app_area_plain(blob: bytes, img) -> bytes:
    from .jlcrypt import sfc_crypt
    app = img.app
    raw = blob[app.file_pos:app.file_pos + app.head.size]
    return sfc_crypt(raw, app.root_key, 0)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="jlufw")
    p.add_argument("--root-key", type=lambda s: int(s, 0), default=None,
                   help="SFC root key; brute-forced from app_area_head if omitted")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, fn in (("info", cmd_info), ("verify", cmd_verify)):
        s = sub.add_parser(name)
        s.add_argument("file")
        s.set_defaults(fn=fn)
    s = sub.add_parser("extract")
    s.add_argument("file")
    s.add_argument("outdir")
    s.set_defaults(fn=cmd_extract)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
