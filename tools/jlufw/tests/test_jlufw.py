"""Run from tools/:  python3 -m unittest discover -s jlufw/tests -t . -v"""
import os
import struct
import unittest
from pathlib import Path

from jlufw.builder import build_ufw
from jlufw.jlcrypt import crc16, enc_crypt, sfc_crypt, sfc_block_key
from jlufw.jlfs import ENTRY_SIZE, find_root_key, header_crc_ok
from jlufw.repack import repack_ufw
from jlufw.ufw import app_body, crc_report, pack_fwsc, parse_ufw, unpack_fwsc


def _find_stock_fwsc() -> Path:
    env = os.environ.get("REVCHOCO_STOCK_FWSC")
    if env:
        return Path(env)
    here = Path(__file__).resolve()
    candidates = [
        here.parents[3] / "re" / "firmware_analysis" / "FootCtrl_051.fwsc",
        here.parents[3] / "FootCtrl_051.fwsc",
    ]
    if len(here.parents) > 4:
        candidates.append(here.parents[4] / "FootCtrl_051.fwsc")
    for cand in candidates:
        if cand.exists():
            return cand
    return candidates[0]


STOCK = _find_stock_fwsc()


class Primitives(unittest.TestCase):
    def test_crc16_ccitt_xmodem_vector(self):
        self.assertEqual(crc16(b"123456789"), 0x31C3)

    def test_enc_keystream_vector(self):
        # Observed in FootCtrl_051.fwsc @0x60: 32 zero bytes scrambled with key 0x2130.
        expect = bytes.fromhex("3060c0a14284083143860c183060e1c2840810204080002163e7cebd5b970f3f")
        self.assertEqual(enc_crypt(bytes(32), 0x2130), expect)

    def test_enc_symmetric(self):
        data = bytes(range(200))
        self.assertEqual(enc_crypt(enc_crypt(data, 0x1234), 0x1234), data)

    def test_sfc_unaligned_matches_aligned(self):
        data = bytes((i * 7) & 0xFF for i in range(300))
        full = sfc_crypt(data, 0x980F, 0)
        self.assertEqual(sfc_crypt(data[45:200], 0x980F, 45), full[45:200])
        self.assertEqual(full[32:64], enc_crypt(data[32:64], sfc_block_key(0x980F, 32)))

    def test_standalone_build_ufw_crcs(self):
        body = bytes((i * 13) & 0xFF for i in range(64))
        bank_hdr_body = struct.pack("<HHIIH", 1, len(body), 0x12000, 0x10, crc16(body))
        uboot = bank_hdr_body + struct.pack("<H", crc16(bank_hdr_body)) + body
        app = bytes((i * 31) & 0xFF for i in range(512))
        cfg = bytes(range(64))
        ota = b"\xff" * 64
        ufw = build_ufw(app, uboot, ota, cfg, root_key=0x980F)
        rep = crc_report(parse_ufw(ufw, root_key=0x980F))
        self.assertGreaterEqual(len(rep), 8)
        bad = [r for r in rep if not r[3]]
        self.assertEqual(bad, [], f"failed CRCs: {bad}")


@unittest.skipUnless(STOCK.exists(), "stock firmware not present")
class StockImage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob = STOCK.read_bytes()
        cls.u = parse_ufw(cls.blob, 0x980F)

    def test_two_images_found(self):
        self.assertEqual([img.file_pos for img in self.u.images], [0x414, 0x51D74])
        for img in self.u.images:
            self.assertEqual(img.header.pid, "AC636N_TRANS")
            self.assertIsNotNone(img.app)
            self.assertEqual(img.app.entry_point, 0x1E00120)

    def test_all_crcs(self):
        rep = crc_report(self.u)
        self.assertGreaterEqual(len(rep), 17)
        bad = [r for r in rep if not r[3]]
        self.assertEqual(bad, [])

    def test_root_key_bruteforce_unique(self):
        self.assertEqual(find_root_key(self.blob, 0x1414), 0x980F)

    def test_app_area_reencrypt_bytes_identical(self):
        for img in self.u.images:
            app = img.app
            raw = self.blob[app.file_pos:app.file_pos + app.head.size]
            plain = sfc_crypt(raw, app.root_key, 0)
            self.assertEqual(sfc_crypt(plain, app.root_key, 0), raw)
            self.assertEqual(crc16(app_body(self.blob, img)), app.head.data_crc)

    def test_header_reencrypt_bytes_identical(self):
        for img in self.u.images:
            for pos in [img.file_pos + ENTRY_SIZE * (1 + i) for i in range(len(img.entries))]:
                raw = self.blob[pos:pos + ENTRY_SIZE]
                plain = enc_crypt(raw, 0xFFFF)
                self.assertTrue(header_crc_ok(plain))
                self.assertEqual(enc_crypt(plain, 0xFFFF), raw)

    def test_ufw_and_fwsc_repack_byte_exact(self):
        ufw, _ = unpack_fwsc(self.blob)
        from jlufw.jlfs import app_file_data
        img0 = self.u.images[0]
        app_e = next(e for e in img0.app.entries if e.name == "app.bin")
        stock_app = app_file_data(self.blob, img0.app, app_e)
        repacked = repack_ufw(self.blob, stock_app, root_key=0x980F)
        self.assertEqual(repacked, ufw)
        self.assertEqual(pack_fwsc(repacked, "FootCtrl_051"), self.blob)


if __name__ == "__main__":
    unittest.main()
