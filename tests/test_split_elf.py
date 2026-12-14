import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import split_elf  # noqa: E402


class TestMhp3rdSplitElf(unittest.TestCase):
    def test_config_valid(self) -> None:
        cfg = json.loads((ROOT / "config/mhp3rd_hd/config.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg["encrypted_eboot_size"], 2274224)
        self.assertEqual(len(cfg["encrypted_eboot_sha256"]), 64)

    def test_mips_elf_emitter(self) -> None:
        fake_text = struct.pack("<II", 0x27BDFFE0, 0x03E00008)
        elf = split_elf.build_mips_relocatable_elf(fake_text, "fn_08804000")
        self.assertEqual(elf[:4], b"\x7fELF")
        e_type, e_machine = struct.unpack_from("<HH", elf, 16)
        self.assertEqual((e_type, e_machine), (1, 8))
        self.assertIn(b"fn_08804000\x00", elf)


if __name__ == "__main__":
    unittest.main()
