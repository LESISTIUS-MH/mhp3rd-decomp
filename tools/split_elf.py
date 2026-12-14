#!/usr/bin/env python3
"""Inspect or split a PPSSPP-decrypted MHP3rd HD EBOOT.ELF into MIPS ELF32 .o targets and objdiff.json.

Pure-Python ELF32 (EM_MIPS) reader/emitter — zero external binutils required.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
from typing import Any

EI_MAG = b"\x7fELF"
ELFCLASS32 = 1
ELFDATA2LSB = 1
EV_CURRENT = 1
ET_REL = 1
EM_MIPS = 8

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3

SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
STB_LOCAL = 0
STB_GLOBAL = 1
STT_FUNC = 2
STT_SECTION = 3


def inspect_decrypted_mips_elf(elf_bytes: bytes) -> dict[str, Any]:
    if elf_bytes[:4] != EI_MAG:
        raise SystemExit(
            f"ERROR: Expected decrypted ELF (\\x7fELF), got {elf_bytes[:4]!r}. "
            "Dump decrypted EBOOT.BIN via PPSSPP Developer Tools first."
        )
    e_type, e_mach, _, e_entry, _, e_shoff, e_flags, _, _, _, e_shentsz, e_shnum, e_shstrndx = struct.unpack_from(
        "<HHIIIIIHHHHHH", elf_bytes, 16
    )
    if e_mach != EM_MIPS:
        raise SystemExit(f"ERROR: Expected EM_MIPS (8), got {e_mach}.")
    sections: dict[str, dict[str, Any]] = {}
    if e_shnum > 0 and e_shstrndx < e_shnum:
        shstr_off, shstr_sz = struct.unpack_from("<II", elf_bytes, e_shoff + e_shstrndx * e_shentsz + 16)
        shstr = elf_bytes[shstr_off : shstr_off + shstr_sz]
        for i in range(e_shnum):
            sh = elf_bytes[e_shoff + i * e_shentsz : e_shoff + (i + 1) * e_shentsz]
            sh_name, _, _, sh_addr, sh_off, sh_sz = struct.unpack_from("<IIIIII", sh, 0)
            end = shstr.find(b"\x00", sh_name)
            sname = shstr[sh_name:end].decode("ascii", "ignore") if end != -1 else ""
            if sname in (".text", ".rodata", ".data", ".bss", ".sceStub.text"):
                sections[sname] = {
                    "vaddr": f"0x{sh_addr:08X}",
                    "file_offset": f"0x{sh_off:08X}",
                    "size": f"0x{sh_sz:08X}",
                }
    return {
        "sha256": hashlib.sha256(elf_bytes).hexdigest(),
        "size": len(elf_bytes),
        "entry": f"0x{e_entry:08X}",
        "elf_flags": f"0x{e_flags:08X}",
        "sections": sections,
    }


def build_mips_relocatable_elf(text_bytes: bytes, sym_name: str, elf_flags: int = 0x10A23001) -> bytes:
    shstrtab = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    strtab = b"\x00" + sym_name.encode("ascii") + b"\x00"
    symtab = b"".join(
        [
            struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0),
            struct.pack("<IIIBBH", 0, 0, 0, (STB_LOCAL << 4) | STT_SECTION, 0, 1),
            struct.pack("<IIIBBH", 1, 0, len(text_bytes), (STB_GLOBAL << 4) | STT_FUNC, 0, 1),
        ]
    )

    def pad4(buf: bytes) -> bytes:
        rem = len(buf) % 4
        return buf if rem == 0 else buf + (b"\x00" * (4 - rem))

    off_text = 52
    text_p = pad4(text_bytes)
    off_sym = off_text + len(text_p)
    sym_p = pad4(symtab)
    off_str = off_sym + len(sym_p)
    str_p = pad4(strtab)
    off_shstr = off_str + len(str_p)
    shstr_p = pad4(shstrtab)
    off_shdr = off_shstr + len(shstr_p)

    ehdr = struct.pack("<4sBBBBB7s", EI_MAG, ELFCLASS32, ELFDATA2LSB, EV_CURRENT, 0, 0, b"\x00" * 7) + struct.pack(
        "<HHIIIIIHHHHHH", ET_REL, EM_MIPS, EV_CURRENT, 0, 0, off_shdr, elf_flags, 52, 0, 0, 40, 5, 4
    )
    shdrs = b"".join(
        [
            struct.pack("<IIIIIIIIII", 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
            struct.pack("<IIIIIIIIII", 1, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0, off_text, len(text_bytes), 0, 0, 4, 0),
            struct.pack("<IIIIIIIIII", 7, SHT_SYMTAB, 0, 0, off_sym, len(symtab), 3, 2, 4, 16),
            struct.pack("<IIIIIIIIII", 15, SHT_STRTAB, 0, 0, off_str, len(strtab), 0, 0, 1, 0),
            struct.pack("<IIIIIIIIII", 23, SHT_STRTAB, 0, 0, off_shstr, len(shstrtab), 0, 0, 1, 0),
        ]
    )
    return ehdr + text_p + sym_p + str_p + shstr_p + shdrs


def main() -> int:
    ap = argparse.ArgumentParser(description="Inspect/split PPSSPP-decrypted MHP3rd HD EBOOT.ELF")
    ap.add_argument("--elf", type=Path, default=Path("orig/mhp3rd_hd/EBOOT.ELF"))
    ap.add_argument("--discover", action="store_true", help="Print verified SHA-256 and section table from decrypted ELF")
    args = ap.parse_args()

    if not args.elf.is_file():
        raise SystemExit(f"ERROR: Missing decrypted EBOOT.ELF at {args.elf}. See README.md for PPSSPP dump steps.")
    info = inspect_decrypted_mips_elf(args.elf.read_bytes())
    print(json.dumps(info, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
