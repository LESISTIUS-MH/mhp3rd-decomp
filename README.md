# mhp3rd-decomp

[![Discord](https://img.shields.io/badge/Discord-Monster%20Hunter%20Decompilers-5865F2?logo=discord&logoColor=white)](https://discord.gg/Qe9FjRCTgR)
[![ByteMatch](https://img.shields.io/badge/ByteMatch-Progress-10b981)](https://bytematch.dev/LESISTIUS-MH/mhp3rd-decomp)

An open-source, clean-room **matching C/C++ decompilation** project for **Monster Hunter Portable 3rd HD Ver.** (PSP ISO / PS3 HD Remaster).

> **Legal / Clean-Room Policy:** This repository contains **zero** copyrighted Capcom assets, ISOs, `EBOOT.BIN`, or decrypted `EBOOT.ELF` binaries. Contributors must supply their own legally dumped MHP3rd HD binary.

## Target Binary (Verified)

Unlike MHFU, MHP3rd HD's `PSP_GAME/SYSDIR/BOOT.BIN` is zeroed out and `PSP_GAME/SYSDIR/EBOOT.BIN` is PSP-encrypted (`~PSP`):

| Field | Value |
|---|---|
| **Game** | Monster Hunter Portable 3rd HD Ver. (PSP ISO) |
| **Encrypted `EBOOT.BIN` Size** | `2,274,224` bytes (`2.17 MiB`) |
| **Encrypted `EBOOT.BIN` SHA-256** | `79e25f3512d56e0f7bf5c48351d7d0d255269675ffc8811ac5599322bb66945e` |
| **Decrypted `EBOOT.ELF`** | Dumped locally via PPSSPP (`Settings → Tools → Developer Tools → Dump decrypted EBOOT.BIN on game boot`) |

## Quick Start

1. Boot your legally owned MHP3rd HD ISO once in **PPSSPP** with **Dump decrypted EBOOT.BIN** enabled, then copy `memstick/PSP/SYSTEM/DUMP/EBOOT.BIN` to:
   ```text
   orig/mhp3rd_hd/EBOOT.ELF
   ```
2. Run the splitter (auto-reads `.text` directly from your decrypted MIPS ELF32 and emits starter `.o` targets + `objdiff.json`):
   ```bash
   python tools/split_elf.py --elf orig/mhp3rd_hd/EBOOT.ELF --discover
   ```
3. Once the first decrypted `EBOOT.ELF` SHA-256 and starter units are pinned into `config/mhp3rd_hd/config.json`, run `objdiff-cli report generate -o build/mhp3rd_hd/report.json` and connect this repo on [`bytematch.dev`](https://bytematch.dev).
