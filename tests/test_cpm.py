"""Clean-room unit tests for ablation.cpm (CP/M-68K, CP/M-86, .PRL/.SPR, .IMD)."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

from ablation.cpm.cpm68k import (
    MAGIC_CONTIGUOUS,
    MAGIC_NONCONTIGUOUS,
    Cpm68kError,
    disassemble_cpm68k,
    is_cpm68k,
    parse_cpm68k,
)
from ablation.cpm.cpm86 import (
    Cpm86CmdError,
    disassemble_cpm86_cmd,
    is_cpm86_cmd,
    parse_cpm86_cmd,
)
from ablation.cpm.imd import (
    CPM_8INCH_SSSD_SKEW,
    ImageDiskError,
    extract_all_cpm_files,
    is_imd,
    list_cpm_files,
    parse_imd,
)
from ablation.cpm.prl import CpmPrlError, is_cpm_prl, parse_cpm_prl


def _build_synthetic_68k(magic: int = MAGIC_CONTIGUOUS, with_reloc: bool = True) -> bytes:
    # MC68000 synthetic TEXT:
    #   move.w #9, d0      -> 303C 0009
    #   move.l #0x1000, d1 -> 223C 0000 1000
    #   trap #2            -> 4E42
    #   move.w #0, d0      -> 303C 0000
    #   trap #2            -> 4E42
    text = bytes.fromhex("303c0009223c000010004e42303c00004e42")
    data = b"HELLO$\x00\x00"
    sym = b"_start\x00\x00" + struct.pack(">HI", 0xA200, 0x00000500)  # defined|global|text
    tbase = 0x00000500
    reloc_flag = 0 if with_reloc else 0xFFFF
    hdr = struct.pack(">HIIIIIIH", magic, len(text), len(data), 0x40, len(sym), 0, tbase, reloc_flag)
    if magic == MAGIC_NONCONTIGUOUS:
        hdr += struct.pack(">II", 0x00002000, 0x00003000)
    relocs = b""
    if with_reloc:
        total_words = (len(text) + len(data)) // 2
        words = [0] * total_words
        words[0] = 7  # INSTR_FIRST
        words[2] = 7  # INSTR_FIRST
        words[3] = 5  # LONG_UPPER
        words[4] = 1  # DATA_REL
        words[5] = 7  # TRAP #2
        relocs = struct.pack(f">{total_words}H", *words)
    return hdr + text + data + sym + relocs


def _build_synthetic_cmd86() -> bytes:
    # 8086 synthetic CODE (16 bytes = 1 paragraph):
    #   mov cl, 9      -> B1 09
    #   mov dx, 0x0000 -> BA 00 00
    #   int 0xE0       -> CD E0
    #   xor cl, cl     -> 30 C9
    #   int 0xE0       -> CD E0
    #   nop padding
    code = bytes.fromhex("b109ba0000cde030c9cde09090909090")
    data = b"HI$\x00" + b"\x00" * 12
    hdr = bytearray(128)
    struct.pack_into("<BHHHH", hdr, 0, 1, 1, 0, 1, 1)  # CODE: 1 para
    struct.pack_into("<BHHHH", hdr, 9, 2, 1, 0, 1, 1)  # DATA: 1 para
    return bytes(hdr) + code + data


def _build_synthetic_prl() -> bytes:
    code = bytes([0xC3, 0x00, 0x01, 0x00, 0xC9, 0x00, 0x00, 0x00, 0x00])  # 9 bytes
    hdr = bytearray(256)
    struct.pack_into("<H", hdr, 1, len(code))
    struct.pack_into("<H", hdr, 4, 64)
    # Relocate byte index 2 (MSB-first -> bit 5 of byte 0 = 0x20)
    bitmap = bytes([0x20, 0x00])
    raw = bytes(hdr) + code + bitmap
    pad = (128 - (len(raw) % 128)) % 128
    return raw + b"\x1a" * pad


def _build_synthetic_imd() -> bytes:
    out = bytearray(b"IMD 1.17: synthetic clean-room test\r\n\x1a")
    # Build 3 tracks (cyl 0, 1 reserved; cyl 2 has CP/M directory + block 2 data)
    dir_entry = bytearray(32)
    dir_entry[0] = 0
    dir_entry[1:9] = b"HELLO   "
    dir_entry[9:12] = b"TXT"
    dir_entry[12] = 0
    dir_entry[15] = 1  # 1 record (128 B)
    dir_entry[16] = 2  # block 2
    dir_sector0 = bytes(dir_entry) + b"\xe5" * (128 - 32)
    file_sector = b"CLEAN-ROOM CPM TEST\r\n" + b"\x1a" * (128 - 21)

    for cyl in range(3):
        out.extend([0, cyl, 0, 26, 0])  # mode=0, cyl, head=0, 26 secs, szcode=0 (128 B)
        out.extend(range(1, 27))
        for phys_sec in range(1, 27):
            if cyl == 2 and phys_sec == CPM_8INCH_SSSD_SKEW[0]:
                out.append(1)  # normal data
                out.extend(dir_sector0)
            elif cyl == 2 and phys_sec == CPM_8INCH_SSSD_SKEW[16]:  # start of block 2 (2 * 8 = 16)
                out.append(1)
                out.extend(file_sector)
            else:
                out.append(2)  # compressed fill
                out.append(0xE5)
    return bytes(out)


class TestAblationCpm(unittest.TestCase):
    def test_cpm68k_contiguous_and_disasm(self) -> None:
        raw = _build_synthetic_68k(MAGIC_CONTIGUOUS, with_reloc=True)
        self.assertTrue(is_cpm68k(raw))
        img = parse_cpm68k(raw, source="synth.68k")
        self.assertTrue(img.contiguous)
        self.assertEqual(img.tbase, 0x500)
        self.assertEqual(img.dbase, 0x500 + img.tlen)
        self.assertEqual(len(img.symbols), 1)
        self.assertEqual(img.symbols[0].name, "_start")
        self.assertIn("text", img.symbols[0].flags)
        self.assertTrue(img.has_reloc)
        self.assertEqual(img.relocations[3].kind_name, "LONG_UPPER")
        self.assertEqual(img.relocations[4].kind_name, "DATA_REL")

        dis = disassemble_cpm68k(img, limit=20)
        self.assertTrue(dis["available"])
        traps = dis["trap_calls"]
        self.assertEqual(len(traps), 2)
        self.assertEqual(traps[0]["d0"], 9)
        self.assertEqual(traps[1]["d0"], 0)

    def test_cpm68k_noncontiguous_and_fail_closed(self) -> None:
        raw = _build_synthetic_68k(MAGIC_NONCONTIGUOUS, with_reloc=False)
        img = parse_cpm68k(raw)
        self.assertFalse(img.contiguous)
        self.assertEqual(img.dbase, 0x2000)
        self.assertEqual(img.bbase, 0x3000)
        self.assertFalse(img.has_reloc)

        with self.assertRaises(Cpm68kError):
            parse_cpm68k(b"\x7fELF" + b"\x00" * 60)
        with self.assertRaises(Cpm68kError):
            parse_cpm68k(raw[:10])
        # Odd TEXT length rejected
        bad_odd = struct.pack(">HIIIIIIH", MAGIC_CONTIGUOUS, 3, 0, 0, 0, 0, 0x500, 0xFFFF) + b"\x00" * 16
        with self.assertRaises(Cpm68kError):
            parse_cpm68k(bad_odd)

    def test_cpm86_cmd_and_disasm(self) -> None:
        raw = _build_synthetic_cmd86()
        self.assertTrue(is_cpm86_cmd(raw))
        img = parse_cpm86_cmd(raw, source="synth.cmd")
        self.assertEqual(len(img.groups), 2)
        self.assertEqual(img.groups[0].form_name, "CODE")
        dis = disassemble_cpm86_cmd(img, limit=20)
        self.assertTrue(dis["available"])
        self.assertEqual(dis["int_e0_total_count"], 2)
        self.assertEqual(dis["int_e0_calls"][0]["cl"], 9)
        self.assertEqual(dis["int_e0_calls"][1]["cl"], 0)

        with self.assertRaises(Cpm86CmdError):
            parse_cpm86_cmd(b"MZ" + b"\x00" * 200)

    def test_prl_parse_and_fail_closed(self) -> None:
        raw = _build_synthetic_prl()
        self.assertTrue(is_cpm_prl(raw))
        img = parse_cpm_prl(raw, source="synth.spr")
        self.assertEqual(img.code_size, 9)
        self.assertEqual(img.bss_size, 64)
        self.assertEqual(img.reloc_offsets, (2,))
        with self.assertRaises(CpmPrlError):
            parse_cpm_prl(b"\x01" + b"\x00" * 300)

    def test_imd_parse_ls_and_extract(self) -> None:
        raw = _build_synthetic_imd()
        self.assertTrue(is_imd(raw))
        img = parse_imd(raw, source="synth.imd")
        self.assertEqual(len(img.tracks), 3)
        files = list_cpm_files(img)
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].filename, "HELLO.TXT")
        self.assertTrue(files[0].data.startswith(b"CLEAN-ROOM CPM TEST"))

        import tempfile
        with tempfile.TemporaryDirectory() as td:
            res = extract_all_cpm_files(img, Path(td))
            self.assertEqual(len(res), 1)
            self.assertTrue((Path(td) / "HELLO.TXT").is_file())
            with self.assertRaises(FileExistsError):
                extract_all_cpm_files(img, Path(td), overwrite=False)

        with self.assertRaises(ImageDiskError):
            parse_imd(b"NOT_IMD")

    def test_cli_roundtrip(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p68 = Path(td) / "sample.68k"
            p68.write_bytes(_build_synthetic_68k())
            res = subprocess.run(
                [sys.executable, "-m", "ablation.cpm", "68k-info", str(p68), "--symbols", "--relocs"],
                capture_output=True,
                text=True,
                check=True,
            )
            payload = json.loads(res.stdout)
            self.assertEqual(payload["magic"], "0x601a")
            self.assertEqual(payload["symbol_count"], 1)


if __name__ == "__main__":
    unittest.main()
