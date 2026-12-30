"""Unit, adversarial, CLI, and live read-only FlexOS archive tests for extended ablation.flexos."""
from __future__ import annotations

import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

from ablation.flexos import (
    AOUTHDR_FASTLOAD_MAGIC,
    COFF_EXTHDR_FLEXOS_SIZE,
    COFF_I386_MAGIC,
    FlexOsCoff386Error,
    FlexOsImdError,
    FlexOsOmf86Error,
    FlexOsSymError,
    FlexOsTacError,
    TAC_COMMON_PREFIX_48,
    TAC_MAGIC_16,
    TAXONOMY_CATEGORIES,
    align_4096,
    classify_sym_name,
    detect_postlink_286,
    diff_sym_tables,
    extract_fat12_files,
    is_dri_sym,
    is_flexos_coff386,
    is_imd,
    is_l86_library,
    is_metaware_tac,
    is_omf86_obj,
    list_fat12_entries,
    parse_coff386,
    parse_dri_sym,
    parse_imd,
    parse_l86_library,
    parse_metaware_tac,
    parse_omf86_obj,
    read_fat12_file,
)

ROOT = Path(__file__).resolve().parents[1]
FLEXOS_ARCHIVE_ROOT = Path("/media/cowboy/research/GEM/DigitalResearch/FlexOS")


def _build_synthetic_coff386(
    *,
    aout_magic: int = AOUTHDR_FASTLOAD_MAGIC,
    opthdr_size: int = COFF_EXTHDR_FLEXOS_SIZE,
    text_start: int = 0x1000,
    tsize: int = 0x11C78,
    stk_size: int = 0x1000,
    data_start: int = 0x14000,
    dsize: int = 0x200,
    bsize: int = 0x100,
    with_relocs_and_syms: bool = False,
) -> bytes:
    nscns = 3
    scn_table_off = 20 + opthdr_size
    text_scn_off = scn_table_off + nscns * 40
    # Use compact synthetic section payloads while keeping optional header tsize/dsize realistic.
    text_raw = b"\x90" * 64
    data_raw = b"\x41" * 32
    data_scn_off = text_scn_off + len(text_raw)

    rel_off = 0
    nreloc = 0
    rel_bytes = b""
    sym_off = 0
    nsyms = 0
    sym_bytes = b""
    strtab_bytes = b""

    cursor = data_scn_off + len(data_raw)
    if with_relocs_and_syms:
        rel_off = cursor
        nreloc = 2
        rel_bytes = struct.pack("<IIH", 0x1004, 0, 6) + struct.pack("<IIH", 0x1010, 1, 20)
        cursor += len(rel_bytes)

        sym_off = cursor
        long_name = b"flexos_long_symbol_name\x00"
        strtab_bytes = struct.pack("<I", 4 + len(long_name)) + long_name
        # 1 short symbol with 1 aux slot + 1 long symbol resolved via string table = 3 raw slots.
        sym0 = struct.pack("<8sIhHBB", b"_main\x00\x00\x00", 0x1000, 1, 0x20, 2, 1)
        aux0 = b"\x00" * 18
        sym2 = struct.pack("<II", 0, 4) + struct.pack("<IhHBB", 0x14000, 2, 0, 2, 0)
        sym_bytes = sym0 + aux0 + sym2
        nsyms = 3
        cursor += len(sym_bytes) + len(strtab_bytes)

    filhdr = struct.pack(
        "<HHIIIHH",
        COFF_I386_MAGIC,
        nscns,
        0x22510A03,
        sym_off,
        nsyms,
        opthdr_size,
        0x010F,
    )
    if opthdr_size == COFF_EXTHDR_FLEXOS_SIZE:
        opthdr = struct.pack(
            "<HHIIIIIIII",
            aout_magic,
            0,
            tsize,
            dsize,
            bsize,
            text_start + 0x10,
            text_start,
            data_start,
            0,
            stk_size,
        )
    elif opthdr_size == 28:
        opthdr = struct.pack(
            "<HHIIIIII",
            aout_magic,
            0,
            tsize,
            dsize,
            bsize,
            text_start + 0x10,
            text_start,
            data_start,
        )
    else:
        opthdr = b""

    s_text = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        text_start,
        text_start,
        len(text_raw),
        text_scn_off,
        rel_off,
        0,
        nreloc,
        0,
        0x00000020,
    )
    s_data = struct.pack(
        "<8sIIIIIIHHI",
        b".data\x00\x00\x00",
        data_start,
        data_start,
        len(data_raw),
        data_scn_off,
        0,
        0,
        0,
        0,
        0x00000040,
    )
    s_bss = struct.pack(
        "<8sIIIIIIHHI",
        b".bss\x00\x00\x00\x00",
        data_start + dsize,
        data_start + dsize,
        bsize,
        0,
        0,
        0,
        0,
        0,
        0x00000080,
    )
    return filhdr + opthdr + s_text + s_data + s_bss + text_raw + data_raw + rel_bytes + sym_bytes + strtab_bytes


def _omf_record(rec_type: int, body: bytes, *, corrupt_checksum: bool = False) -> bytes:
    rec_len = len(body) + 1
    head = struct.pack("<BH", rec_type, rec_len) + body
    ck = (-sum(head)) & 0xFF
    if corrupt_checksum:
        ck = (ck ^ 0x55) & 0xFF
    return head + bytes([ck])


def _build_synthetic_omf_module(
    module_name: str = "DEMO386",
    comment: str = "RASM-86 1.3e",
    public_name: str = "ENTRY_PT",
    external_name: str = "EXT_SVC",
    *,
    corrupt_ledata: bool = False,
) -> bytes:
    mn = module_name.encode("ascii")
    theadr = _omf_record(0x80, bytes([len(mn)]) + mn)
    coment = _omf_record(0x88, b"\x00\x00" + comment.encode("ascii"))
    # LNAMES: 1="", 2="CODE", 3="DATA"
    lnames = _omf_record(0x96, b"\x00\x04CODE\x04DATA")
    # SEGDEF: ACBP=0x48, len=0x0010, name=2 (CODE), class=2 (CODE), ovl=1 ("")
    segdef = _omf_record(0x98, bytes([0x48]) + struct.pack("<H", 0x10) + bytes([2, 2, 1]))
    # GRPDEF: name=3 (DATA), member 0xFF + seg 1
    grpdef = _omf_record(0x9A, bytes([3, 0xFF, 1]))
    ext_b = external_name.encode("ascii")
    extdef = _omf_record(0x8C, bytes([len(ext_b)]) + ext_b + b"\x00")
    pub_b = public_name.encode("ascii")
    pubdef = _omf_record(0x90, bytes([0, 1, len(pub_b)]) + pub_b + struct.pack("<H", 0x0004) + b"\x00")
    ledata = _omf_record(
        0xA0,
        bytes([1]) + struct.pack("<H", 0x0000) + b"\x55\x8b\xec\xc3",
        corrupt_checksum=corrupt_ledata,
    )
    fixupp = _omf_record(0x9C, b"\x00\x00\x00")
    modend = _omf_record(0x8A, b"\x00")
    return theadr + coment + lnames + segdef + grpdef + extdef + pubdef + ledata + fixupp + modend


def _build_synthetic_l86() -> bytes:
    m1 = _build_synthetic_omf_module("MODONE", "High C", "PUB_ONE", "EXT_A")
    m2 = _build_synthetic_omf_module("MODTWO", "High C", "PUB_TWO", "EXT_B")
    m1_off = 10
    m2_off = 10 + len(m1)
    dict_off = m2_off + len(m2)
    dict_blk, dict_rem = divmod(dict_off, 128)
    libhed = _omf_record(0xA4, struct.pack("<HHH", 2, dict_blk, dict_rem))
    libnam = _omf_record(0xA6, b"\x06MODONE\x06MODTWO")
    b1, r1 = divmod(m1_off, 128)
    b2, r2 = divmod(m2_off, 128)
    libloc = _omf_record(0xA8, struct.pack("<HHHH", b1, r1, b2, r2))
    libdic = _omf_record(0xAA, b"\x07PUB_ONE\x00\x07PUB_TWO\x00")
    return libhed + m1 + m2 + libnam + libloc + libdic + (b"\x1a" * 16)


def _fat12_set(fat: bytearray, cluster: int, value: int) -> None:
    off = cluster + (cluster // 2)
    cur = struct.unpack_from("<H", fat, off)[0]
    if cluster & 1:
        cur = (cur & 0x000F) | ((value & 0x0FFF) << 4)
    else:
        cur = (cur & 0xF000) | (value & 0x0FFF)
    struct.pack_into("<H", fat, off, cur)


def _fat12_dirent(
    name83: bytes,
    attr: int,
    first_cluster: int,
    size: int,
    *,
    time_w: int = 0x6000,
    date_w: int = (8 << 9) | (4 << 5) | 15,
) -> bytes:
    assert len(name83) == 11
    rec = bytearray(32)
    rec[0:11] = name83
    rec[11] = attr
    struct.pack_into("<HHHI", rec, 22, time_w, date_w, first_cluster, size)
    return bytes(rec)


def _build_synthetic_fat12_imd(
    *,
    oem: bytes = b"FLEX286 ",
    boot_sig: bytes = b"\x55\xaa",
    cyclic_fat: bool = False,
    traversal_name: bool = False,
    use_all_modes_and_maps: bool = False,
) -> bytes:
    # Small 4-cylinder, 2-head, 9-sector, 512B floppy (72 sectors total).
    cyls, heads, spt, bps = 4, 2, 9, 512
    total_secs = cyls * heads * spt
    sectors = [bytearray(bps) for _ in range(total_secs)]

    # Boot sector (LBA 0)
    bs = sectors[0]
    bs[0:3] = b"\xeb\x27\x90"
    bs[3:11] = oem[:8].ljust(8, b" ")
    # bps=512, spc=1, res=1, nfats=2, nroot=16 (1 sector), tot16=72, media=0xF9, spf=1, spt=9, heads=2
    struct.pack_into("<HBHBHHBHHH", bs, 11, bps, 1, 1, 2, 16, total_secs, 0xF9, 1, spt, heads)
    bs[510:512] = boot_sig

    # FAT1 (LBA 1) & FAT2 (LBA 2); root dir = LBA 3; data start = LBA 4 (cluster 2)
    fat = sectors[1]
    fat[0:3] = b"\xf9\xff\xff"
    # File 1: README.TXT (clusters 2 -> 3, 600 bytes)
    if cyclic_fat:
        _fat12_set(fat, 2, 3)
        _fat12_set(fat, 3, 2)
    else:
        _fat12_set(fat, 2, 3)
        _fat12_set(fat, 3, 0xFFF)
    # Subdirectory SUBDIR at cluster 4
    _fat12_set(fat, 4, 0xFFF)
    # File 2 inside SUBDIR: HELLO.TXT at cluster 5
    _fat12_set(fat, 5, 0xFFF)
    sectors[2][:] = fat

    # Root directory (LBA 3)
    root = sectors[3]
    # Deleted entry (0xE5), volume label (0x08), README.TXT, SUBDIR
    root[0:32] = _fat12_dirent(b"\xe5ELETED TXT", 0x20, 0, 10)
    root[32:64] = _fat12_dirent(b"FLEXOSVOL  ", 0x08, 0, 0)
    if traversal_name:
        root[64:96] = _fat12_dirent(b"..      TXT", 0x20, 2, 10)
    else:
        root[64:96] = _fat12_dirent(b"README  TXT", 0x20, 2, 600)
    root[96:128] = _fat12_dirent(b"SUBDIR     ", 0x10, 4, 0)

    # Cluster 2 (LBA 4) + Cluster 3 (LBA 5): README.TXT payload
    payload1 = (b"FLEXOS_FAT12_TEST_" * 40)[:600]
    sectors[4][:] = payload1[:512]
    sectors[5][: len(payload1) - 512] = payload1[512:]

    # Cluster 4 (LBA 6): SUBDIR directory entries (., .., HELLO.TXT)
    subdir = sectors[6]
    subdir[0:32] = _fat12_dirent(b".          ", 0x10, 4, 0)
    subdir[32:64] = _fat12_dirent(b"..         ", 0x10, 0, 0)
    subdir[64:96] = _fat12_dirent(b"HELLO   TXT", 0x20, 5, 13)

    # Cluster 5 (LBA 7): HELLO.TXT payload
    sectors[7][:13] = b"HELLO_FLEXOS!"

    # Encode as IMD v1.18
    out = bytearray(b"IMD 1.18: 27/12/2026 00:00:00\r\nSynthetic test disk\r\n\x1a")
    for cyl in range(cyls):
        for head in range(heads):
            head_byte = head
            has_maps = use_all_modes_and_maps and (cyl == 1 and head == 0)
            if has_maps:
                head_byte |= 0xC0
            out.extend(bytes([3, cyl, head_byte, spt, 2]))  # 500K MFM, sector_size_code=2 (512B)
            out.extend(bytes(range(1, spt + 1)))
            if has_maps:
                out.extend(bytes([cyl] * spt))
                out.extend(bytes([head] * spt))
            for sec_id in range(1, spt + 1):
                lba = (cyl * heads + head) * spt + (sec_id - 1)
                sec_data = bytes(sectors[lba])
                if use_all_modes_and_maps and cyl == 2 and head == 0:
                    # Exercise all 9 sector modes 0..8 across the 9 sectors of track (2, 0).
                    mode = sec_id - 1
                    out.append(mode)
                    if mode == 0:
                        pass
                    elif mode in (1, 3, 5, 7):
                        out.extend(sec_data)
                    else:
                        out.append(0xE5)
                elif len(set(sec_data)) == 1:
                    out.append(2)
                    out.append(sec_data[0])
                else:
                    out.append(1)
                    out.extend(sec_data)
    return bytes(out)


def _build_postlink_286(*, enhanced: bool) -> bytes:
    code = b"\x55\x8b\xec\xc3" + b"\x00" * 12
    data = b"HIC_TEST\x00" + b"\x00" * 7
    hdr = bytearray(128)
    struct.pack_into("<BHHHH", hdr, 0, 1, 1, 0, 1, 0)
    struct.pack_into("<BHHHH", hdr, 9, 2, 1, 0, 1, 0)
    if enhanced:
        hdr[0x50] = 0x00
        hdr[0x51] = 0xFE
        struct.pack_into("<H", hdr, 0x52, 0x65)
        struct.pack_into("<H", hdr, 0x56, 0x65)
        fl = b"\xc8\x00\x1f\x00" + b"\x00" * (0x65 * 16 - 4)
        return bytes(hdr) + fl + code + data
    body = bytearray(hdr) + code + data
    pad = ((len(body) + 127) // 128) * 128
    body.extend(b"\x00" * (pad - len(body)))
    struct.pack_into("<H", body, 125, pad // 128)
    body[127] = 0x80
    body.extend(b"\x11\x00\x00\x02\x00\x00\x00\x00")
    return bytes(body)


class FlexOsExtendedStdlibTests(unittest.TestCase):
    def test_pure_stdlib_imports_all_extended_modules(self) -> None:
        code = (
            "import sys; "
            "import ablation.flexos.coff386, ablation.flexos.sym, "
            "ablation.flexos.imd, ablation.flexos.omf86, ablation.flexos.tac, ablation.flexos.cli; "
            "bad = [m for m in ('lief', 'capstone', 'unicorn', 'yaml') if m in sys.modules]; "
            "assert not bad, bad"
        )
        proc = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_coff386_fastload_alignment_relocs_syms_and_negatives(self) -> None:
        blob = _build_synthetic_coff386(with_relocs_and_syms=True)
        self.assertTrue(is_flexos_coff386(blob))
        img = parse_coff386(blob, "synthetic.386")
        self.assertEqual(img.file_header.f_magic, COFF_I386_MAGIC)
        self.assertEqual(img.file_header.f_opthdr, COFF_EXTHDR_FLEXOS_SIZE)
        self.assertIsNotNone(img.optional_header)
        assert img.optional_header is not None
        self.assertEqual(img.optional_header.magic, AOUTHDR_FASTLOAD_MAGIC)
        self.assertTrue(img.fast_load_aligned)
        self.assertEqual(img.fast_load.text_end_aligned, 0x13000)
        self.assertEqual(img.fast_load.stk_size_aligned, 0x1000)
        self.assertEqual(img.fast_load.expected_data_start, 0x14000)
        self.assertEqual(img.fast_load.residual_bytes, 0)
        self.assertEqual(len(img.sections[0].relocations), 2)
        self.assertEqual([s.name for s in img.symbols], ["_main", "flexos_long_symbol_name"])

        # Misaligned data_start triggers fast_load_aligned=False with exact residual
        misaligned = _build_synthetic_coff386(data_start=0x15000)
        img_mis = parse_coff386(misaligned, "misaligned.386")
        self.assertFalse(img_mis.fast_load_aligned)
        self.assertEqual(img_mis.fast_load.residual_bytes, 0x1000)

        # Standard 28-byte COFF optional header (not FlexOS 36B EXTHDR)
        std28 = _build_synthetic_coff386(aout_magic=0x010B, opthdr_size=28)
        img_28 = parse_coff386(std28, "std28.coff")
        self.assertFalse(img_28.fast_load.applicable)
        self.assertFalse(img_28.fast_load_aligned)

        # Negative / overflow cases
        self.assertEqual(align_4096(0x1000 + 0x11C78), 0x13000)
        with self.assertRaises(FlexOsCoff386Error):
            align_4096(-1)
        for bad in (
            b"",
            b"MZ" + b"\x00" * 64,
            b"\x7fELF" + b"\x00" * 64,
            struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0, 0) + b"\x00" * 64,
            struct.pack("<HHIIIHH", COFF_I386_MAGIC, 2000, 0, 0, 0, 0, 0) + b"\x00" * 64,
            struct.pack("<HHIIIHH", COFF_I386_MAGIC, 1, 0, 0, 0, 99, 0) + b"\x00" * 128,
            blob[:24],  # truncated section table
        ):
            with self.assertRaises(FlexOsCoff386Error):
                parse_coff386(bad)

        # Section payload overflow
        corrupt = bytearray(blob)
        struct.pack_into("<I", corrupt, 20 + 36 + 16, 0x7FFFFFFF)  # .text size overflow
        with self.assertRaises(FlexOsCoff386Error):
            parse_coff386(bytes(corrupt))

    def test_sym_parser_taxonomy_diff_and_negatives(self) -> None:
        old_txt = (
            "\r\n"
            "0000 LABELS\t0ECF CODE\r\n"
            "0010 LOADCR3\t0020 GOTOV86\t0030 DOASR\t0040 EV_CANCEL\r\n"
            "0000 VARIABLES\t0000 DATA\r\n"
            "0100 SASID_DR0\t0110 DVR_SHMEM\t0120 OLD_ONLY\r\n"
            "\x1a\x1a\x1a"
        ).encode("ascii")
        new_txt = (
            "\r\n"
            "0000 LABELS\t0ECF CODE\r\n"
            "0014 LOADCR3\t0020 GOTOV86\t0030 DOASR\t0040 EV_CANCEL\r\n"
            "0000 VARIABLES\t0000 DATA\r\n"
            "0100 SASID_DR0\t0110 DVR_SHMEM\t0130 NEW_MMU_PGDT\t0140 NEW_MMU_PGDT\r\n"
            "\x1a"
        ).encode("ascii")

        self.assertTrue(is_dri_sym(old_txt))
        t_old = parse_dri_sym(old_txt, "old.sym")
        t_new = parse_dri_sym(new_txt, "new.sym")
        self.assertEqual(len(t_old.entries), 7)
        self.assertEqual(len(t_new.entries), 8)
        self.assertEqual(t_new.unique_names_count, 7)
        self.assertEqual(t_new.duplicate_names, ("NEW_MMU_PGDT",))

        # Taxonomy checks
        self.assertEqual(classify_sym_name("LOADCR3"), "mmu_paging")
        self.assertEqual(classify_sym_name("GOTOV86"), "v86_dae")
        self.assertEqual(classify_sym_name("MRANGE_V86"), "v86_dae")
        self.assertEqual(classify_sym_name("DOASR"), "isr_asr_sched")
        self.assertEqual(classify_sym_name("EV_CANCEL"), "evb_swi")
        self.assertEqual(classify_sym_name("SASID_DR0"), "sasid_debug")
        self.assertEqual(classify_sym_name("DVR_SHMEM"), "security_net_pipe_wm")
        self.assertEqual(classify_sym_name("FOOBAR_MISC"), "other")
        self.assertEqual(set(t_old.category_counts.keys()), set(TAXONOMY_CATEGORIES))

        diff = diff_sym_tables(t_old, t_new)
        self.assertEqual(diff.net_total_delta, 1)
        self.assertEqual([e.name for e in diff.added], ["NEW_MMU_PGDT"])
        self.assertEqual([e.name for e in diff.removed], ["OLD_ONLY"])
        self.assertEqual([r.name for r in diff.relocated], ["LOADCR3"])
        self.assertEqual(diff.unchanged_count, 5)

        # Negative tests
        for bad in (
            b"",
            b"\x1a\x1a",
            b"\x00\x01\x02BINARY",
            b"0010 ORPHAN_BEFORE_HEADER\r\n",
            b"0000 LABELS\t0000 CODE\r\nZZZZ BADHEX\r\n",
        ):
            self.assertFalse(is_dri_sym(bad)) if bad != b"0000 LABELS\t0000 CODE\r\nZZZZ BADHEX\r\n" else None
            with self.assertRaises(FlexOsSymError):
                parse_dri_sym(bad)

    def test_imd_all_modes_fat12_extract_and_adversarial_guards(self) -> None:
        imd_bytes = _build_synthetic_fat12_imd(use_all_modes_and_maps=True)
        self.assertTrue(is_imd(imd_bytes))
        img = parse_imd(imd_bytes, "synth.imd")
        self.assertEqual((img.cylinders, img.heads, img.sectors_per_track, img.sector_size), (4, 2, 9, 512))
        self.assertTrue(any(t.has_cylinder_map and t.has_head_map for t in img.tracks))
        self.assertEqual(len(img.sector_mode_counts), 9)  # all modes 0..8 exercised!
        self.assertIsNotNone(img.bpb)
        assert img.bpb is not None
        self.assertEqual(img.bpb.boot_sig_hex, "55aa")
        self.assertEqual(img.bpb.boot_sig_class, "standard_55aa")
        self.assertTrue(img.bpb.fat12_valid)

        entries = list_fat12_entries(img, include_dirs=True)
        paths = [e.path for e in entries]
        self.assertEqual(paths, ["README.TXT", "SUBDIR", "SUBDIR/HELLO.TXT"])
        self.assertEqual(read_fat12_file(img, "subdir/hello.txt"), b"HELLO_FLEXOS!")
        self.assertEqual(len(read_fat12_file(img, "README.TXT")), 600)

        # DRI 5.0 0x0000 boot sig classifier
        dri5 = parse_imd(_build_synthetic_fat12_imd(oem=b"DRI 5.0 ", boot_sig=b"\x00\x00"), "dbg.imd")
        assert dri5.bpb is not None
        self.assertEqual(dri5.bpb.boot_sig_hex, "0000")
        self.assertEqual(dri5.bpb.boot_sig_class, "dri_5_0_zero_sig")

        # Extraction + safety guards
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            out = base / "extracted"
            rows = extract_fat12_files(img, out)
            self.assertEqual(len(rows), 2)
            self.assertEqual((out / "SUBDIR" / "HELLO.TXT").read_bytes(), b"HELLO_FLEXOS!")

            with self.assertRaises(FlexOsImdError):
                extract_fat12_files(img, out, overwrite=False)
            extract_fat12_files(img, out, overwrite=True)

            with self.assertRaises(FlexOsImdError):
                extract_fat12_files(img, base / "q1", max_output=10)
            with self.assertRaises(FlexOsImdError):
                extract_fat12_files(img, base / "q2", max_files=1)

            real_dir = base / "real"
            real_dir.mkdir()
            sym_dir = base / "sym"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(FlexOsImdError):
                extract_fat12_files(img, sym_dir)

            # Cyclic FAT12 chain fails cleanly instead of looping infinitely
            cyc_img = parse_imd(_build_synthetic_fat12_imd(cyclic_fat=True), "cyclic.imd")
            with self.assertRaises(FlexOsImdError):
                read_fat12_file(cyc_img, "README.TXT")

            # Path traversal entry (..TXT -> safe? No, '..' with ext is '..TXT'; test direct _validate_safe_relpath via '..' name)
            from ablation.flexos.imd import _validate_safe_relpath
            for bad_path in ("../EVIL.TXT", "/etc/passwd", "A/../../B", "C:EVIL", "A\x00B"):
                with self.assertRaises(FlexOsImdError):
                    _validate_safe_relpath(bad_path)

        # Malformed IMD headers / tracks / modes
        for bad in (
            b"NOT_IMD\x1a",
            b"IMD 1.18: no sentinel",
            b"IMD 1.18\x1a",  # zero tracks
            b"IMD 1.18\x1a\x09\x00\x00\x01\x02\x01\x02\x00",  # bad transfer mode 9
            b"IMD 1.18\x1a\x03\x00\x00\x01\x07\x01\x02\x00",  # bad sector size code 7
            b"IMD 1.18\x1a\x03\x00\x00\x01\x02\x01\x09\x00",  # bad sector mode 9
            b"IMD 1.18\x1a\x03\x00\x00\x01\x02\x01\x01\x00\x00",  # truncated normal sector
        ):
            with self.assertRaises(FlexOsImdError):
                parse_imd(bad)

    def test_omf86_and_l86_parsers_and_negatives(self) -> None:
        obj = _build_synthetic_omf_module() + b"\x1a\x1a"
        self.assertTrue(is_omf86_obj(obj))
        mod = parse_omf86_obj(obj, "demo.obj", strict_checksums=True)
        self.assertEqual(mod.module_name, "DEMO386")
        self.assertTrue(mod.reached_modend)
        self.assertTrue(mod.all_checksums_valid)
        self.assertEqual(mod.comments[0].text, "RASM-86 1.3e")
        self.assertEqual(mod.segments[0].name, "CODE")
        self.assertEqual(mod.groups[0].name, "DATA")
        self.assertEqual(mod.externals, ("EXT_SVC",))
        self.assertEqual(mod.publics[0].name, "ENTRY_PT")
        self.assertEqual(mod.ledata_bytes, 4)

        # Bad checksum: recorded when strict=False, raises when strict=True
        bad_ck = _build_synthetic_omf_module(corrupt_ledata=True)
        mod_bad = parse_omf86_obj(bad_ck, "badck.obj", strict_checksums=False)
        self.assertFalse(mod_bad.all_checksums_valid)
        self.assertEqual(len(mod_bad.checksum_errors), 1)
        with self.assertRaises(FlexOsOmf86Error):
            parse_omf86_obj(bad_ck, "badck.obj", strict_checksums=True)

        # DRI LIB-86 .L86
        l86 = _build_synthetic_l86()
        self.assertTrue(is_l86_library(l86))
        lib = parse_l86_library(l86, "demo.l86", strict_checksums=True)
        self.assertEqual(lib.declared_module_count, 2)
        self.assertEqual(len(lib.modules), 2)
        self.assertEqual([m.libnam_name for m in lib.modules], ["MODONE", "MODTWO"])
        self.assertEqual(lib.modules[0].dict_symbols, ("PUB_ONE",))
        self.assertEqual(lib.modules[1].dict_symbols, ("PUB_TWO",))
        self.assertEqual(lib.checksum_errors, 0)

        # Passing 0xA4 LIB-86 to parse_omf86_obj rejects cleanly
        with self.assertRaises(FlexOsOmf86Error):
            parse_omf86_obj(l86)
        # Truncated / overflowed OMF record
        with self.assertRaises(FlexOsOmf86Error):
            parse_omf86_obj(b"\x80\xff\x0f\x04TEST")
        with self.assertRaises(FlexOsOmf86Error):
            parse_l86_library(b"\xa4\x07\x00\x01\x00\xff\x00\x00\x00\x00")

    def test_tac_and_postlink_detector(self) -> None:
        canon_tac = TAC_COMMON_PREFIX_48 + bytes(range(256))
        self.assertTrue(is_metaware_tac(canon_tac))
        tinfo = parse_metaware_tac(canon_tac, "HIC2.ZIP::small.tac")
        self.assertTrue(tinfo.is_canonical_metaware_tac)
        self.assertEqual(tinfo.package_role, "small_memory_model_runtime_libs")
        self.assertEqual(tinfo.common_prefix_match_bytes, 48)
        self.assertGreater(tinfo.shannon_entropy_bits, 7.0)

        partial_tac = TAC_MAGIC_16 + b"\x00" * 64
        tpart = parse_metaware_tac(partial_tac, "custom.tac")
        self.assertFalse(tpart.is_canonical_metaware_tac)
        self.assertEqual(tpart.common_prefix_match_bytes, 16)

        with self.assertRaises(FlexOsTacError):
            parse_metaware_tac(b"NOT_A_TAC_FILE_AT_ALL")

        pl_yes = detect_postlink_286(_build_postlink_286(enhanced=True), "hc.286")
        self.assertTrue(pl_yes.is_postlink_enhanced)
        self.assertEqual(pl_yes.classification, "postlink_fastload_286")
        self.assertEqual(pl_yes.fastload_table_bytes, 0x65 * 16)
        self.assertTrue(pl_yes.fixups_eliminated)

        pl_no = detect_postlink_286(_build_postlink_286(enhanced=False), "cx.286")
        self.assertFalse(pl_no.is_postlink_enhanced)
        self.assertEqual(pl_no.classification, "relocatable_286_with_fixups")
        self.assertFalse(pl_no.fixups_eliminated)

    def test_cli_all_new_subcommands_nested_zip_and_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            inner_buf = io.BytesIO()
            with zipfile.ZipFile(inner_buf, "w") as izf:
                izf.writestr("coff/csid.386", _build_synthetic_coff386(with_relocs_and_syms=True))
                izf.writestr("objs/demo.obj", _build_synthetic_omf_module())
                izf.writestr("libs/demo.l86", _build_synthetic_l86())
                izf.writestr("packs/small.tac", TAC_COMMON_PREFIX_48 + bytes(range(256)))
                izf.writestr("bin/hc.286", _build_postlink_286(enhanced=True))

            outer_zip = base / "bundle.zip"
            with zipfile.ZipFile(outer_zip, "w") as ozf:
                ozf.writestr("inner/disk.zip", inner_buf.getvalue())
                ozf.writestr("disk/floppy.imd", _build_synthetic_fat12_imd())
                ozf.writestr(
                    "sym/old.sym",
                    b"0000 LABELS\t0000 CODE\r\n0010 LOADCR3\r\n",
                )
                ozf.writestr(
                    "sym/new.sym",
                    b"0000 LABELS\t0000 CODE\r\n0010 LOADCR3\t0020 GOTOV86\r\n",
                )

            out_dir = base / "imd_out"
            commands = [
                ["coff386-info", f"{outer_zip}::inner/disk.zip::coff/csid.386", "--full"],
                ["sym-info", f"{outer_zip}::sym/new.sym"],
                ["sym-diff", f"{outer_zip}::sym/old.sym", f"{outer_zip}::sym/new.sym", "--full"],
                ["imd-info", f"{outer_zip}::disk/floppy.imd"],
                ["imd-ls", f"{outer_zip}::disk/floppy.imd", "--include-dirs"],
                ["imd-extract", f"{outer_zip}::disk/floppy.imd", str(out_dir)],
                ["omf-info", f"{outer_zip}::inner/disk.zip::objs/demo.obj", "--strict-checksums"],
                ["l86-info", f"{outer_zip}::inner/disk.zip::libs/demo.l86", "--strict-checksums"],
                ["tac-info", f"{outer_zip}::inner/disk.zip::packs/small.tac"],
                ["tac-info", f"{outer_zip}::inner/disk.zip::bin/hc.286", "--postlink"],
                ["inventory", str(outer_zip)],
            ]
            for cmd in commands:
                proc = subprocess.run(
                    [sys.executable, "-m", "ablation.flexos", *cmd],
                    cwd=str(ROOT),
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, (cmd, proc.stderr))
                self.assertEqual(proc.stderr, "")
                payload = json.loads(proc.stdout)
                self.assertIsInstance(payload, dict)

            self.assertEqual((out_dir / "SUBDIR" / "HELLO.TXT").read_bytes(), b"HELLO_FLEXOS!")

            inv_proc = subprocess.run(
                [sys.executable, "-m", "ablation.flexos", "inventory", str(outer_zip)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
            )
            inv = json.loads(inv_proc.stdout)
            self.assertEqual(inv["error_count"], 0)
            self.assertEqual(inv["counts"]["flexos_coff386"], 1)
            self.assertEqual(inv["counts"]["omf86_obj"], 1)
            self.assertEqual(inv["counts"]["dri_l86"], 1)
            self.assertEqual(inv["counts"]["metaware_tac"], 1)
            self.assertEqual(inv["counts"]["flexos_286"], 1)
            self.assertEqual(inv["counts"]["imd_floppy"], 1)
            self.assertEqual(inv["counts"]["dri_sym"], 2)

            # Error path returns exit code 2 cleanly
            bad_proc = subprocess.run(
                [sys.executable, "-m", "ablation.flexos", "coff386-info", f"{outer_zip}::missing.386"],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(bad_proc.returncode, 2)


@unittest.skipUnless(FLEXOS_ARCHIVE_ROOT.is_dir(), "Read-only FlexOS primary archive not present")
class FlexOsLiveArchiveTests(unittest.TestCase):
    def _run_cli(self, *args: str) -> dict[str, object]:
        proc = subprocess.run(
            [sys.executable, "-m", "ablation.flexos", *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, (args, proc.stderr))
        self.assertEqual(proc.stderr, "")
        return json.loads(proc.stdout)

    def test_live_coff386_csid_theorem_t6_alignment(self) -> None:
        spec = (
            f"{FLEXOS_ARCHIVE_ROOT / 'FlexOS_386_1.4_beta.zip'}"
            "::FlexOS_386_1.4_beta/PTK_198804/386PTK3.ZIP::coff_tls/csid.386"
        )
        res = self._run_cli("coff386-info", spec)
        self.assertTrue(res["fast_load_aligned"])
        fl = res["fast_load"]
        self.assertEqual(fl["text_end_aligned"], "0x13000")
        self.assertEqual(fl["stk_size_aligned"], "0x1000")
        self.assertEqual(fl["expected_data_start"], "0x14000")
        self.assertEqual(fl["actual_data_start"], "0x14000")
        self.assertEqual(fl["residual_bytes"], 0)
        self.assertEqual(res["file_header"]["f_magic"], "0x014c")
        self.assertEqual(res["file_header"]["f_opthdr"], 36)
        self.assertEqual(res["optional_header"]["magic"], "0x01c0")

    def test_live_sym_flex386_198707_vs_198804(self) -> None:
        z = FLEXOS_ARCHIVE_ROOT / "FlexOS_386_1.4_beta.zip"
        old_spec = f"{z}::FlexOS_386_1.4_beta/SBK_198707/DBG/FLEX386.SYM"
        new_spec = f"{z}::FlexOS_386_1.4_beta/SBK_198804/dbg/FLEX386.SYM"
        s_old = self._run_cli("sym-info", old_spec, "--no-entries")
        s_new = self._run_cli("sym-info", new_spec, "--no-entries")
        diff = self._run_cli("sym-diff", old_spec, new_spec)

        self.assertEqual(s_old["counts"]["total_symbols"], 2372)
        self.assertEqual(s_new["counts"]["total_symbols"], 2554)
        self.assertEqual(diff["net_total_delta"], 182)
        for cat in (
            "mmu_paging",
            "v86_dae",
            "isr_asr_sched",
            "evb_swi",
            "sasid_debug",
            "security_net_pipe_wm",
        ):
            self.assertGreater(s_new["category_counts"][cat], 0)

    def test_live_all_23_imd_disks_and_fat12_integrity(self) -> None:
        z386 = FLEXOS_ARCHIVE_ROOT / "FlexOS_386_1.4_beta.zip"
        z13 = FLEXOS_ARCHIVE_ROOT / "FlexOS_286_1.3_Dev_Kit.zip"

        ptk1 = self._run_cli("imd-info", f"{z386}::FlexOS_386_1.4_beta/PTK_198804/386PTK1.IMD")
        self.assertEqual(ptk1["bpb"]["boot_sig_hex"], "55aa")
        self.assertEqual(ptk1["bpb"]["boot_sig_class"], "standard_55aa")

        sbk5 = self._run_cli("imd-info", f"{z386}::FlexOS_386_1.4_beta/SBK_198804/386SBK5.IMD")
        self.assertEqual(sbk5["bpb"]["boot_sig_hex"], "0000")
        self.assertEqual(sbk5["bpb"]["boot_sig_class"], "dri_5_0_zero_sig")
        self.assertEqual(sbk5["bpb"]["oem_id"], "DRI 5.0 ")

        upd2 = self._run_cli("imd-info", f"{z13}::FlexOS_286_1.3_Dev_Kit/1.3_UPD2.IMD")
        self.assertEqual(upd2["geometry"]["cylinders"], 40)
        self.assertEqual(upd2["geometry"]["heads"], 2)
        self.assertEqual(upd2["geometry"]["sectors_per_track"], 9)
        self.assertEqual(upd2["bpb"]["boot_sig_hex"], "55aa")

        # Validate all 23 IMD images across all 5 master ZIPs strictly read-only.
        total_imds = 0
        sig_55aa = 0
        sig_dri50 = 0
        for zp in sorted(FLEXOS_ARCHIVE_ROOT.glob("*.zip")):
            with zipfile.ZipFile(zp, "r") as zf:
                for info in zf.infolist():
                    if not info.filename.lower().endswith(".imd"):
                        continue
                    img = parse_imd(zf.read(info), f"{zp.name}::{info.filename}")
                    entries = list_fat12_entries(img)
                    self.assertGreater(len(entries), 0)
                    assert img.bpb is not None
                    if img.bpb.boot_sig_class == "standard_55aa":
                        sig_55aa += 1
                    elif img.bpb.boot_sig_class == "dri_5_0_zero_sig":
                        sig_dri50 += 1
                    total_imds += 1
        self.assertEqual(total_imds, 23)
        self.assertEqual(sig_55aa, 20)
        self.assertEqual(sig_dri50, 3)

        # Cross-check FAT12 read of FLEX386.SYM inside 386SBK5.IMD against unpacked copy
        with zipfile.ZipFile(z386, "r") as zf:
            imd_img = parse_imd(zf.read("FlexOS_386_1.4_beta/SBK_198804/386SBK5.IMD"), "386SBK5.IMD")
            expected_sym = zf.read("FlexOS_386_1.4_beta/SBK_198804/dbg/FLEX386.SYM")
        self.assertEqual(read_fat12_file(imd_img, "FLEX386.SYM"), expected_sym)

    def test_live_omf86_and_l86_artifacts(self) -> None:
        z386 = FLEXOS_ARCHIVE_ROOT / "FlexOS_386_1.4_beta.zip"
        z142 = FLEXOS_ARCHIVE_ROOT / "FlexOS_286_1.42_Dev_Kit.zip"

        em = self._run_cli(
            "omf-info",
            f"{z386}::FlexOS_386_1.4_beta/SBK_198707/386DAE.ZIP::de_objs/em386.obj",
            "--strict-checksums",
        )
        self.assertEqual(em["module_name"], "EM386")
        self.assertTrue(em["all_checksums_valid"])
        self.assertIn("RASM-86", em["comments"][0]["text"])

        gp = self._run_cli(
            "omf-info",
            f"{z386}::FlexOS_386_1.4_beta/SBK_198707/386DAE.ZIP::de_objs/gp386.obj",
            "--strict-checksums",
        )
        self.assertEqual(gp["module_name"], "GP386")
        self.assertTrue(gp["all_checksums_valid"])

        felib = self._run_cli(
            "l86-info",
            f"{z386}::FlexOS_386_1.4_beta/SBK_198707/386DAE.ZIP::de_lib/felib.l86",
            "--strict-checksums",
        )
        self.assertEqual(felib["parsed_module_count"], 15)
        self.assertEqual(felib["counts"]["dict_symbols"], 233)
        self.assertEqual(felib["counts"]["public_symbols"], 233)

        daelib = self._run_cli(
            "l86-info",
            f"{z142}::FlexOS_286_1.42_Dev_Kit/SBK4.ZIP::daelib.l86",
            "--strict-checksums",
        )
        self.assertEqual(daelib["parsed_module_count"], 15)
        self.assertEqual(daelib["counts"]["dict_symbols"], 216)
        self.assertEqual(daelib["counts"]["public_symbols"], 216)

    def test_live_tac_and_postlink_detection(self) -> None:
        zhic = FLEXOS_ARCHIVE_ROOT / "HiC_FlexOS_286_1.3.zip"
        for inner, name, expected_role in (
            ("HiC_FlexOS_286_1.3/HIC1.ZIP", "1.tac", "compiler_core_includes_and_support"),
            ("HiC_FlexOS_286_1.3/HIC2.ZIP", "small.tac", "small_memory_model_runtime_libs"),
            ("HiC_FlexOS_286_1.3/HIC2.ZIP", "overlays.tac", "overlay_linker_and_runtime_support"),
            ("HiC_FlexOS_286_1.3/HIC3.ZIP", "utils.tac", "metaware_high_c_utilities"),
        ):
            res = self._run_cli("tac-info", f"{zhic}::{inner}::{name}")
            self.assertTrue(res["is_canonical_metaware_tac"])
            self.assertEqual(res["package_role"], expected_role)

        hc = self._run_cli("tac-info", f"{zhic}::HiC_FlexOS_286_1.3/HIC1.ZIP::hc.286", "--postlink")
        self.assertTrue(hc["is_postlink_enhanced"])
        self.assertEqual(hc["fastload_table_bytes"], 1616)

        cx = self._run_cli("tac-info", f"{zhic}::HiC_FlexOS_286_1.3/HIC1.ZIP::cx.286", "--postlink")
        self.assertFalse(cx["is_postlink_enhanced"])
        self.assertEqual(cx["classification"], "relocatable_286_with_fixups")


if __name__ == "__main__":
    unittest.main()
