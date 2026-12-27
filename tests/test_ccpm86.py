"""Unit, safety, formal verification, CLI, and guarded live-corpus tests for ablation.ccpm86."""
from __future__ import annotations

import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from ablation.ccpm86 import (
    Cmd86Error,
    Cpm86FsError,
    HalbwachsCcpmKernel,
    IBMPC_160K_GEOMETRY,
    ImdFormatError,
    LockOrderViolation,
    MutexRank,
    ProcState,
    VcMode,
    assert_not_inside_git_repo,
    extract_cpm86_fs,
    imd_to_raw_disk,
    is_cmd86,
    is_imd_bytes,
    parse_ccpm_sys,
    parse_cmd86,
    parse_cpm86_fs,
    parse_data_pfk,
    parse_help_hlp,
    parse_imd_bytes,
    parse_sup_startup,
    read_imd,
    run_deterministic_lockstep,
)
from ablation.ccpm86.disasm import analyze_boot_track, analyze_cmd86_binary
from ablation.ccpm86.formal_verify import run_all_formal_proofs
from ablation.ccpm86.kvm_boot import decode_vga_text, parse_cpu_mode, validate_qemu_command

REPO_ROOT = Path(__file__).resolve().parents[1]
CCPM_DIR = Path("/media/cowboy/research/GEM/DigitalResearch/Concurrent_CPM-86_1.0")
DISK1_IMD = CCPM_DIR / "Concurrent_CPM-86_1.0_1.IMD"
DISK2_IMD = CCPM_DIR / "Concurrent_CPM-86_1.0_2.IMD"


def _build_synthetic_imd_160k(files: dict[str, bytes], boot_sector: bytes | None = None) -> bytes:
    """Build a 100% synthetic 40x1x8x512 IBM PC 160 KiB CP/M-86 floppy packed as .IMD."""
    raw = bytearray(b"\xe5" * 163840)
    raw[:4096] = b"\x00" * 4096
    if boot_sector is not None:
        raw[: len(boot_sector)] = boot_sector

    # Directory sits at Track 1 (0x1000), blocks 0..1 are reserved for the 64-entry directory (2 KiB)
    dir_off = 0x1000
    next_blk = 2
    dir_slot = 0

    for fname, payload in files.items():
        if "." in fname:
            stem, ext = fname.split(".", 1)
        else:
            stem, ext = fname, ""
        stem_b = stem.upper().ljust(8)[:8].encode("ascii")
        ext_b = ext.upper().ljust(3)[:3].encode("ascii")

        # Slice payload into 16 KiB extents (16 x 1 KiB blocks)
        ext_idx = 0
        pos = 0
        while pos < len(payload) or ext_idx == 0:
            chunk = payload[pos : pos + 16384]
            pos += len(chunk)
            blocks = [0] * 16
            n_blks = (len(chunk) + 1023) // 1024 if chunk else 0
            for bi in range(n_blks):
                blk_id = next_blk
                next_blk += 1
                blocks[bi] = blk_id
                blk_bytes = chunk[bi * 1024 : (bi + 1) * 1024]
                dst = dir_off + blk_id * 1024
                raw[dst : dst + len(blk_bytes)] = blk_bytes
                if len(blk_bytes) < 1024:
                    raw[dst + len(blk_bytes) : dst + 1024] = b"\x1a" * (1024 - len(blk_bytes))

            rec = bytearray(32)
            rec[0] = 0  # user 0
            rec[1:9] = stem_b
            rec[9:12] = ext_b
            rec[12] = ext_idx & 0x1F
            rec[14] = (ext_idx >> 5) & 0x3F
            rec[15] = (len(chunk) + 127) // 128
            rec[16:32] = bytes(blocks)
            raw[dir_off + dir_slot * 32 : dir_off + (dir_slot + 1) * 32] = rec
            dir_slot += 1
            ext_idx += 1
            if pos >= len(payload):
                break

    out = bytearray(b"IMD 1.18: synthetic clean-room test\r\n\x1a")
    for cyl in range(40):
        out.extend(bytes([4, cyl, 0, 8, 2]))  # mode=4 (300k MFM), cyl, head=0, 8 sec, 512B (code 2)
        out.extend(bytes(range(1, 9)))  # sector map 1..8
        for s in range(8):
            sec = raw[(cyl * 8 + s) * 512 : (cyl * 8 + s + 1) * 512]
            if len(set(sec)) == 1:
                out.append(2)  # compressed fill
                out.append(sec[0])
            else:
                out.append(1)  # raw normal sector
                out.extend(sec)
    return bytes(out)


def _build_synthetic_cmd86(code: bytes, data: bytes = b"", *, code_base: int = 0) -> bytes:
    code_p = code + b"\x00" * ((-len(code)) % 16)
    data_p = data + b"\x00" * ((-len(data)) % 16)
    hdr = bytearray(128)
    struct.pack_into("<BHHHH", hdr, 0, 1, len(code_p) // 16, code_base, len(code_p) // 16, 0)
    if data_p:
        struct.pack_into("<BHHHH", hdr, 9, 2, len(data_p) // 16, 0, len(data_p) // 16, 0)
    body = bytes(hdr) + code_p + data_p
    pad = (-len(body)) % 128
    return body + b"\x00" * pad


class TestSyntheticCcpm86(unittest.TestCase):
    def test_imd_and_cpmfs_roundtrip_and_git_refusal(self) -> None:
        # Synthetic 16-bit code: mov cl, 0x09; int 0xe0; xor cl, cl; int 0xe0
        cmd_code = b"\xb1\x09\xcd\xe0\x30\xc9\xcd\xe0"
        cmd_blob = _build_synthetic_cmd86(cmd_code, b"HELLO WORLD$")
        pfk_blob = b"Function key F1 ;SDIR\\0D\\00\r\nFunction key F2 <STAT \\00\r\n\x1a"
        sup_blob = b"FUNCTION DATA.PFK\r\n\x1a"
        imd_bytes = _build_synthetic_imd_160k(
            {"DEMO.CMD": cmd_blob, "DATA.PFK": pfk_blob, "$0$.SUP": sup_blob},
            boot_sector=b"\xea\x05\x00\xc0\x07\xcd\x12\x3d\x80\x00",
        )
        self.assertTrue(is_imd_bytes(imd_bytes))
        imd = parse_imd_bytes(imd_bytes, source="synthetic.imd")
        self.assertEqual(imd.cylinders, 40)
        self.assertEqual(imd.heads, 1)
        self.assertEqual(imd.sectors_per_track, 8)
        self.assertEqual(imd.sector_size, 512)
        self.assertEqual(len(imd.raw_bytes), 163840)
        self.assertEqual(imd.boot_signature_hex, "0000")

        fs = parse_cpm86_fs(imd.raw_bytes, source="synthetic.imd")
        self.assertEqual(fs.geometry, IBMPC_160K_GEOMETRY)
        self.assertEqual(len(fs.files), 3)

        demo = fs.get_file("DEMO.CMD")
        self.assertIsNotNone(demo)
        assert demo is not None
        self.assertTrue(is_cmd86(demo.data))
        cimg = parse_cmd86(demo.data, source="DEMO.CMD")
        self.assertEqual(cimg.code_group.length_bytes, 16)  # type: ignore[union-attr]
        ana = analyze_cmd86_binary(cimg, name="DEMO.CMD")
        self.assertEqual(ana["int_e0_sites"], 2)
        self.assertEqual(ana["direct_syscalls"], [0, 9])

        pfk = parse_data_pfk(fs.get_file("DATA.PFK").data)  # type: ignore[union-attr]
        self.assertEqual(pfk["binding_count"], 2)
        self.assertTrue(pfk["bindings"][0]["auto_submit"])

        sup = parse_sup_startup(fs.get_file("$0$.SUP").data, console_id=0)  # type: ignore[union-attr]
        self.assertEqual(sup["commands"], ["FUNCTION DATA.PFK"])

        # Writing extracted proprietary artifacts inside a git repo MUST be refused
        with self.assertRaises(PermissionError):
            assert_not_inside_git_repo(REPO_ROOT / "should_never_write.img")
        with self.assertRaises(PermissionError):
            imd_to_raw_disk(imd, REPO_ROOT / "should_never_write.img")
        with self.assertRaises(PermissionError):
            extract_cpm86_fs(fs, REPO_ROOT / "should_never_extract")

        # Extracting to /tmp succeeds and stamps 0x55AA only when requested
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            raw_meta = imd_to_raw_disk(
                imd,
                td_p / "boot.img",
                stamp_seabios_boot_sig=True,
                apply_seabios_stack_shim=True,
            )
            self.assertTrue(raw_meta["seabios_boot_sig_stamped"])
            self.assertTrue(raw_meta["seabios_stack_shim_applied"])
            boot_bytes = (td_p / "boot.img").read_bytes()
            self.assertEqual(boot_bytes[510:512], b"\x55\xaa")
            self.assertEqual(boot_bytes[0:5], b"\xea\xe8\x01\xc0\x07")
            ex = extract_cpm86_fs(fs, td_p / "files")
            self.assertEqual(ex["extracted_count"], 4)  # 3 files + TRACK0_BOOT.bin

    def test_malformed_inputs_rejected(self) -> None:
        with self.assertRaises(ImdFormatError):
            parse_imd_bytes(b"NOT_AN_IMD")
        with self.assertRaises(ImdFormatError):
            parse_imd_bytes(b"IMD 1.18\x1a\x04\x00")  # truncated track header
        with self.assertRaises(Cmd86Error):
            parse_cmd86(b"MZ" + b"\x00" * 200)
        with self.assertRaises(Cmd86Error):
            parse_cmd86(b"\x00" * 128)
        with self.assertRaises(Cpm86FsError):
            parse_cpm86_fs(b"\x00" * 1000)

    def test_help_hlp_synthetic(self) -> None:
        idx = bytearray(128)
        idx[0:12] = b"TESTTOPIC   "
        struct.pack_into("<HH", idx, 12, 1, 0x0100)
        idx[16] = 0x24  # '$' terminator
        body = b"TESTTOPIC Help Body\r\nLine 2\x1a" + b"\x00" * 100
        parsed = parse_help_hlp(bytes(idx) + body[:128])
        self.assertEqual(parsed["topic_count"], 1)
        self.assertEqual(parsed["topics"][0]["title"], "TESTTOPIC")
        self.assertIn("Help Body", parsed["topics"][0]["body_preview"])

    def test_kvm_safety_guards_and_decoders(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            img = td_p / "a.img"
            img.write_bytes(b"\x00" * 512)
            ok_cmd = ["qemu-system-i386", "-snapshot", "-no-reboot", "-nic", "none", "-fda", str(img)]
            validate_qemu_command(ok_cmd, td_p)

            with self.assertRaises(ValueError):
                validate_qemu_command(["qemu-system-i386", "-no-reboot", "-nic", "none", "-fda", str(img)], td_p)
            with self.assertRaises(ValueError):
                validate_qemu_command(["qemu-system-i386", "-snapshot", "-no-reboot", "-nic", "none", "-fda", "/dev/nvme0n1"], td_p)

        regs = "EIP=00000026 EFL=00000246 CS =1c00 CR0=60000010 CR2=00000000"
        mode = parse_cpu_mode(regs)
        self.assertTrue(mode["real_mode_16bit_active"])
        self.assertEqual(mode["cs_hex"], "0x1c00")

        xp = "00000000000b8000: 0x0741 0x0742 0x0743 0x0720"
        lines = decode_vga_text(xp, cols=4, rows=1)
        self.assertEqual(lines, ["ABC"])

    def test_halbwachs_kernel_and_all_8_formal_proofs(self) -> None:
        lockstep = run_deterministic_lockstep(ops=1000, seed=20261227)
        self.assertEqual(lockstep["divergences"], 0)
        self.assertTrue(lockstep["all_invariants_ok"])

        report = run_all_formal_proofs(lockstep_ops=1000, seed=20261227)
        self.assertTrue(report["all_passed"])
        self.assertTrue(report["all_zero_sympy_residual"])
        self.assertEqual(report["passed_theorems"], 8)
        self.assertEqual(len(report["receipt_sha384"]), 96)

    def test_cli_verify_proofs(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "ablation.ccpm86", "verify-proofs", "--ops", "200"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["all_passed"])


@unittest.skipUnless(DISK1_IMD.is_file() and DISK2_IMD.is_file(), "Private Concurrent CP/M-86 1.0 IMD corpus not mounted")
class TestLiveCcpm86CorpusReadOnly(unittest.TestCase):
    def test_live_28_files_kernel_map_and_21_cmds(self) -> None:
        imd1 = read_imd(DISK1_IMD)
        imd2 = read_imd(DISK2_IMD)
        self.assertEqual(imd1.pc_profile, "160KB_5.25_SS_8SEC")
        self.assertEqual(imd2.pc_profile, "160KB_5.25_SS_8SEC")
        self.assertEqual(imd1.boot_signature_hex, "0000")

        fs1 = parse_cpm86_fs(imd1.raw_bytes, source=str(DISK1_IMD))
        fs2 = parse_cpm86_fs(imd2.raw_bytes, source=str(DISK2_IMD))
        self.assertEqual(len(fs1.files), 7)
        self.assertEqual(len(fs2.files), 21)
        self.assertEqual(fs1.boot_track, fs2.boot_track)

        boot = analyze_boot_track(fs1.boot_track)
        self.assertEqual(boot["min_ram_kb_checked"], 128)
        self.assertTrue(boot["requires_seabios_55aa_stamp"])

        ccpm_entry = fs1.get_file("CCPM.SYS")
        assert ccpm_entry is not None
        kmap = parse_ccpm_sys(ccpm_entry.data, source="CCPM.SYS")
        self.assertEqual(len(kmap.modules), 6)
        self.assertEqual([m.name for m in kmap.modules], ["SUP", "RTM", "MEM", "CIO", "BDOS", "XIOS"])
        self.assertEqual(kmap.ccpm_seg, 0x0050)
        self.assertEqual(kmap.rsp_seg, 0x1685)
        self.assertEqual(kmap.end_seg, 0x1742)
        self.assertEqual(kmap.total_fixed_ram_bytes, 95264)
        self.assertEqual(kmap.bdos_version_hex, "0x1430")
        self.assertEqual(kmap.ccpm_version_hex, "0x1410")
        self.assertEqual(len(kmap.rsps), 13)
        self.assertEqual([q.name for q in kmap.mutex_queues], ["MXLoad", "MXcli", "MXmemory", "MXdisk"])
        self.assertEqual([p.name for p in kmap.system_processes], ["Init", "Idle", "Tick"])

        hlp = parse_help_hlp(fs1.get_file("HELP.HLP").data)  # type: ignore[union-attr]
        self.assertEqual(hlp["topic_count"], 57)

        pfk = parse_data_pfk(fs1.get_file("DATA.PFK").data)  # type: ignore[union-attr]
        self.assertEqual(pfk["binding_count"], 10)

        for entry in fs2.files:
            cimg = parse_cmd86(entry.data, source=entry.filename)
            ana = analyze_cmd86_binary(cimg, name=entry.filename)
            self.assertGreaterEqual(ana["int_e0_sites"], 1, f"{entry.filename} had 0 INT E0h sites")


if __name__ == "__main__":
    unittest.main()
