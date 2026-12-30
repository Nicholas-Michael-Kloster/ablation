"""Clean-room unit and CLI tests for ablation.gem (16-bit Digital Research GEM RE toolkit).

Uses strictly synthetic in-memory fixtures (zero copyrighted DRI binaries).
"""
from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from ablation.gem import (
    AES_OPCODES,
    CONSTITUTIONAL_INVARIANTS,
    EXECUTION_POLICY,
    IMG_SEG,
    MEMORY_MARKER,
    MEMORY_STUB,
    PLINK_PROLOGUE,
    PTK_1_1_AES,
    PTK_1_1_VDI_BINDINGS,
    PTK_3_1_AES,
    PTK_3_1_VDI_BINDINGS,
    VDI_OPCODES,
    FontwareLzwError,
    GemOverlayError,
    MemoryUnpackError,
    capstone_available,
    compress_7e63,
    compute_abi_diff,
    decompress_7e63,
    get_abi_report,
    inspect_7e63,
    inspect_memory_packer,
    inspect_overlays,
    is_7e63,
    is_codeview_overlay,
    is_plink86,
    is_stage2_packed,
    lift_disasm_listing,
    lift_named_calls,
    lift_raw_16bit_code,
    parse_codeview_overlay,
    parse_mz_header,
    parse_plink86,
    parse_vdi_driver_header,
    resolve_aes,
    resolve_dos_int21,
    resolve_vdi,
    split_overlays,
    unicorn_available,
    unpack_fontware_file,
    unpack_memory_bytes,
    unpack_memory_file,
)
from ablation.gem import memory_unpack as memory_unpack_mod
from ablation.gem.cli import inspect_gem_bytes, main as gem_cli_main


def _assert_constitutional(invariants: dict[str, Any]) -> None:
    assert invariants["advisory_only"] is True
    assert invariants["clinical_action_authorized"] is False
    assert invariants["cure_claim"] is False
    assert invariants["wet_lab_validation_required"] is True
    assert invariants["sentience_claimed"] is False
    assert invariants["zoe_clone_claimed"] is False
    assert invariants["l5_agi_qualified"] is False


def _build_mz(
    body: bytes,
    *,
    cparhdr: int = 4,
    relocs: int = 0,
    cs_reg: int = 0,
    ip: int = 0,
    ss: int = 0,
    sp: int = 0x0200,
    overlay: bytes = b"",
) -> bytes:
    hdr_bytes = cparhdr * 16
    assert hdr_bytes >= 0x40
    img_total = hdr_bytes + len(body)
    cp = (img_total + 511) // 512
    cblp = img_total % 512
    hdr = bytearray(hdr_bytes)
    hdr[0:2] = b"MZ"
    struct.pack_into(
        "<13H",
        hdr,
        2,
        cblp,
        cp,
        relocs,
        cparhdr,
        0,
        0xFFFF,
        ss,
        sp,
        0,
        ip,
        cs_reg,
        0x1C,
        0,
    )
    return bytes(hdr) + body + overlay


def _build_synthetic_memory_loader_code() -> bytes:
    """Build a synthetic 16-bit real-mode stub matching DRI MEMORY_STUB.

    Execution sequence in Unicorn real mode (CS=0x1000, IP=0x0100 -> IMG_SEG=0x1010):
      1. MEMORY_STUB: pushf; push bp; push si; mov bp, cs; add bp, 0x10 (bp=0x1010)
      2. mov ah, 0x30; int 0x21 (query DOS version via Unicorn INT 21h hook)
      3. mov es, bp (es = 0x1010 = IMG_SEG)
      4. mov word ptr es:[0x0200], 0x4547 ('GE')
      5. mov word ptr es:[0x0202], 0x214d ('M!')
      6. jmp far 0x1010:0x0200 (0xEA 00 02 10 10 -> Unicorn stops here!)
    """
    code = bytearray()
    code.extend(MEMORY_STUB)
    code.extend(b"\xb4\x30\xcd\x21")  # mov ah, 0x30; int 0x21
    code.extend(b"\x8e\xc5")  # mov es, bp
    code.extend(b"\x26\xc7\x06\x00\x02\x47\x45")  # mov word ptr es:[0x200], 'GE'
    code.extend(b"\x26\xc7\x06\x02\x02\x4d\x21")  # mov word ptr es:[0x202], 'M!'
    code.extend(b"\xea\x00\x02\x10\x10")  # jmp far 0x1010:0x0200
    code.extend(b"\x00" * 4 + MEMORY_MARKER + b"\x00" * 16)
    return bytes(code)


def _build_synthetic_plink86(plus: bool = False) -> bytes:
    """Build a synthetic clean-room MZ image with a Plink86 or Plink86-Plus overlay table."""
    hdr_bytes = 0x40
    # Root image layout (512 - 0x40 = 448 bytes -> total root img_end = 512 = 0x200)
    # Entry point at CS=0, IP=0: PLINK_PROLOGUE + ctl_seg=0x0002 (offset 0x20 in root)
    # Manager segment = 0x0001
    ctl_seg = 0x0002
    mgr_seg = 0x0001
    max_end_seg = 0x0060

    root = bytearray(512 - hdr_bytes)
    root[0:8] = PLINK_PROLOGUE
    struct.pack_into("<H", root, 8, ctl_seg)

    ctl_rel = ctl_seg << 4  # 0x20 inside root
    if plus:
        struct.pack_into("<3H", root, ctl_rel, mgr_seg, 0x0000, max_end_seg)
        pos = ctl_rel + 6
    else:
        struct.pack_into("<2H", root, ctl_rel, mgr_seg, max_end_seg)
        pos = ctl_rel + 4

    # Overlay 0 sits at file offset 0x200 (para 0x20): 2 relocs (16 B padded) + 32 B payload (2 paras)
    # Overlay 1 sits at file offset 0x230 (para 0x23): 0 relocs + 16 B payload (1 para)
    fname0_off = 0x60  # relative to ctl_off
    fname1_off = 0x70

    # Entry 0: reloc_count=2, load 0x20..0x22 (para_len=2), file_para=0x20
    struct.pack_into(
        "<8H",
        root,
        pos,
        0x0001,  # flags_parent (non-resident, parent=1)
        2,  # reloc_count
        0x0020,  # load_start
        0x0022,  # load_end
        fname0_off,
        0x0020,  # file_para_lo -> 0x200
        0x0000,  # file_para_hi
        2,  # para_len (32 bytes)
    )
    pos += 16

    if not plus:
        # Entry 1: resident flag 0x4000, reloc_count=0, load 0x22..0x23 (para_len=1), file_para=0x23
        struct.pack_into(
            "<8H",
            root,
            pos,
            0x4002,
            0,
            0x0022,
            0x0023,
            fname1_off,
            0x0023,
            0x0000,
            1,
        )
        pos += 16

    # Terminator sentinel
    struct.pack_into("<H", root, pos, 0xFFFF)
    pos += 2

    # Filenames inside control block
    root[ctl_rel + fname0_off : ctl_rel + fname0_off + 11] = b"OVL_A.OVL\x00\x00"
    root[ctl_rel + fname1_off : ctl_rel + fname1_off + 11] = b"OVL_B.OVL\x00\x00"

    # Place two Plink86 call thunks (`9a off16 mgr_seg16`) after sentinel
    thunk_pos = ctl_rel + 0x90
    root[thunk_pos : thunk_pos + 5] = b"\x9a\x10\x00" + struct.pack("<H", mgr_seg)
    root[thunk_pos + 5 : thunk_pos + 10] = b"\x9a\x20\x00" + struct.pack("<H", mgr_seg)

    # Overlay region appended right at file offset 0x200
    ovl_region = bytearray()
    # Overlay 0 relocations (2 entries = 8 bytes, padded to 16 bytes)
    ovl_region.extend(struct.pack("<HHHH", 0x0004, 0x0020, 0x0010, 0x0020))
    ovl_region.extend(b"\x00" * 8)
    # Overlay 0 payload (32 bytes with two C prologues `55 8b ec`)
    ovl0_payload = b"\x55\x8b\xec\x90\x5d\xc3" + b"\x90" * 10 + b"\x55\x8b\xec\x5d\xc3" + b"\x90" * 11
    assert len(ovl0_payload) == 32
    ovl_region.extend(ovl0_payload)

    if not plus:
        # Overlay 1 payload (16 bytes with one C prologue)
        ovl1_payload = b"\x55\x8b\xec\xb8\x01\x00\x5d\xc3" + b"\x90" * 8
        assert len(ovl1_payload) == 16
        ovl_region.extend(ovl1_payload)

    return _build_mz(bytes(root), cparhdr=4, overlay=bytes(ovl_region))


def _build_synthetic_codeview(sig: bytes = b"NB00") -> bytes:
    """Build a synthetic MZ image with a trailing Microsoft CodeView NB00/NB02/NB04/NB05 overlay."""
    body = b"\x90" * (512 - 0x40)
    # Build public symbol subsection
    if sig in (b"NB00", b"NB02"):
        # sstPublics (0x0102): <HHH B name
        pub_sec = bytearray()
        for off, seg, name in [(0x0010, 1, b"_gem_main"), (0x0040, 1, b"_vdi_draw")]:
            pub_sec.extend(struct.pack("<HHHB", off, seg, 0, len(name)) + name)
        mod_blob = b"ILMAIN.OBJ\x00DRAW_BOX.ASM\x00"
        pub_off = 8 + len(mod_blob)
        dir_off = pub_off + len(pub_sec)
        ovl = bytearray(sig + struct.pack("<I", dir_off))
        ovl.extend(mod_blob)
        ovl.extend(pub_sec)
        ovl.extend(struct.pack("<H", 1))  # cDir = 1
        if sig == b"NB00":
            ovl.extend(struct.pack("<HHIH", 0x0102, 1, pub_off, len(pub_sec)))
        else:
            ovl.extend(struct.pack("<HHII", 0x0102, 1, pub_off, len(pub_sec)))
    else:
        # NB04 / NB05: sstGlobalPub (0x0125) containing S_PUB16 (0x0103)
        name = b"_aes_dispatch"
        rec_body = struct.pack("<HHHB", 0x0080, 2, 0, len(name)) + name
        rec = struct.pack("<HH", len(rec_body) + 2, 0x0103) + rec_body
        mod_blob = b"GEMLIB.LIB\x00CORE.C\x00"
        pub_off = 8 + len(mod_blob)
        dir_off = pub_off + len(rec)
        ovl = bytearray(sig + struct.pack("<I", dir_off))
        ovl.extend(mod_blob)
        ovl.extend(rec)
        # 16-byte directory header + 12-byte entry
        ovl.extend(struct.pack("<HHIII", 16, 12, 1, 0, 0))
        ovl.extend(struct.pack("<HHII", 0x0125, 0xFFFF, pub_off, len(rec)))
    return _build_mz(body, cparhdr=4, overlay=bytes(ovl))


class TestFontwareLzw7e63:
    def test_roundtrip_kwkwk_and_clear_resets(self) -> None:
        # Repetitive string exercises LZW KwKwK (code == next_code) and dictionary clears
        payload = (b"ABABABABABABA_DIGITAL_RESEARCH_GEM_" * 12) + b"Z"
        compressed = compress_7e63(payload, clear_interval=20)
        assert is_7e63(compressed)
        decoded, meta = decompress_7e63(compressed)
        assert decoded == payload
        assert meta["decoded_size"] == len(payload)
        assert meta["declared_uncompressed_size"] == len(payload)
        assert meta["clear_resets"] >= 1

    def test_empty_and_odd_code_count_roundtrip(self) -> None:
        empty_comp = compress_7e63(b"")
        assert decompress_7e63(empty_comp)[0] == b""

        # Single byte produces exactly 1 code (2 trailing bytes)
        one_comp = compress_7e63(b"X")
        assert decompress_7e63(one_comp)[0] == b"X"

    def test_stage2_detection_modes(self) -> None:
        raw_s2 = _build_synthetic_memory_loader_code()
        assert is_stage2_packed(raw_s2) == (True, "raw_memory_stub")

        mz_s2 = _build_mz(raw_s2, cparhdr=4, relocs=0, cs_reg=0xFFF0, ip=0x0100)
        assert is_stage2_packed(mz_s2) == (True, "mz_fff0_memory_stub")

        plain_mz = _build_mz(b"\x90" * 64, cparhdr=4, relocs=1, cs_reg=0, ip=0)
        assert is_stage2_packed(plain_mz) == (False, "unpacked_mz")
        assert is_stage2_packed(b"PLAIN_DATA") == (False, "other")

    def test_fail_closed_invalid_streams(self) -> None:
        with pytest.raises(FontwareLzwError):
            decompress_7e63(b"MZ\x00\x00\x00\x00")
        with pytest.raises(FontwareLzwError):
            decompress_7e63(b"\x7e\x63\xff\x00\x00\x00\x4d\x00")
        # Invalid LZW code 0x0FFF right at start
        with pytest.raises(FontwareLzwError):
            decompress_7e63(b"\x7e\x63\x04\x00\x00\x00\xff\x0f")
        # Bomb guard
        with pytest.raises(FontwareLzwError):
            decompress_7e63(b"\x7e\x63" + struct.pack("<I", 1024), max_output_size=64)

    def test_inspect_and_unpack_file_chain(self, tmp_path: Path) -> None:
        loader = _build_synthetic_memory_loader_code()
        comp = compress_7e63(loader)
        info = inspect_7e63(comp, source="synth.exe")
        assert info["stage2_packed"] is True
        assert info["stage2_kind"] == "raw_memory_stub"
        assert info["has_memory_marker"] is True

        src = tmp_path / "synth_fw.exe"
        src.write_bytes(comp)
        out_static = tmp_path / "out_static"
        rep_static = unpack_fontware_file(src, out_static, chain_stage2=True, allow_emulation=False)
        assert (out_static / "synth_fw.exe").read_bytes() == loader
        assert rep_static["stage2"]["degraded_to_static"] is True
        assert rep_static["stage2"]["degrade_reason"] == "emulation_disabled"


class TestMemoryUnpack:
    def test_static_inspection_and_vdi_drivers(self) -> None:
        loader = _build_synthetic_memory_loader_code()
        rep = inspect_memory_packer(loader, source="desktop.app")
        assert rep["mode"] == "raw"
        assert rep["is_memory_packed"] is True
        assert rep["packing_kind"] == "raw_memory_stub"
        assert rep["memory_marker_found"] is True
        assert rep["execution_policy"] == EXECUTION_POLICY
        _assert_constitutional(rep["constitutional_invariants"])

        # VDI driver headers
        zyxg_body = b"\xeb\x40zyxg\x00HP LaserJet Plus\x00" + b"\x00" * 80
        zyxg_mz = _build_mz(zyxg_body, cparhdr=4)
        mz_hdr = parse_mz_header(zyxg_mz)
        assert mz_hdr is not None
        drv = parse_vdi_driver_header(zyxg_mz, mz_hdr["hdr_bytes"])
        assert drv is not None
        assert drv["driver_generation"] == "GEM_3.1_printer_zyxg"
        assert drv["driver_title"] == "HP LaserJet Plus"

        scr_mz = _build_mz(b"\x56\x9c\x5e\x9c\xfa\x0b\xc0\x75GEMVDI EGA Screen\x00" + b"\x00" * 32)
        drv2 = parse_vdi_driver_header(scr_mz, 0x40)
        assert drv2 is not None and drv2["driver_generation"] == "GEM_screen_driver_569c"

        out_mz = _build_mz(b"\x9c\xfa\x0b\xc0\x75\x03GEMVDI Metafile\x00" + b"\x00" * 32)
        drv3 = parse_vdi_driver_header(out_mz, 0x40)
        assert drv3 is not None and drv3["driver_generation"] == "GEM_legacy_output_9cfa"

        with pytest.raises(MemoryUnpackError):
            inspect_memory_packer(b"")
        with pytest.raises(MemoryUnpackError):
            inspect_memory_packer(b"\x90" * 16, force_mz=True)

    def test_graceful_degradation_when_unicorn_missing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(memory_unpack_mod, "_load_unicorn", lambda: None)
        assert memory_unpack_mod.unicorn_available() is False
        loader = _build_synthetic_memory_loader_code()
        dump, report = unpack_memory_bytes(loader, source="synth.app", allow_emulation=True)
        assert dump is None
        assert report["emulation_performed"] is False
        assert report["degraded_to_static"] is True
        assert report["degrade_reason"] == "unicorn_not_installed"
        assert report["static_inspection"]["packing_kind"] == "raw_memory_stub"
        _assert_constitutional(report["constitutional_invariants"])

    @pytest.mark.skipif(not unicorn_available(), reason="Unicorn optional dependency not installed")
    def test_unicorn_real_mode_raw_and_mz_unpack(self, tmp_path: Path) -> None:
        loader = _build_synthetic_memory_loader_code()
        dump, report = unpack_memory_bytes(loader, source="synth_raw.app", max_insns=10_000)
        assert report["emulation_performed"] is True
        assert report["degraded_to_static"] is False
        assert report["final_far_jmp"]["hit"] is True
        assert report["final_far_jmp"]["target"] == {"cs": IMG_SEG, "ip": 0x0200}
        assert any(e["ah"] == 0x30 for e in report["log"]["int21"])
        assert dump is not None
        assert dump[0x0200:0x0204] == b"GEM!"

        # MZ-wrapped CS:IP=0xFFF0:0x0100 variant
        mz_packed = _build_mz(loader, cparhdr=4, relocs=0, cs_reg=0xFFF0, ip=0x0100)
        src = tmp_path / "synth_mz.exe"
        src.write_bytes(mz_packed)
        out_dir = tmp_path / "unpacked_mz"
        file_rep = unpack_memory_file(src, out_dir, max_insns=10_000)
        assert file_rep["final_far_jmp"]["hit"] is True
        assert Path(file_rep["unpacked"]["file"]).is_file()
        assert (out_dir / "unpack-report.json").is_file()


class TestOverlays:
    def test_plink86_and_plink86_plus(self, tmp_path: Path) -> None:
        raw_v1 = _build_synthetic_plink86(plus=False)
        assert is_plink86(raw_v1) is True
        parsed = parse_plink86(raw_v1)
        assert parsed is not None
        assert parsed["kind"] == "Plink86"
        assert parsed["overlay_count"] == 2
        assert parsed["thunk_call_sites_in_ctl"] == 2
        assert all(ov["para_len_matches_span"] for ov in parsed["overlays"])
        assert parsed["overlays"][0]["overlay_file"] == "OVL_A.OVL"
        assert parsed["overlays"][0]["reloc_count"] == 2
        assert len(parsed["overlays"][0]["relocations"]) == 2
        assert parsed["overlays"][0]["c_prologue_count"] == 2
        assert parsed["overlays"][1]["resident_flag"] is True
        assert parsed["overlays"][1]["c_prologue_count"] == 1

        src = tmp_path / "draw_synth.app"
        src.write_bytes(raw_v1)
        out_dir = tmp_path / "ovl_out"
        split_res = split_overlays(src, out_dir)
        assert Path(split_res["root_file"]).is_file()
        assert (out_dir / "draw_synth.ovl_00.bin").stat().st_size == 32
        assert (out_dir / "draw_synth.ovl_01.bin").stat().st_size == 16
        assert (out_dir / "overlay-map.json").is_file()

        raw_plus = _build_synthetic_plink86(plus=True)
        parsed_plus = parse_plink86(raw_plus)
        assert parsed_plus is not None
        assert parsed_plus["kind"] == "Plink86-Plus"
        assert parsed_plus["overlay_count"] == 1

    @pytest.mark.parametrize("sig", [b"NB00", b"NB02", b"NB04", b"NB05"])
    def test_codeview_nb0x_extraction(self, sig: bytes, tmp_path: Path) -> None:
        raw_cv = _build_synthetic_codeview(sig=sig)
        assert is_codeview_overlay(raw_cv) is True
        parsed = parse_codeview_overlay(raw_cv)
        assert parsed is not None
        assert parsed["kind"] == f"CodeView_{sig.decode('ascii')}"
        assert parsed["symbol_count"] >= 1
        if sig in (b"NB00", b"NB02"):
            assert "ILMAIN.OBJ" in parsed["modules_referenced"]
            assert any(s["name"] == "_gem_main" for s in parsed["symbols"])
        else:
            assert "GEMLIB.LIB" in parsed["modules_referenced"]
            assert any(s["name"] == "_aes_dispatch" for s in parsed["symbols"])

        src = tmp_path / f"inst_{sig.decode('ascii')}.app"
        src.write_bytes(raw_cv)
        out_dir = tmp_path / f"cv_{sig.decode('ascii')}"
        split_res = split_overlays(src, out_dir)
        assert Path(split_res["codeview_file"]).is_file()

    def test_non_overlay_fails_closed(self) -> None:
        plain = _build_mz(b"\x90" * 64)
        assert is_plink86(plain) is False
        assert is_codeview_overlay(plain) is False
        with pytest.raises(GemOverlayError):
            inspect_overlays(plain, source="plain.exe")


class TestTrapLifterAndAbi:
    def test_official_ptk_1_1_and_3_1_ground_truth_counts(self) -> None:
        assert len(PTK_1_1_AES) == 66
        assert len(PTK_1_1_VDI_BINDINGS) == 117
        assert len(PTK_3_1_AES) == 75
        assert len(PTK_3_1_VDI_BINDINGS) == 139
        assert len(AES_OPCODES) == 77
        assert len(VDI_OPCODES) == 73

        assert resolve_aes(10, version="ptk11") == "appl_init"
        assert resolve_aes(130, version="ptk11") is None
        assert resolve_aes(130, version="ptk31") == "xgrf_stepcalc"
        assert resolve_aes(73, version="ptk11") == "graf_growbox"
        assert resolve_aes(73, version="ptk31") is None
        assert resolve_aes(73, version="combined") == "graf_growbox"

        assert resolve_vdi(11, subopcode=4, version="ptk11") == ["v_circle"]
        assert resolve_vdi(11, subopcode=13, version="ptk31") == ["v_bez_off", "v_bez_on"]
        assert resolve_vdi(134, version="ptk31") == ["v_pat_rotate"]
        assert resolve_dos_int21(0x30) == "get_dos_version"
        assert resolve_dos_int21(0x4C) == "exit"

        diff = compute_abi_diff()
        assert len(diff["aes_added_in_1989"]) == 11
        assert diff["aes_only_in_1985"] == {73: "graf_growbox", 74: "graf_shrinkbox"}
        assert len(diff["vdi_added_in_1989"]) == 28
        assert len(diff["vdi_only_in_1985"]) == 6

        rep = get_abi_report(version="all")
        assert rep["counts"]["ptk_1_1_aes"] == 66
        assert rep["counts"]["ptk_1_1_vdi_bindings"] == 117
        assert rep["counts"]["ptk_3_1_aes"] == 75
        assert rep["counts"]["ptk_3_1_vdi_bindings"] == 139

    def test_lift_disasm_listing_and_named_calls(self) -> None:
        listing = "\n".join(
            [
                "000100  bb3412      mov bx, 0x1234",
                "000103  b9c800      mov cx, 0xc8",
                "000106  cdef        int 0xef",
                "000108  ba0005      mov dx, 0x500",
                "00010b  b97304      mov cx, 0x473",
                "00010e  cdef        int 0xef",
                "000110  b430        mov ah, 0x30",
                "000112  cd21        int 0x21",
                "000114  b8004c      mov ax, 0x4c00",
                "000117  cd21        int 0x21",
                "000200  681010      push 0x1010",
                "000203  680000      push 0x0000",
                "000206  e8f7fe      call 0x100",
                "000210  c70600066d00 mov word [600], 0x6d",
                "000216  e8effe      call 0x108",
            ]
        )
        res = lift_disasm_listing(listing)
        assert res["aes_trap_count"] == 1
        assert res["vdi_trap_count"] == 1
        assert res["int_ef_count"] == 2
        assert res["int_21_count"] == 2
        assert any("AES trap" in s["lift"] and "0x1234" in s["lift"] for s in res["sites"])
        assert any("VDI trap" in s["lift"] and "0x500" in s["lift"] for s in res["sites"])
        assert any("get_dos_version" in s["lift"] for s in res["sites"])
        assert any("exit" in s["lift"] for s in res["sites"])

        # Synthetic image containing CONTROL[0] = 10 (appl_init) at offset 0x0010 (dgroup_delta=0x10)
        img = b"\x00" * 0x10 + struct.pack("<H", 10) + b"\x00" * 0x10
        edges = [
            {"src": "0x206", "kind": "call", "dst": "1010:0x100"},
            {"src": "0x216", "kind": "call", "dst": "1010:0x108"},
        ]
        named = lift_named_calls(
            img,
            listing,
            edges,
            dgroup_delta=0x10,
            aes_stub=0x100,
            vdi_stub=0x108,
            vdipb=0x600,
        )
        assert named["total"] == 2
        assert named["by_name"] == {"appl_init": 1, "vro_cpyfm": 1}

    def test_lift_raw_16bit_code_capstone_and_fallback(self) -> None:
        # mov bx, 0x0400; mov cx, 0x00c8; int 0xef;
        # mov dx, 0x0800; mov cx, 0x0473; int 0xef;
        # mov ah, 0x4c; int 0x21
        machine = bytes.fromhex(
            "bb0004b9c800cdef"
            "ba0008b97304cdef"
            "b44ccd21"
        )
        fb = lift_raw_16bit_code(machine, base_addr=0x100, force_fallback=True)
        assert fb["backend"] == "byte_pattern_fallback"
        assert fb["aes_trap_count"] == 1
        assert fb["vdi_trap_count"] == 1
        assert fb["int_21_count"] == 1
        assert fb["sites"][0]["bx"] == 0x0400
        assert fb["sites"][1]["dx"] == 0x0800
        assert fb["sites"][2]["service"] == "exit"

        if capstone_available():
            cs_res = lift_raw_16bit_code(machine, base_addr=0x100, force_fallback=False)
            assert cs_res["backend"] == "capstone_x86_16"
            assert cs_res["aes_trap_count"] == 1
            assert cs_res["vdi_trap_count"] == 1
            assert cs_res["int_21_count"] == 1


class TestGemCliAndHygiene:
    def test_cli_subcommands_end_to_end(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        # 1. inspect on Fontware 0x7e63 wrapping raw MEMORY$
        loader = _build_synthetic_memory_loader_code()
        fw_path = tmp_path / "fw.exe"
        fw_path.write_bytes(compress_7e63(loader))

        rc = gem_cli_main(["inspect", str(fw_path)])
        assert rc == 0
        ins_payload = json.loads(capsys.readouterr().out)
        assert ins_payload["container_kind"] == "bitstream_fontware_7e63"
        assert ins_payload["fontware_7e63"]["stage2_packed"] is True
        _assert_constitutional(ins_payload["constitutional_invariants"])

        # 2. unpack-7e63 (static-only mode)
        fw_out = tmp_path / "fw_out"
        rc = gem_cli_main(["unpack-7e63", str(fw_path), "--out", str(fw_out), "--static-only"])
        assert rc == 0
        up_payload = json.loads(capsys.readouterr().out)
        assert up_payload["lzw12"]["decoded_size"] == len(loader)
        assert (fw_out / "fw.exe").is_file()

        # 3. overlays
        ovl_path = tmp_path / "plink.app"
        ovl_path.write_bytes(_build_synthetic_plink86(plus=False))
        ovl_out = tmp_path / "ovl_cli_out"
        rc = gem_cli_main(["overlays", str(ovl_path), "--out", str(ovl_out)])
        assert rc == 0
        ovl_payload = json.loads(capsys.readouterr().out)
        assert ovl_payload["kind"] == "Plink86"
        assert ovl_payload["overlay_count"] == 2
        assert (ovl_out / "overlay-map.json").is_file()

        # 4. lift-traps on raw binary
        bin_path = tmp_path / "traps.bin"
        bin_path.write_bytes(bytes.fromhex("b9c800cdefb97304cdefb430cd21"))
        trap_out = tmp_path / "trap_out"
        rc = gem_cli_main(["lift-traps", str(bin_path), "--raw", "--out", str(trap_out)])
        assert rc == 0
        trap_payload = json.loads(capsys.readouterr().out)
        assert trap_payload["aes_trap_count"] == 1
        assert trap_payload["vdi_trap_count"] == 1
        assert trap_payload["int_21_count"] == 1
        assert (trap_out / "trap-sites.json").is_file()
        assert (trap_out / "disasm.trap.txt").is_file()

        # 5. abi query + diff
        rc = gem_cli_main(["abi", "--aes", "10", "--vdi", "11", "--subopcode", "4", "--dos", "0x30"])
        assert rc == 0
        abi_q = json.loads(capsys.readouterr().out)
        assert abi_q["aes"]["name"] == "appl_init"
        assert abi_q["vdi"]["names"] == ["v_circle"]
        assert abi_q["dos_int21"]["service"] == "get_dos_version"

        rc = gem_cli_main(["abi", "--diff"])
        assert rc == 0
        abi_d = json.loads(capsys.readouterr().out)
        assert abi_d["counts"]["ptk_1_1_aes"] == 66
        assert abi_d["counts"]["ptk_3_1_vdi_bindings"] == 139

    def test_top_level_ablation_cli_gem_wiring(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "ablation.cli", "gem", "--help"],
            capture_output=True,
            text=True,
            check=True,
        )
        for cmd_name in ("inspect", "unpack-7e63", "overlays", "lift-traps", "abi"):
            assert cmd_name in proc.stdout

        proc_abi = subprocess.run(
            [sys.executable, "-m", "ablation.cli", "gem", "abi", "--diff"],
            capture_output=True,
            text=True,
            check=True,
        )
        payload = json.loads(proc_abi.stdout)
        assert payload["counts"]["ptk_1_1_aes"] == 66
        assert payload["counts"]["ptk_1_1_vdi_bindings"] == 117
        assert payload["counts"]["ptk_3_1_aes"] == 75
        assert payload["counts"]["ptk_3_1_vdi_bindings"] == 139
        _assert_constitutional(payload["constitutional_invariants"])

    def test_inspect_gem_bytes_all_kinds(self) -> None:
        cv = _build_synthetic_codeview(b"NB00")
        rep = inspect_gem_bytes(cv, source="cv.app")
        assert rep["container_kind"] == "codeview_nb00"
        assert rep["overlay"]["signature"] == "NB00"

        pl = _build_synthetic_plink86(plus=True)
        rep2 = inspect_gem_bytes(pl, source="pub.app")
        assert rep2["container_kind"] == "plink86_plus_overlay"

    def test_source_hygiene_zero_em_dashes_and_hardcoded_paths(self) -> None:
        gem_dir = Path(__file__).resolve().parent.parent / "ablation" / "gem"
        py_files = sorted(gem_dir.glob("*.py"))
        assert len(py_files) >= 6
        forbidden_prefix_a = "/" + "home" + "/" + "cowboy"
        forbidden_prefix_b = "/" + "media" + "/" + "cowboy"
        for pf in py_files:
            text = pf.read_text(encoding="utf-8")
            assert "\u2014" not in text, f"U+2014 em dash found in {pf.name}"
            assert forbidden_prefix_a not in text, f"hardcoded home path in {pf.name}"
            assert forbidden_prefix_b not in text, f"hardcoded media path in {pf.name}"
        _assert_constitutional(CONSTITUTIONAL_INVARIANTS)
