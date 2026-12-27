"""Unit and compiler round-trip tests for ablation.cb80 static binary analyzer."""
from __future__ import annotations

from decimal import Decimal
import json
import pathlib
import sys
import tempfile
import unittest

from ablation.cb80 import (
    CB80FormatError,
    classify_cb80_artifact,
    decode_cb80_bcd,
    encode_cb80_bcd,
    inspect_cb80_binary,
    parse_cbasic_int,
    parse_dri_rel,
    scan_bcd_constants,
    scan_cb80_strings,
)
from ablation.cb80.cli import main as cb80_cli_main


def _import_zoe_cb80_codegen():
    zfo_root = pathlib.Path("/home/cowboy/zoe-frontier-os")
    if zfo_root.is_dir() and str(zfo_root) not in sys.path:
        sys.path.insert(0, str(zfo_root))
    from zoe_frontier_os.studio.cb80_codegen import (
        emit_cb86_exe,
        emit_cbasic_int,
        emit_dri_rel,
        link_lk80,
    )
    from zoe_frontier_os.studio.cb80_compiler import CB80Compiler, CB80_SAMPLES

    return CB80Compiler, CB80_SAMPLES, emit_dri_rel, link_lk80, emit_cb86_exe, emit_cbasic_int


class TestAblationCB80Static(unittest.TestCase):
    def test_fig53_bcd_codec_and_scanner(self) -> None:
        raw = encode_cb80_bcd("12.345")
        self.assertEqual(raw.hex().upper(), "4200000000503412")
        self.assertEqual(decode_cb80_bcd(raw, strict_normalized=True), Decimal("12.345"))

        neg = encode_cb80_bcd("-98.75")
        self.assertTrue(bool(neg[0] & 0x80))
        self.assertEqual(decode_cb80_bcd(neg, strict_normalized=True), Decimal("-98.75"))

        blob = b"\x90\x90" + raw + b"\x00\x00" + neg + b"PLAIN_ASCII_TEXT"
        hits = scan_bcd_constants(blob)
        decimals = [h["decimal"] for h in hits]
        self.assertIn("12.345", decimals)
        self.assertIn("-98.75", decimals)

    def test_negative_rejection_of_foreign_containers(self) -> None:
        for foreign in (
            b"\x7fELF" + b"\x00" * 64,
            b"\xcf\xfa\xed\xfe" + b"\x00" * 64,
            b"PK\x03\x04" + b"\x00" * 64,
            b"%PDF-1.7\n" + b"0" * 64,
        ):
            cls = classify_cb80_artifact(foreign)
            self.assertEqual(cls.verdict, "unknown")
            with self.assertRaises(CB80FormatError):
                inspect_cb80_binary(foreign)

        # Reject PE32 MZ wrapper
        pe_buf = bytearray(128)
        pe_buf[0:2] = b"MZ"
        pe_buf[0x3C:0x40] = (0x40).to_bytes(4, "little")
        pe_buf[0x40:0x44] = b"PE\x00\x00"
        self.assertEqual(classify_cb80_artifact(bytes(pe_buf)).verdict, "unknown")

    def test_compiler_to_ablation_full_roundtrip(self) -> None:
        CB80Compiler, CB80_SAMPLES, emit_dri_rel, link_lk80, emit_cb86_exe, emit_cbasic_int = _import_zoe_cb80_codegen()
        comp = CB80Compiler()
        root_mod = comp.compile(CB80_SAMPLES["kvm_8086_bcd_probe"]["code"], name="PROBE")
        ov_mod = comp.compile('PRINT "OV_STAGE"\nEND\n', name="OV1")

        # 1. .REL bitstream round-trip
        rel_art = emit_dri_rel(root_mod)
        rel_parsed = parse_dri_rel(rel_art.data, source=rel_art.filename)
        self.assertEqual(rel_parsed.program_name, "PROBE")
        self.assertIn("CB80", rel_parsed.libraries)
        self.assertIn("12.345", [b["decimal"] for b in rel_parsed.bcd_constants])
        self.assertEqual(classify_cb80_artifact(rel_art.data).verdict, "dri_rel_object")

        # 2. LK-80 .COM (+GENGRAF) + .OVL round-trip
        lk_arts = link_lk80(root_mod, [ov_mod], gengraf=True)
        com_cls = classify_cb80_artifact(lk_arts["PROBE.COM"].data, source="PROBE.COM")
        self.assertEqual(com_cls.verdict, "cb80_gengraf_gsx")
        self.assertGreaterEqual(com_cls.confidence, 0.85)
        self.assertIn("?GETS", com_cls.details["known_rt_matches"])
        self.assertIn("12.345", [b["decimal"] for b in com_cls.details["bcd_constants"]])

        ovl_cls = classify_cb80_artifact(lk_arts["OV1.OVL"].data, source="OV1.OVL")
        self.assertEqual(ovl_cls.verdict, "cb80_com_or_ovl")

        # 3. CB-86 Intel Small-Model MZ .EXE + .OVR round-trip
        exe_arts = emit_cb86_exe(root_mod, [ov_mod])
        exe_cls = classify_cb80_artifact(exe_arts["PROBE.EXE"].data, source="PROBE.EXE")
        self.assertEqual(exe_cls.verdict, "cb86_exe_or_ovr")
        self.assertTrue(exe_cls.details["mz_small_model"]["small_model_valid"])
        self.assertIn("12.345", [b["decimal"] for b in exe_cls.details["bcd_constants"]])
        self.assertEqual(classify_cb80_artifact(exe_arts["OV1.OVR"].data).verdict, "cb86_exe_or_ovr")

        # 4. CBASIC v2 .INT container round-trip
        int_art = emit_cbasic_int(root_mod, line_debug=True)
        int_parsed = parse_cbasic_int(int_art.data, source=int_art.filename)
        self.assertTrue(int_parsed.line_debug_e)
        self.assertIn("12.345", [b["decimal"] for b in int_parsed.bcd_constants])
        self.assertEqual(classify_cb80_artifact(int_art.data).verdict, "cbasic_v2_int")

        # 5. CLI subcommands end-to-end
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = pathlib.Path(tmpdir)
            for name, art in (
                ("PROBE.REL", rel_art),
                ("PROBE.COM", lk_arts["PROBE.COM"]),
                ("PROBE.EXE", exe_arts["PROBE.EXE"]),
                ("PROBE.INT", int_art),
            ):
                (tmp / name).write_bytes(art.data)

            self.assertEqual(cb80_cli_main(["rel", str(tmp / "PROBE.REL")]), 0)
            self.assertEqual(cb80_cli_main(["int-info", str(tmp / "PROBE.INT")]), 0)
            self.assertEqual(cb80_cli_main(["signatures", str(tmp / "PROBE.COM")]), 0)
            self.assertEqual(cb80_cli_main(["signatures", str(tmp / "PROBE.EXE")]), 0)
            self.assertEqual(cb80_cli_main(["inventory", str(tmp)]), 0)


if __name__ == "__main__":
    unittest.main()
