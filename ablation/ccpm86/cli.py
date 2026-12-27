"""CLI for Concurrent CP/M-86 1.0 static reverse engineering, KVM boot proofs, and formal verification."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from .cmd86 import parse_cmd86, read_cmd86
from .cpmfs import extract_cpm86_fs, parse_cpm86_fs
from .disasm import analyze_boot_track, analyze_ccpm_kernel_code, analyze_cmd86_binary
from .help_pfk import parse_data_pfk, parse_help_hlp, parse_sup_startup
from .imd import read_imd
from .kvm_boot import run_ccpm86_boot_proof
from .sysdat import parse_ccpm_sys


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2))


def _load_fs(path: str):
    p = Path(path)
    if p.suffix.lower() == ".imd":
        imd = read_imd(p)
        return parse_cpm86_fs(imd.raw_bytes, source=str(p)), imd
    return parse_cpm86_fs(p.read_bytes(), source=str(p)), None


def _cmd_imd_info(args: argparse.Namespace) -> int:
    imd = read_imd(args.path)
    _emit(imd.to_dict(include_tracks=args.tracks))
    return 0


def _cmd_fs_list(args: argparse.Namespace) -> int:
    fs, _ = _load_fs(args.path)
    _emit(fs.to_dict())
    return 0


def _cmd_fs_extract(args: argparse.Namespace) -> int:
    fs, _ = _load_fs(args.path)
    manifest = extract_cpm86_fs(fs, args.out, include_boot_track=not args.no_boot)
    _emit(manifest)
    return 0


def _cmd_cmd_info(args: argparse.Namespace) -> int:
    img = read_cmd86(args.path)
    payload = img.to_dict()
    if args.analyze:
        payload["analysis"] = analyze_cmd86_binary(img)
    _emit(payload)
    return 0


def _cmd_kernel_map(args: argparse.Namespace) -> int:
    p = Path(args.path)
    if p.suffix.lower() == ".imd":
        fs, _ = _load_fs(args.path)
        entry = fs.get_file("CCPM.SYS")
        if entry is None:
            raise FileNotFoundError(f"CCPM.SYS not found inside {p}")
        img = parse_cmd86(entry.data, source=f"{p}::CCPM.SYS")
    else:
        img = read_cmd86(p)
    kmap = parse_ccpm_sys(img, source=img.source)
    out = kmap.to_dict(include_unimplemented_syscalls=args.all_syscalls)
    if args.disasm_summary:
        out["disasm_summary"] = analyze_ccpm_kernel_code(img, kmap)
    _emit(out)
    return 0


def _cmd_corpus_audit(args: argparse.Namespace) -> int:
    fs1, imd1 = _load_fs(args.disk1)
    fs2, imd2 = _load_fs(args.disk2)
    ccpm_entry = fs1.get_file("CCPM.SYS")
    if ccpm_entry is None:
        raise FileNotFoundError("CCPM.SYS missing from disk 1")
    ccpm_img = parse_cmd86(ccpm_entry.data, source="DISK1::CCPM.SYS")
    kmap = parse_ccpm_sys(ccpm_img, source="DISK1::CCPM.SYS")
    kcode = analyze_ccpm_kernel_code(ccpm_img, kmap)
    boot = analyze_boot_track(fs1.boot_track)

    hlp_entry = fs1.get_file("HELP.HLP")
    pfk_entry = fs1.get_file("DATA.PFK")
    sups = {}
    for cid in range(4):
        se = fs1.get_file(f"${cid}$.SUP")
        if se is not None:
            sups[f"${cid}$.SUP"] = parse_sup_startup(se.data, console_id=cid)

    cmds: list[dict[str, Any]] = []
    syscall_matrix: dict[str, list[str]] = {}
    for entry in fs2.files:
        if entry.filename.upper().endswith(".CMD"):
            cimg = parse_cmd86(entry.data, source=f"DISK2::{entry.filename}")
            ana = analyze_cmd86_binary(cimg, name=entry.filename)
            cmds.append(ana)
            for sc in ana["resolved_syscalls"]:
                key = f"{sc['fn']:03d}:{sc['name']}"
                syscall_matrix.setdefault(key, []).append(entry.filename)

    payload = {
        "disk1_imd": imd1.to_dict() if imd1 else None,
        "disk2_imd": imd2.to_dict() if imd2 else None,
        "track0_identical": fs1.boot_track == fs2.boot_track,
        "boot_analysis": boot,
        "kernel_map": kmap.to_dict(include_unimplemented_syscalls=False),
        "kernel_disasm_summary": kcode,
        "help_hlp": parse_help_hlp(hlp_entry.data) if hlp_entry else None,
        "data_pfk": parse_data_pfk(pfk_entry.data) if pfk_entry else None,
        "sup_startups": sups,
        "cmd_count": len(cmds),
        "cmd_utilities": cmds,
        "syscall_usage_matrix": dict(sorted(syscall_matrix.items())),
    }
    _emit(payload)
    return 0


def _cmd_kvm_boot(args: argparse.Namespace) -> int:
    smoke = ("DIR", "B:STAT", "B:SHOW", "B:VCMODE") if args.smoke else ()
    vc_keys = (["ctrl", "kp_1"], ["ctrl", "kp_2"], ["ctrl", "kp_0"]) if args.smoke else ()
    report = run_ccpm86_boot_proof(
        args.disk1,
        disk_b_imd=args.disk_b,
        boot_wait_s=args.wait,
        smoke_commands=smoke,
        vc_switch_keys=vc_keys,
        capture_dir=args.capture_dir,
        allow_tcg_fallback=not args.kvm_only,
    )
    _emit(report)
    return 0 if report["ok"] else 1


def _cmd_verify_proofs(args: argparse.Namespace) -> int:
    from .formal_verify import run_all_formal_proofs

    report = run_all_formal_proofs(lockstep_ops=args.ops, seed=args.seed)
    _emit(report)
    return 0 if report["all_passed"] else 1


def register_ccpm86_subparser(parent_subparsers: argparse._SubParsersAction[Any]) -> None:
    p = parent_subparsers.add_parser(
        "ccpm86",
        help="Digital Research Concurrent CP/M-86 1.0 (.IMD, CP/M-86 FS, .CMD/CCPM.SYS, KVM boot, formal proofs)",
    )
    _add_subcommands(p)


def _add_subcommands(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="ccpm86_cmd", required=True)

    p_imd = sub.add_parser("imd-info", help="Inspect ImageDisk (.IMD) geometry and hashes")
    p_imd.add_argument("path")
    p_imd.add_argument("--tracks", action="store_true")
    p_imd.set_defaults(func=_cmd_imd_info)

    p_ls = sub.add_parser("fs-list", help="List CP/M-86 filesystem contents from .IMD or raw .img")
    p_ls.add_argument("path")
    p_ls.set_defaults(func=_cmd_fs_list)

    p_ex = sub.add_parser("fs-extract", help="Safely extract CP/M-86 files outside any git repository")
    p_ex.add_argument("path")
    p_ex.add_argument("--out", required=True)
    p_ex.add_argument("--no-boot", action="store_true")
    p_ex.set_defaults(func=_cmd_fs_extract)

    p_ci = sub.add_parser("cmd-info", help="Parse a 128-byte header CP/M-86 .CMD/.SYS file")
    p_ci.add_argument("path")
    p_ci.add_argument("--analyze", action="store_true", help="Include Capstone INT E0h call-graph analysis")
    p_ci.set_defaults(func=_cmd_cmd_info)

    p_km = sub.add_parser("kernel-map", help="Dissect CCPM.SYS SYSDAT, 6 modules, 256-slot INT E0h table, and 13 RSPs")
    p_km.add_argument("path", help="Path to CCPM.SYS or Disk 1 .IMD")
    p_km.add_argument("--all-syscalls", action="store_true")
    p_km.add_argument("--disasm-summary", action="store_true")
    p_km.set_defaults(func=_cmd_kernel_map)

    p_ca = sub.add_parser("corpus-audit", help="Full 2-disk static audit (Track 0, CCPM.SYS, 21 .CMD utilities, HELP/PFK)")
    p_ca.add_argument("disk1")
    p_ca.add_argument("disk2")
    p_ca.set_defaults(func=_cmd_corpus_audit)

    p_kvm = sub.add_parser("kvm-boot", help="Run ephemeral Intel VT-x / QEMU real-mode live boot proof")
    p_kvm.add_argument("disk1")
    p_kvm.add_argument("--disk-b", default=None)
    p_kvm.add_argument("--wait", type=float, default=3.5)
    p_kvm.add_argument("--smoke", action="store_true")
    p_kvm.add_argument("--capture-dir", default=None)
    p_kvm.add_argument("--kvm-only", action="store_true")
    p_kvm.set_defaults(func=_cmd_kvm_boot)

    p_vp = sub.add_parser("verify-proofs", help="Run all 8 SymPy/Z3 formal theorems and 1,000-op lockstep proof")
    p_vp.add_argument("--ops", type=int, default=1000)
    p_vp.add_argument("--seed", type=int, default=20261227)
    p_vp.set_defaults(func=_cmd_verify_proofs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ablation ccpm86", description="Concurrent CP/M-86 1.0 analysis & verification CLI")
    _add_subcommands(parser)
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
