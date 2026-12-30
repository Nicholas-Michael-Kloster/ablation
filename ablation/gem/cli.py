"""CLI for the clean-room 16-bit Digital Research GEM Static RE & Unpacker toolkit.

Subcommands (wired under ``ablation gem``):
  - ``inspect``     : Static container, MZ/MEMORY$, Plink86/CodeView, VDI driver & trap census
  - ``unpack-7e63`` : Bitstream Fontware 0x7e63 12-bit LE LZW decoder + Stage-2 detector
  - ``overlays``    : Phoenix Plink86 / Plink86-Plus overlay splitter & CodeView NB0x extractor
  - ``lift-traps``  : 16-bit GEM INT EFh (AES/VDI) and DOS INT 21h trap lifter
  - ``abi``         : Official DRI PTK 1.1 (66 AES / 117 VDI) & GEM/3 PTK 3.1 (75 AES / 139 VDI) ABI
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any

from . import CONSTITUTIONAL_INVARIANTS
from .lzw_7e63 import (
    FontwareLzwError,
    inspect_7e63,
    is_7e63,
    unpack_fontware_file,
)
from .memory_unpack import (
    MemoryUnpackError,
    inspect_memory_packer,
    parse_mz_header,
    parse_vdi_driver_header,
    unpack_memory_bytes,
    unpack_memory_file,
)
from .overlays import (
    GemOverlayError,
    inspect_overlays,
    is_codeview_overlay,
    is_plink86,
    parse_codeview_overlay,
    parse_plink86,
    split_overlays,
)
from .trap_lifter import (
    GemTrapError,
    get_abi_report,
    lift_disasm_listing,
    lift_named_calls,
    lift_raw_16bit_code,
    resolve_aes,
    resolve_dos_int21,
    resolve_vdi,
)


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2))


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return round(-sum((v / n) * math.log2(v / n) for v in counts.values()), 4)


def inspect_gem_bytes(
    raw: bytes,
    *,
    source: str = "<bytes>",
    emulate: bool = False,
    force_mz: bool = False,
    max_insns: int = 50_000_000,
) -> dict[str, Any]:
    """Run unified clean-room static inspection across all supported 16-bit GEM formats."""
    sha = hashlib.sha256(raw).hexdigest()
    mz_meta = parse_mz_header(raw)
    vdi_driver = parse_vdi_driver_header(raw, mz_meta["hdr_bytes"]) if mz_meta else None

    lzw_info: dict[str, Any] | None = None
    mem_info: dict[str, Any] | None = None
    ovl_info: dict[str, Any] | None = None
    stage2_emu: dict[str, Any] | None = None

    if is_7e63(raw):
        container_kind = "bitstream_fontware_7e63"
        lzw_info = inspect_7e63(raw, source=source)
    else:
        mem_info = inspect_memory_packer(raw, source=source, force_mz=force_mz)
        if mem_info["is_memory_packed"]:
            container_kind = mem_info["packing_kind"]
        elif is_plink86(raw):
            ovl_info = parse_plink86(raw)
            container_kind = "plink86_plus_overlay" if (ovl_info and ovl_info["kind"] == "Plink86-Plus") else "plink86_overlay"
        elif is_codeview_overlay(raw):
            ovl_info = parse_codeview_overlay(raw)
            container_kind = f"codeview_{ovl_info['signature'].lower()}" if ovl_info else "codeview_overlay"
        elif vdi_driver is not None:
            container_kind = vdi_driver["driver_generation"]
        elif mz_meta is not None:
            container_kind = "dos_mz"
        else:
            container_kind = "raw_16bit"

        if emulate and mem_info["is_memory_packed"]:
            _dump, stage2_emu = unpack_memory_bytes(
                raw,
                source=source,
                force_mz=force_mz,
                max_insns=max_insns,
                allow_emulation=True,
            )

    return {
        "source": source,
        "size": len(raw),
        "sha256": sha,
        "entropy": _shannon_entropy(raw),
        "container_kind": container_kind,
        "mz": mz_meta,
        "vdi_driver": vdi_driver,
        "fontware_7e63": lzw_info,
        "memory_packer": mem_info,
        "overlay": ovl_info,
        "emulation": stage2_emu,
        "int_ef_opcode_count": raw.count(b"\xcd\xef"),
        "int_21_opcode_count": raw.count(b"\xcd\x21"),
        "constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS),
    }


def _cmd_inspect(args: argparse.Namespace) -> int:
    src = Path(args.input)
    raw = src.read_bytes()
    if args.emulate and args.out_dir:
        report = inspect_gem_bytes(
            raw,
            source=str(src),
            emulate=False,
            force_mz=args.force_mz,
            max_insns=args.max_insns,
        )
        if report["memory_packer"] and report["memory_packer"]["is_memory_packed"]:
            report["emulation"] = unpack_memory_file(
                src,
                Path(args.out_dir),
                force_mz=args.force_mz,
                max_insns=args.max_insns,
                allow_emulation=True,
            )
    else:
        report = inspect_gem_bytes(
            raw,
            source=str(src),
            emulate=args.emulate,
            force_mz=args.force_mz,
            max_insns=args.max_insns,
        )
    _emit(report)
    return 0


def _cmd_unpack_7e63(args: argparse.Namespace) -> int:
    src = Path(args.input)
    if args.out:
        report = unpack_fontware_file(
            src,
            Path(args.out),
            chain_stage2=not args.no_stage2,
            allow_emulation=not args.static_only,
            max_insns=args.max_insns,
        )
    else:
        report = inspect_7e63(src.read_bytes(), source=str(src), decode=True)
    report["constitutional_invariants"] = dict(CONSTITUTIONAL_INVARIANTS)
    _emit(report)
    return 0


def _cmd_overlays(args: argparse.Namespace) -> int:
    src = Path(args.input)
    if args.out:
        report = split_overlays(src, Path(args.out))
    else:
        report = inspect_overlays(src.read_bytes(), source=str(src))
    report["constitutional_invariants"] = dict(CONSTITUTIONAL_INVARIANTS)
    _emit(report)
    return 0


def _looks_like_text_listing(raw: bytes) -> bool:
    if not raw or b"\x00" in raw[:512]:
        return False
    try:
        sample = raw[:4096].decode("ascii")
    except UnicodeDecodeError:
        return False
    for ln in sample.splitlines()[:25]:
        s = ln.strip()
        if not s:
            continue
        if len(s) >= 6 and all(c in "0123456789abcdefABCDEF" for c in s[:4]):
            return True
    return False


def _cmd_lift_traps(args: argparse.Namespace) -> int:
    src = Path(args.input)
    raw = src.read_bytes()
    base_addr = int(args.base, 0)
    use_listing = bool(args.listing) or (not args.raw and _looks_like_text_listing(raw))

    if use_listing:
        listing_text = raw.decode("utf-8", "replace")
        lifted = lift_disasm_listing(listing_text, back_window=args.back)
    else:
        code = raw
        if not args.raw:
            mz = parse_mz_header(raw)
            if mz is not None:
                code = raw[mz["hdr_bytes"] : mz["img_end"]]
        lifted = lift_raw_16bit_code(code, base_addr=base_addr, back_window=args.back)
        listing_text = lifted["annotated_listing"]

    named_result: dict[str, Any] | None = None
    if args.edges and args.image:
        if args.aes_stub is None or args.vdi_stub is None or args.vdipb is None:
            raise GemTrapError(
                "--edges and --image require --aes-stub, --vdi-stub, and --vdipb"
            )
        edges = json.loads(Path(args.edges).read_text(encoding="utf-8"))
        named_result = lift_named_calls(
            Path(args.image).read_bytes(),
            listing_text,
            edges,
            dgroup_delta=int(args.dgroup_delta, 0),
            aes_stub=int(args.aes_stub, 0),
            vdi_stub=int(args.vdi_stub, 0),
            vdipb=int(args.vdipb, 0),
        )

    if args.out:
        outdir = Path(args.out)
        outdir.mkdir(parents=True, exist_ok=True)
        (outdir / "disasm.trap.txt").write_text(
            lifted["annotated_listing"], encoding="utf-8"
        )
        (outdir / "trap-sites.json").write_text(
            json.dumps(lifted["sites"], indent=2), encoding="utf-8"
        )
        if named_result is not None:
            (outdir / "named-calls.json").write_text(
                json.dumps(named_result["calls"], indent=2), encoding="utf-8"
            )

    payload: dict[str, Any] = {
        "source": str(src),
        "mode": "listing" if use_listing else "binary",
        "backend": lifted["backend"],
        "instruction_count": lifted["instruction_count"],
        "int_ef_count": lifted["int_ef_count"],
        "aes_trap_count": lifted["aes_trap_count"],
        "vdi_trap_count": lifted["vdi_trap_count"],
        "int_ef_other_count": lifted["int_ef_other_count"],
        "int_21_count": lifted["int_21_count"],
        "dos_services": lifted["dos_services"],
        "sites": lifted["sites"],
        "named_calls": named_result,
        "constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS),
    }
    _emit(payload)
    return 0


def _cmd_abi(args: argparse.Namespace) -> int:
    if args.aes is not None or args.vdi is not None or args.dos is not None:
        query_out: dict[str, Any] = {
            "version": args.version,
            "constitutional_invariants": dict(CONSTITUTIONAL_INVARIANTS),
        }
        if args.aes is not None:
            op = int(args.aes, 0)
            query_out["aes"] = {
                "opcode": op,
                "name": resolve_aes(op, version=args.version),
            }
        if args.vdi is not None:
            op = int(args.vdi, 0)
            sub = int(args.subopcode, 0) if args.subopcode is not None else None
            query_out["vdi"] = {
                "opcode": op,
                "subopcode": sub,
                "names": resolve_vdi(op, subopcode=sub, version=args.version),
            }
        if args.dos is not None:
            ah = int(args.dos, 0)
            query_out["dos_int21"] = {
                "ah": hex(ah),
                "service": resolve_dos_int21(ah),
            }
        _emit(query_out)
        return 0

    report = get_abi_report(version=args.version, include_diff=True)
    if args.diff:
        report = {
            "counts": report["counts"],
            "abi_diff": report["abi_diff"],
        }
    report["constitutional_invariants"] = dict(CONSTITUTIONAL_INVARIANTS)
    _emit(report)
    return 0


def _add_subcommands(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="gem_cmd", required=True)

    p_ins = sub.add_parser(
        "inspect",
        help="Static inspector for 16-bit GEM binaries (0x7e63, MEMORY$, Plink86, CodeView, VDI drivers)",
    )
    p_ins.add_argument("input", help="Path to 16-bit GEM .EXE/.APP/.ACC/.SYS/.BIN file")
    p_ins.add_argument(
        "--emulate",
        action="store_true",
        help="Attempt optional Unicorn 16-bit real-mode Stage-2 MEMORY$ unpack (never native)",
    )
    p_ins.add_argument("--out-dir", default=None, help="Optional output directory when --emulate is set")
    p_ins.add_argument("--force-mz", action="store_true", help="Require DOS MZ header parsing")
    p_ins.add_argument("--max-insns", type=int, default=50_000_000, help="Unicorn instruction cap")
    p_ins.set_defaults(func=_cmd_inspect)

    p_lzw = sub.add_parser(
        "unpack-7e63",
        help="Decode Bitstream Fontware 0x7e63 12-bit LE LZW compressed executables",
    )
    p_lzw.add_argument("input", help="Path to 0x7e63 compressed file")
    p_lzw.add_argument("--out", default=None, help="Optional output directory for unpacked artifacts")
    p_lzw.add_argument("--no-stage2", action="store_true", help="Skip Stage-2 MEMORY$ chaining")
    p_lzw.add_argument("--static-only", action="store_true", help="Inspect Stage-2 statically without Unicorn")
    p_lzw.add_argument("--max-insns", type=int, default=50_000_000, help="Unicorn instruction cap")
    p_lzw.set_defaults(func=_cmd_unpack_7e63)

    p_ovl = sub.add_parser(
        "overlays",
        help="Inspect or split Phoenix Plink86 / Plink86-Plus and CodeView NB0x overlays",
    )
    p_ovl.add_argument("input", help="Path to MZ executable with Plink86 or CodeView overlay")
    p_ovl.add_argument("--out", default=None, help="Optional output directory for split overlay files")
    p_ovl.set_defaults(func=_cmd_overlays)

    p_trap = sub.add_parser(
        "lift-traps",
        help="Lift 16-bit GEM INT EFh (AES/VDI) and DOS INT 21h traps from disassembly or binary",
    )
    p_trap.add_argument("input", help="Path to disassembly listing or 16-bit binary/MZ executable")
    p_trap.add_argument("--listing", action="store_true", help="Force text disassembly listing mode")
    p_trap.add_argument("--raw", action="store_true", help="Treat binary as raw 16-bit code without MZ strip")
    p_trap.add_argument("--base", default="0", help="Base address for raw 16-bit disassembly (default: 0)")
    p_trap.add_argument("--back", type=int, default=40, help="Back-slice instruction window (default: 40)")
    p_trap.add_argument("--out", default=None, help="Optional output directory for disasm.trap.txt and trap-sites.json")
    p_trap.add_argument("--edges", default=None, help="Optional edges.json for named AES/VDI call lifting")
    p_trap.add_argument("--image", default=None, help="Optional unpacked image binary for named AESPB lookup")
    p_trap.add_argument("--dgroup-delta", default="0", help="DGROUP delta offset into image (hex/int)")
    p_trap.add_argument("--aes-stub", default=None, help="AES trap stub offset (hex/int)")
    p_trap.add_argument("--vdi-stub", default=None, help="VDI trap stub offset (hex/int)")
    p_trap.add_argument("--vdipb", default=None, help="VDIPB offset in data segment (hex/int)")
    p_trap.set_defaults(func=_cmd_lift_traps)

    p_abi = sub.add_parser(
        "abi",
        help="Query official DRI PTK 1.1 (66 AES / 117 VDI) & GEM/3 PTK 3.1 (75 AES / 139 VDI) ABI tables",
    )
    p_abi.add_argument(
        "--version",
        choices=["all", "ptk11", "ptk31", "combined"],
        default="all",
        help="ABI version table (default: all)",
    )
    p_abi.add_argument("--aes", default=None, help="Resolve a specific AES opcode (int/hex)")
    p_abi.add_argument("--vdi", default=None, help="Resolve a specific VDI opcode (int/hex)")
    p_abi.add_argument("--subopcode", default=None, help="Optional VDI contrl[5] subopcode (int/hex)")
    p_abi.add_argument("--dos", default=None, help="Resolve a specific DOS INT 21h AH service (int/hex)")
    p_abi.add_argument("--diff", action="store_true", help="Show concise 1985 vs 1989 ABI diff only")
    p_abi.set_defaults(func=_cmd_abi)


def register_gem_subparser(parent_subparsers: argparse._SubParsersAction[Any]) -> argparse.ArgumentParser:
    """Register ``ablation gem`` under the top-level ``ablation`` CLI parser."""
    parser = parent_subparsers.add_parser(
        "gem",
        help="Digital Research 16-bit GEM Static RE & Unpacker (0x7e63 LZW, MEMORY$, Plink86/CodeView, INT EFh ABI)",
    )
    _add_subcommands(parser)
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ablation gem",
        description="Clean-room 16-bit Digital Research GEM Static RE & Unpacker toolkit",
    )
    _add_subcommands(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (
        FontwareLzwError,
        MemoryUnpackError,
        GemOverlayError,
        GemTrapError,
        FileNotFoundError,
        OSError,
        ValueError,
    ) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
