"""CLI for pure-stdlib Digital Research CP/M-68K, CP/M-86, .PRL/.SPR, and .IMD analysis."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import zipfile

from .cpm68k import Cpm68kError, disassemble_cpm68k, is_cpm68k, parse_cpm68k
from .cpm86 import Cpm86CmdError, disassemble_cpm86_cmd, is_cpm86_cmd, parse_cpm86_cmd
from .imd import ImageDiskError, extract_all_cpm_files, is_imd, list_cpm_files, parse_imd
from .prl import CpmPrlError, is_cpm_prl, parse_cpm_prl


def _emit(payload: dict[str, object]) -> None:
    print(json.dumps(payload, indent=2))


def _read_spec(spec: str) -> tuple[bytes, str]:
    """Read raw file path or zip_path::member_path cleanly."""
    if "::" in spec:
        zpath, member = spec.split("::", 1)
        with zipfile.ZipFile(zpath) as zf:
            return zf.read(member), f"{zpath}::{member}"
    p = Path(spec)
    return p.read_bytes(), str(p)


def _cmd_68k_info(args: argparse.Namespace) -> int:
    data, label = _read_spec(args.input)
    img = parse_cpm68k(data, source=label)
    _emit(img.to_dict(include_symbols=args.symbols, include_relocs=args.relocs))
    return 0


def _cmd_68k_disasm(args: argparse.Namespace) -> int:
    data, label = _read_spec(args.input)
    img = parse_cpm68k(data, source=label)
    out = img.to_dict()
    out["disassembly"] = disassemble_cpm68k(img, limit=args.limit)
    _emit(out)
    return 0


def _cmd_cmd86_info(args: argparse.Namespace) -> int:
    data, label = _read_spec(args.input)
    img = parse_cpm86_cmd(data, source=label)
    _emit(img.to_dict())
    return 0


def _cmd_cmd86_disasm(args: argparse.Namespace) -> int:
    data, label = _read_spec(args.input)
    img = parse_cpm86_cmd(data, source=label)
    out = img.to_dict()
    out["disassembly"] = disassemble_cpm86_cmd(img, limit=args.limit)
    _emit(out)
    return 0


def _cmd_prl_info(args: argparse.Namespace) -> int:
    data, label = _read_spec(args.input)
    img = parse_cpm_prl(data, source=label)
    _emit(img.to_dict(include_offsets=args.offsets))
    return 0


def _cmd_imd_info(args: argparse.Namespace) -> int:
    data, label = _read_spec(args.input)
    img = parse_imd(data, source=label)
    _emit(img.to_dict())
    return 0


def _cmd_imd_ls(args: argparse.Namespace) -> int:
    data, label = _read_spec(args.input)
    img = parse_imd(data, source=label)
    files = list_cpm_files(img)
    out = img.to_dict()
    out["file_count"] = len(files)
    out["files"] = [f.to_dict() for f in files]
    _emit(out)
    return 0


def _cmd_imd_extract(args: argparse.Namespace) -> int:
    data, label = _read_spec(args.input)
    img = parse_imd(data, source=label)
    extracted = extract_all_cpm_files(img, Path(args.out_dir), overwrite=args.overwrite)
    _emit({"source": label, "out_dir": str(Path(args.out_dir).resolve()), "extracted_count": len(extracted), "files": extracted})
    return 0


def _classify_bytes(label: str, data: bytes) -> dict[str, object] | None:
    if is_cpm68k(data):
        return {"path": label, "kind": "cpm68k", **parse_cpm68k(data, label).to_dict()}
    if is_imd(data):
        im = parse_imd(data, label)
        return {"path": label, "kind": "imagedisk_imd", **im.to_dict()}
    if is_cpm_prl(data) and Path(label.split("::")[-1]).suffix.lower() in (".prl", ".spr", ".rsp"):
        return {"path": label, "kind": "cpm_prl_spr", **parse_cpm_prl(data, label).to_dict()}
    if is_cpm86_cmd(data) and Path(label.split("::")[-1]).suffix.lower() in (".cmd", ".286"):
        return {"path": label, "kind": "cpm86_cmd", **parse_cpm86_cmd(data, label).to_dict()}
    return None


def _cmd_inventory(args: argparse.Namespace) -> int:
    target = Path(args.path)
    items: list[dict[str, object]] = []
    errors: list[dict[str, str]] = []
    paths = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    for p in paths:
        try:
            if p.suffix.lower() == ".zip":
                with zipfile.ZipFile(p) as zf:
                    for info in zf.infolist():
                        if info.is_dir() or info.file_size > 16 * 1024 * 1024:
                            continue
                        row = _classify_bytes(f"{p}::{info.filename}", zf.read(info.filename))
                        if row:
                            items.append(row)
            elif p.stat().st_size <= 16 * 1024 * 1024:
                row = _classify_bytes(str(p), p.read_bytes())
                if row:
                    items.append(row)
        except (Cpm68kError, Cpm86CmdError, CpmPrlError, ImageDiskError, OSError, ValueError, zipfile.BadZipFile) as err:
            errors.append({"path": str(p), "error": str(err)})
    counts: dict[str, int] = {}
    for it in items:
        k = str(it["kind"])
        counts[k] = counts.get(k, 0) + 1
    _emit({"target": str(target), "item_count": len(items), "counts": counts, "error_count": len(errors), "items": items, "errors": errors})
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m ablation.cpm",
        description="Pure-stdlib Digital Research CP/M-68K, CP/M-86, .PRL/.SPR, and .IMD analysis",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("68k-info", help="inspect a CP/M-68K 0x601A/0x601B binary")
    p.add_argument("input")
    p.add_argument("--symbols", action="store_true")
    p.add_argument("--relocs", action="store_true")
    p.set_defaults(handler=_cmd_68k_info)

    p = sub.add_parser("68k-disasm", help="disassemble MC68000 TEXT and annotate TRAP #2/#3")
    p.add_argument("input")
    p.add_argument("--limit", type=int, default=200)
    p.set_defaults(handler=_cmd_68k_disasm)

    p = sub.add_parser("cmd86-info", help="inspect a CP/M-86 .CMD 128-byte segmented executable")
    p.add_argument("input")
    p.set_defaults(handler=_cmd_cmd86_info)

    p = sub.add_parser("cmd86-disasm", help="disassemble CP/M-86 .CMD CODE group and annotate INT 0xE0")
    p.add_argument("input")
    p.add_argument("--limit", type=int, default=200)
    p.set_defaults(handler=_cmd_cmd86_disasm)

    p = sub.add_parser("prl-info", help="inspect and verify a .PRL / .SPR / .RSP page-relocatable binary")
    p.add_argument("input")
    p.add_argument("--offsets", action="store_true")
    p.set_defaults(handler=_cmd_prl_info)

    p = sub.add_parser("imd-info", help="inspect a Dave Dunfield ImageDisk (.IMD) container")
    p.add_argument("input")
    p.set_defaults(handler=_cmd_imd_info)

    p = sub.add_parser("imd-ls", help="list CP/M 8-inch SSSD files inside an .IMD container")
    p.add_argument("input")
    p.set_defaults(handler=_cmd_imd_ls)

    p = sub.add_parser("imd-extract", help="safely extract CP/M files from an .IMD container")
    p.add_argument("input")
    p.add_argument("out_dir")
    p.add_argument("--overwrite", action="store_true")
    p.set_defaults(handler=_cmd_imd_extract)

    p = sub.add_parser("inventory", help="scan directory or ZIP for CP/M-68K, CP/M-86, .PRL/.SPR, and .IMD artifacts")
    p.add_argument("path")
    p.set_defaults(handler=_cmd_inventory)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (Cpm68kError, Cpm86CmdError, CpmPrlError, ImageDiskError, FileNotFoundError, FileExistsError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 2


def cmd_cpm(args: argparse.Namespace) -> int:
    return main(args.arguments)


def register_cpm_subparser(subparsers: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = subparsers.add_parser(
        "cpm",
        help="Digital Research CP/M-68K (.68K), CP/M-86 (.CMD), .PRL/.SPR, and ImageDisk (.IMD) analysis",
    )
    parser.add_argument(
        "arguments",
        nargs=argparse.REMAINDER,
        help="68k-info, 68k-disasm, cmd86-info, cmd86-disasm, prl-info, imd-info, imd-ls, imd-extract, or inventory arguments",
    )
    parser.set_defaults(func=cmd_cpm)
    return parser
