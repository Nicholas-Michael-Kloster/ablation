"""CLI for pure-stdlib Digital Research CB-80 / CB-86 / CBASIC static binary analysis."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .bcd import CB80BcdError, scan_bcd_constants, scan_cb80_strings, scan_cbasic_v2_strings
from .formats import (
    CB80FormatError,
    disassemble_prologue,
    inspect_cb80_binary,
    parse_cbasic_int,
    parse_dri_rel,
)
from .signatures import classify_cb80_artifact


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2))


def _read(path_str: str) -> tuple[bytes, str]:
    p = Path(path_str)
    return p.read_bytes(), str(p)


def _cmd_info(args: argparse.Namespace) -> int:
    data, src = _read(args.input)
    _emit(inspect_cb80_binary(data, source=src))
    return 0


def _cmd_rel(args: argparse.Namespace) -> int:
    data, src = _read(args.input)
    _emit(parse_dri_rel(data, source=src).to_dict())
    return 0


def _cmd_int_info(args: argparse.Namespace) -> int:
    data, src = _read(args.input)
    _emit(parse_cbasic_int(data, source=src).to_dict())
    return 0


def _cmd_bcd_scan(args: argparse.Namespace) -> int:
    data, src = _read(args.input)
    hits = scan_bcd_constants(data, limit=args.limit)
    _emit({"source": src, "count": len(hits), "bcd_constants": hits})
    return 0


def _cmd_strings(args: argparse.Namespace) -> int:
    data, src = _read(args.input)
    _emit(
        {
            "source": src,
            "cb80_bit15_strings": scan_cb80_strings(data, limit=args.limit),
            "cbasic_v2_1byte_strings": scan_cbasic_v2_strings(data, limit=args.limit),
        }
    )
    return 0


def _cmd_signatures(args: argparse.Namespace) -> int:
    data, src = _read(args.input)
    _emit(classify_cb80_artifact(data, source=src).to_dict())
    return 0


def _cmd_disassemble(args: argparse.Namespace) -> int:
    data, src = _read(args.input)
    start = int(args.start, 0) if args.start else 0
    insns = disassemble_prologue(data[start:], arch=args.arch, max_insns=args.limit)
    _emit({"source": src, "arch": args.arch, "start": start, "instructions": insns})
    return 0


def _cmd_inventory(args: argparse.Namespace) -> int:
    target = Path(args.target)
    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    results: list[dict[str, Any]] = []
    for f in files:
        try:
            raw = f.read_bytes()
        except OSError:
            continue
        cls = classify_cb80_artifact(raw, source=str(f))
        if cls.verdict != "unknown" or args.include_other:
            results.append(
                {
                    "path": str(f),
                    "bytes": len(raw),
                    "verdict": cls.verdict,
                    "confidence": round(cls.confidence, 4),
                    "evidence": list(cls.evidence),
                }
            )
    _emit({"target": str(target), "scanned": len(files), "matched": len(results), "items": results})
    return 0


def register_cb80_subparser(sub: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = sub.add_parser(
        "cb80",
        help="Digital Research CB-80 / CB-86 / CBASIC .REL, .INT, .COM/.OVL, MZ .EXE/.OVR, BCD & GENGRAF analysis",
    )
    parser.add_argument(
        "arguments",
        nargs=argparse.REMAINDER,
        help="info, rel, int-info, bcd-scan, strings, signatures, disassemble, or inventory arguments",
    )
    parser.set_defaults(func=cmd_cb80)
    return parser


def cmd_cb80(args: argparse.Namespace) -> int:
    return main(args.arguments)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m ablation.cb80",
        description="Pure-stdlib Digital Research CB-80 / CB-86 / CBASIC static binary analyzer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="inspect CB-80/CB-86 binary metadata, symbols & BCD")
    p_info.add_argument("input")
    p_info.set_defaults(handler=_cmd_info)

    p_rel = sub.add_parser("rel", help="decode Microsoft/DRI bit-packed .REL object module")
    p_rel.add_argument("input")
    p_rel.set_defaults(handler=_cmd_rel)

    p_int = sub.add_parser("int-info", help="inspect CBASIC v2 .INT p-code container")
    p_int.add_argument("input")
    p_int.set_defaults(handler=_cmd_int_info)

    p_bcd = sub.add_parser("bcd-scan", help="scan binary for Figure 5-3 8-byte packed BCD reals")
    p_bcd.add_argument("input")
    p_bcd.add_argument("--limit", type=int, default=64)
    p_bcd.set_defaults(handler=_cmd_bcd_scan)

    p_str = sub.add_parser("strings", help="scan bit-15 (CB-80) and 1-byte (CBASIC v2) strings")
    p_str.add_argument("input")
    p_str.add_argument("--limit", type=int, default=64)
    p_str.set_defaults(handler=_cmd_strings)

    p_sig = sub.add_parser("signatures", help="classify CB-80/CB-86/CBASIC artifact with evidence")
    p_sig.add_argument("input")
    p_sig.set_defaults(handler=_cmd_signatures)

    p_dis = sub.add_parser("disassemble", help="disassemble 8080 or 8086 prologue instructions")
    p_dis.add_argument("input")
    p_dis.add_argument("--arch", default="8080", choices=["8080", "8086"])
    p_dis.add_argument("--start", default="0")
    p_dis.add_argument("--limit", type=int, default=32)
    p_dis.set_defaults(handler=_cmd_disassemble)

    p_inv = sub.add_parser("inventory", help="static census of a directory for CB-80/CBASIC artifacts")
    p_inv.add_argument("target")
    p_inv.add_argument("--include-other", action="store_true")
    p_inv.set_defaults(handler=_cmd_inventory)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (CB80FormatError, CB80BcdError, OSError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
