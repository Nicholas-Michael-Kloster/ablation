"""Static MEMORY$ header inspector and optional Unicorn 16-bit real-mode unpacker.

Inspects DOS MZ and raw COM-style self-extracting Digital Research GEM .APP/.EXE
load modules (e.g. GEM/3 DESKTOP.APP, GEMSETUP.EXE, GEM.EXE, Bitstream BITS.EXE).

Safety policy:
  - Static inspection runs strictly with Python stdlib (zero external deps).
  - Optional Stage-2 unpacking uses Unicorn in 16-bit real mode (UC_ARCH_X86,
    UC_MODE_16), services only the bounded DOS INT 21h calls needed by the
    loader, and stops immediately at the first patched far jump (0xEA) into
    the decompressed payload.
  - If ``unicorn`` is not installed, unpacking degrades gracefully to static
    inspection metadata.
  - NEVER executes target binaries natively on the host CPU.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import time
from pathlib import Path
from typing import Any

MEMORY_STUB = b"\x9c\x55\x56\x8c\xcd\x83\xc5\x10"
MEMORY_MARKER = b"MEMORY$"
PSP_SEG = 0x1000
IMG_SEG = PSP_SEG + 0x10
RAM_SIZE = 0x200000  # 2 MiB emulated real-mode address space
EXECUTION_POLICY = "static_or_unicorn_16bit_emulation_only_never_native"

_CONSTITUTIONAL_INVARIANTS: dict[str, Any] = {
    "axiom": "measurement != evidence != belief update != action",
    "advisory_only": True,
    "clinical_action_authorized": False,
    "cure_claim": False,
    "wet_lab_validation_required": True,
    "sentience_claimed": False,
    "zoe_clone_claimed": False,
    "l5_agi_qualified": False,
    "external_actions": 0,
}


class MemoryUnpackError(ValueError):
    """Raised when a MEMORY$-packed or MZ image fails safety or format validation."""


def _load_unicorn() -> tuple[Any, Any] | None:
    """Lazily import Unicorn and x86 constants; return None when unavailable."""
    try:
        import unicorn  # type: ignore[import-not-found]
        from unicorn import x86_const  # type: ignore[import-not-found]
    except ImportError:
        return None
    return unicorn, x86_const


def unicorn_available() -> bool:
    """Return True if the optional Unicorn emulation backend is installed."""
    return _load_unicorn() is not None


def parse_mz_header(raw: bytes) -> dict[str, Any] | None:
    """Parse a 16-bit DOS MZ header; return None if *raw* is not an MZ image."""
    if len(raw) < 0x40 or raw[:2] not in (b"MZ", b"ZM"):
        return None
    (
        cblp,
        cp,
        crlc,
        cparhdr,
        minalloc,
        maxalloc,
        ss,
        sp,
        csum,
        ip,
        cs_reg,
        lfarlc,
        ovno,
    ) = struct.unpack_from("<13H", raw, 2)
    hdr_bytes = cparhdr * 16
    filesize = cp * 512 - (512 - cblp if cblp else 0)
    if cp == 0:
        filesize = len(raw)
    img_end = min(len(raw), max(hdr_bytes, filesize))
    overlay_bytes = max(0, len(raw) - filesize) if filesize <= len(raw) else 0
    return {
        "signature": raw[:2].decode("ascii", "replace"),
        "cblp": cblp,
        "cp": cp,
        "relocs": crlc,
        "cparhdr": cparhdr,
        "hdr_bytes": hdr_bytes,
        "minalloc": minalloc,
        "maxalloc": maxalloc,
        "ss": ss,
        "sp": sp,
        "checksum": csum,
        "ip": ip,
        "cs": cs_reg,
        "lfarlc": lfarlc,
        "ovno": ovno,
        "declared_filesize": filesize,
        "mz_img_bytes": max(0, img_end - hdr_bytes),
        "img_end": img_end,
        "overlay_bytes": overlay_bytes,
    }


def parse_vdi_driver_header(raw: bytes, mz_hdr: int) -> dict[str, Any] | None:
    """Classify classic DRI GEM VDI screen, printer, and metafile driver prologues."""
    if mz_hdr < 0 or mz_hdr + 16 > len(raw):
        return None
    code = raw[mz_hdr:]
    # GEM 3.1 VDI printer driver header: eb <disp8> "zyxg" 00 <title>
    if len(code) >= 80 and code[0] == 0xEB and code[2:6] == b"zyxg":
        disp = code[1]
        entry_off = 2 + disp
        title = code[7 : 7 + disp].split(b"\x00", 1)[0].decode("ascii", "replace").strip()
        return {
            "driver_generation": "GEM_3.1_printer_zyxg",
            "jump_disp": hex(disp),
            "entry_offset": hex(entry_off),
            "driver_title": title,
        }
    # GEM 1.1 & 3.1 VDI screen driver prologue: 56 9c 5e 9c fa 0b c0 75
    if code[:8] == b"\x56\x9c\x5e\x9c\xfa\x0b\xc0\x75":
        m = re.search(rb"GEMVDI[^\x00]{0,60}", raw)
        title = m.group().decode("ascii", "replace").strip() if m else ""
        return {
            "driver_generation": "GEM_screen_driver_569c",
            "prologue_hex": code[:8].hex(),
            "driver_title": title,
        }
    # GEM 1.1 printer/plotter & GEM 1.1/3.1 metafile driver prologue: 9c fa 0b c0 75 03
    if code[:6] == b"\x9c\xfa\x0b\xc0\x75\x03":
        m = re.search(rb"GEMVDI[^\x00]{0,60}", raw)
        title = m.group().decode("ascii", "replace").strip() if m else ""
        return {
            "driver_generation": "GEM_legacy_output_9cfa",
            "prologue_hex": code[:6].hex(),
            "driver_title": title,
        }
    return None


def _find_all_offsets(buf: bytes, needle: bytes, limit: int = 16) -> list[int]:
    offsets: list[int] = []
    start = 0
    while len(offsets) < limit:
        pos = buf.find(needle, start)
        if pos == -1:
            break
        offsets.append(pos)
        start = pos + 1
    return offsets


def inspect_memory_packer(
    raw: bytes,
    *,
    source: str = "<bytes>",
    entry_ip: int | None = None,
    force_mz: bool = False,
) -> dict[str, Any]:
    """Statically inspect a raw COM-style or MZ-wrapped DRI MEMORY$ binary."""
    if not raw:
        raise MemoryUnpackError(f"{source}: empty input buffer")

    mz_meta = parse_mz_header(raw)
    if force_mz and mz_meta is None:
        raise MemoryUnpackError(f"{source}: --force-mz requested but MZ header is missing")

    is_mz = mz_meta is not None
    marker_offsets = _find_all_offsets(raw, MEMORY_MARKER)
    stub_offsets = _find_all_offsets(raw, MEMORY_STUB)

    packing_kind = "raw_other"
    is_memory_packed = False
    stub_offset: int | None = None

    if is_mz and mz_meta is not None:
        hdr = mz_meta["hdr_bytes"]
        cs_reg = mz_meta["cs"]
        ip = mz_meta["ip"]
        crlc = mz_meta["relocs"]
        ss = mz_meta["ss"]
        sp = mz_meta["sp"]

        init_cs = (IMG_SEG + cs_reg) & 0xFFFF
        init_ip = ip if entry_ip is None else entry_ip
        init_ss = (IMG_SEG + ss) & 0xFFFF if (ss or sp) else 0x9000
        init_sp = sp if (ss or sp) else 0xFFFE

        if (
            crlc == 0
            and cs_reg == 0xFFF0
            and ip == 0x0100
            and hdr + len(MEMORY_STUB) <= len(raw)
            and raw[hdr : hdr + len(MEMORY_STUB)] == MEMORY_STUB
        ):
            packing_kind = "mz_fff0_memory_stub"
            is_memory_packed = True
            stub_offset = hdr
        elif marker_offsets:
            packing_kind = "mz_memory_marker"
            is_memory_packed = True
            stub_offset = stub_offsets[0] if stub_offsets else None
        else:
            packing_kind = "unpacked_mz"
        stub_hex = raw[hdr : hdr + 16].hex() if hdr < len(raw) else ""
    else:
        init_cs = PSP_SEG
        init_ip = 0x0100 if entry_ip is None else entry_ip
        init_ss = 0x9000
        init_sp = 0xFFFE
        if len(raw) >= len(MEMORY_STUB) and raw[: len(MEMORY_STUB)] == MEMORY_STUB:
            packing_kind = "raw_memory_stub"
            is_memory_packed = True
            stub_offset = 0
        elif marker_offsets:
            packing_kind = "raw_memory_marker"
            is_memory_packed = True
            stub_offset = stub_offsets[0] if stub_offsets else None
        stub_hex = raw[:16].hex()

    return {
        "source": source,
        "input_size": len(raw),
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "mode": "mz" if is_mz else "raw",
        "is_mz": is_mz,
        "mz": mz_meta,
        "is_memory_packed": is_memory_packed,
        "packing_kind": packing_kind,
        "stub_offset": stub_offset,
        "stub_hex": stub_hex,
        "stub_offsets": stub_offsets,
        "memory_marker_found": bool(marker_offsets),
        "memory_marker_offsets": marker_offsets,
        "init_cs": init_cs,
        "init_ip": init_ip,
        "init_ss": init_ss,
        "init_sp": init_sp,
        "unicorn_available": unicorn_available(),
        "execution_policy": EXECUTION_POLICY,
        "constitutional_invariants": dict(_CONSTITUTIONAL_INVARIANTS),
    }


def unpack_memory_bytes(
    raw: bytes,
    *,
    source: str = "<bytes>",
    entry_ip: int | None = None,
    force_mz: bool = False,
    max_dump: int = 0x80000,
    max_insns: int = 50_000_000,
    allow_emulation: bool = True,
) -> tuple[bytes | None, dict[str, Any]]:
    """Inspect and optionally unpack a MEMORY$-packed image using Unicorn 16-bit real mode.

    When ``unicorn`` is unavailable or ``allow_emulation=False``, degrades cleanly
    to static inspection without raising an ImportError and NEVER executes host code.
    """
    static_info = inspect_memory_packer(
        raw, source=source, entry_ip=entry_ip, force_mz=force_mz
    )
    is_mz = static_info["is_mz"]
    mz_meta = static_info["mz"]
    init_cs = static_info["init_cs"]
    init_ip = static_info["init_ip"]
    init_ss = static_info["init_ss"]
    init_sp = static_info["init_sp"]

    base_report: dict[str, Any] = {
        "input": source,
        "input_sha256": static_info["input_sha256"],
        "input_size": len(raw),
        "mode": static_info["mode"],
        "mz": mz_meta,
        "init_cs": init_cs,
        "init_ip": init_ip,
        "packing_kind": static_info["packing_kind"],
        "is_memory_packed": static_info["is_memory_packed"],
        "memory_marker_found": static_info["memory_marker_found"],
        "memory_marker_offsets": static_info["memory_marker_offsets"],
        "execution_policy": EXECUTION_POLICY,
        "static_inspection": static_info,
        "final_far_jmp": {"hit": False, "addr": None},
        "emulation_performed": False,
        "degraded_to_static": False,
        "degrade_reason": None,
        "emu_seconds": 0.0,
        "log": {"int21": [], "prints": []},
        "constitutional_invariants": dict(_CONSTITUTIONAL_INVARIANTS),
    }

    if not allow_emulation:
        base_report["degraded_to_static"] = True
        base_report["degrade_reason"] = "emulation_disabled"
        return None, base_report

    loaded = _load_unicorn()
    if loaded is None:
        base_report["degraded_to_static"] = True
        base_report["degrade_reason"] = "unicorn_not_installed"
        return None, base_report

    unicorn_mod, x86_const = loaded

    if is_mz and mz_meta is not None:
        hdr = mz_meta["hdr_bytes"]
        img_end = mz_meta["img_end"]
        data = raw[hdr:img_end]
    else:
        data = raw

    max_image_bytes = RAM_SIZE - IMG_SEG * 16
    if len(data) > max_image_bytes:
        raise MemoryUnpackError(
            f"{source}: image payload {len(data)} bytes exceeds 16-bit emulator RAM window {max_image_bytes}"
        )

    uc = unicorn_mod.Uc(unicorn_mod.UC_ARCH_X86, unicorn_mod.UC_MODE_16)
    uc.mem_map(0, RAM_SIZE)
    uc.mem_write(PSP_SEG * 16, b"\xcd\x20" + bytes(0xFE))  # PSP with INT 20h at offset 0
    uc.mem_write(PSP_SEG * 16 + 2, struct.pack("<H", 0x9FFF))  # DOS top-of-memory paragraph
    uc.mem_write(IMG_SEG * 16, data)
    uc.reg_write(x86_const.UC_X86_REG_CS, init_cs)
    uc.reg_write(x86_const.UC_X86_REG_IP, init_ip)
    uc.reg_write(x86_const.UC_X86_REG_DS, PSP_SEG)
    uc.reg_write(x86_const.UC_X86_REG_ES, PSP_SEG)
    uc.reg_write(x86_const.UC_X86_REG_SS, init_ss)
    uc.reg_write(x86_const.UC_X86_REG_SP, init_sp)

    log: dict[str, list[Any]] = {"int21": [], "prints": []}
    final_jmp: dict[str, Any] = {"hit": False, "addr": None}
    next_alloc_para = 0x8000

    def on_intr(uc_: Any, intno: int, _ud: Any) -> None:
        nonlocal next_alloc_para
        if intno != 0x21:
            return
        ax = uc_.reg_read(x86_const.UC_X86_REG_AX)
        ah = ax >> 8
        al = ax & 0xFF
        dx = uc_.reg_read(x86_const.UC_X86_REG_DX)
        ds = uc_.reg_read(x86_const.UC_X86_REG_DS)
        entry: dict[str, Any] = {"ah": ah, "al": al, "dx": dx, "ds": ds}
        if ah == 0x09:
            buf = bytearray()
            addr = ds * 16 + dx
            for i in range(512):
                if addr + i >= RAM_SIZE:
                    break
                b = uc_.mem_read(addr + i, 1)[0]
                if b == 0x24:
                    break
                buf.append(b)
            entry["text"] = buf.decode("ascii", "replace")
            log["prints"].append(entry["text"])
        elif ah == 0x30:
            uc_.reg_write(x86_const.UC_X86_REG_AX, 0x1E03)  # DOS 3.30
            uc_.reg_write(x86_const.UC_X86_REG_BX, 0x0000)
            uc_.reg_write(x86_const.UC_X86_REG_CX, 0x0000)
        elif ah == 0x25:
            uc_.mem_write(al * 4, struct.pack("<HH", dx, ds))
        elif ah == 0x35:
            off, seg = struct.unpack("<HH", bytes(uc_.mem_read(al * 4, 4)))
            uc_.reg_write(x86_const.UC_X86_REG_BX, off)
            uc_.reg_write(x86_const.UC_X86_REG_ES, seg)
        elif ah == 0x48:
            paras = uc_.reg_read(x86_const.UC_X86_REG_BX)
            uc_.reg_write(x86_const.UC_X86_REG_AX, next_alloc_para)
            next_alloc_para += paras + 1
            entry["alloc_para"] = uc_.reg_read(x86_const.UC_X86_REG_AX)
        elif ah == 0x4A:
            entry["bx"] = uc_.reg_read(x86_const.UC_X86_REG_BX)
            entry["es"] = uc_.reg_read(x86_const.UC_X86_REG_ES)
        elif ah == 0x4C:
            uc_.emu_stop()
        log["int21"].append(entry)
        uc_.reg_write(
            x86_const.UC_X86_REG_FLAGS,
            uc_.reg_read(x86_const.UC_X86_REG_FLAGS) & ~1,
        )

    def on_code(uc_: Any, address: int, _size: int, _ud: Any) -> None:
        if address + 5 > RAM_SIZE:
            uc_.emu_stop()
            return
        b = bytes(uc_.mem_read(address, 5))
        if b[0] == 0xEA:
            ip_val, cs_val = struct.unpack_from("<HH", b, 1)
            final_jmp["hit"] = True
            final_jmp["addr"] = address
            final_jmp["target"] = {"cs": cs_val, "ip": ip_val}
            uc_.emu_stop()

    uc.hook_add(unicorn_mod.UC_HOOK_INTR, on_intr)
    uc.hook_add(unicorn_mod.UC_HOOK_CODE, on_code)

    start_addr = init_cs * 16 + init_ip
    t0 = time.monotonic()
    try:
        uc.emu_start(start_addr, RAM_SIZE - 16, count=max_insns)
    except Exception as exc:  # Unicorn UcError on malformed real-mode instruction
        base_report["emu_error"] = str(exc)
    elapsed = time.monotonic() - t0

    base_report["emulation_performed"] = True
    base_report["final_far_jmp"] = final_jmp
    base_report["emu_seconds"] = round(elapsed, 4)
    base_report["log"] = log

    dump: bytes | None = None
    if final_jmp["hit"]:
        cs_val = final_jmp["target"]["cs"]
        ip_val = final_jmp["target"]["ip"]
        base = IMG_SEG * 16 if cs_val >= IMG_SEG else cs_val * 16
        dump_len = min(max_dump, RAM_SIZE - base)
        raw_dump = bytes(uc.mem_read(base, dump_len))
        end = len(raw_dump)
        while end > 0 and raw_dump[end - 1] == 0:
            end -= 1
        dump = raw_dump[:end]
        base_report["unpacked"] = {
            "size": len(dump),
            "load_base_para": base // 16,
            "entry_cs": cs_val,
            "entry_ip": ip_val,
            "entry_offset_in_dump": (cs_val * 16 + ip_val) - base,
            "final_ss": uc.reg_read(x86_const.UC_X86_REG_SS),
            "final_sp": uc.reg_read(x86_const.UC_X86_REG_SP),
            "final_ds": uc.reg_read(x86_const.UC_X86_REG_DS),
            "sha256": hashlib.sha256(dump).hexdigest(),
        }

    return dump, base_report


def unpack_memory_file(
    src: Path,
    outdir: Path,
    *,
    entry_ip: int | None = None,
    force_mz: bool = False,
    max_dump: int = 0x80000,
    max_insns: int = 50_000_000,
    allow_emulation: bool = True,
) -> dict[str, Any]:
    """Inspect/unpack *src* and write ``unpack-report.json`` (and ``.unpacked.bin`` on hit)."""
    outdir.mkdir(parents=True, exist_ok=True)
    raw = src.read_bytes()
    dump, report = unpack_memory_bytes(
        raw,
        source=str(src),
        entry_ip=entry_ip,
        force_mz=force_mz,
        max_dump=max_dump,
        max_insns=max_insns,
        allow_emulation=allow_emulation,
    )
    if dump is not None and "unpacked" in report:
        outbin = outdir / f"{src.stem}.unpacked.bin"
        outbin.write_bytes(dump)
        report["unpacked"]["file"] = str(outbin)
    (outdir / "unpack-report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    return report
