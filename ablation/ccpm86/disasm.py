"""16-bit x86 Capstone static disassembler and INT E0h call-graph analyzer for Concurrent CP/M-86 1.0."""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from .cmd86 import Cmd86Image
from .sysdat import CCPM86_SYSCALL_NAMES, CcpmKernelMap

try:
    from capstone import CS_ARCH_X86, CS_MODE_16, Cs
except ImportError:  # pragma: no cover - optional in minimal pure-stdlib envs
    Cs = None  # type: ignore[assignment]
    CS_ARCH_X86 = 0
    CS_MODE_16 = 0

IBM_PC_PORT_NAMES: dict[int, str] = {
    0x0002: "DMA_8237_CH1_ADDR",
    0x0005: "DMA_8237_CH2_CNT",
    0x0020: "PIC_8259_CMD",
    0x0021: "PIC_8259_DATA",
    0x0040: "PIT_8253_CH0",
    0x0041: "PIT_8253_CH1",
    0x0042: "PIT_8253_CH2",
    0x0043: "PIT_8253_MODE",
    0x0060: "PPI_8255_PORTA_KBD",
    0x0061: "PPI_8255_PORTB_CTRL",
    0x0062: "PPI_8255_PORTC_DIP",
    0x0063: "PPI_8255_MODE",
    0x0081: "DMA_PAGE_CH2",
    0x0082: "DMA_PAGE_CH3",
    0x0083: "DMA_PAGE_CH1",
    0x02F8: "COM2_UART_8250",
    0x0378: "LPT1_DATA",
    0x0379: "LPT1_STATUS",
    0x037A: "LPT1_CONTROL",
    0x03B4: "MDA_CRTC_6845_IDX",
    0x03B5: "MDA_CRTC_6845_DATA",
    0x03B8: "MDA_MODE_CTRL",
    0x03BA: "MDA_STATUS",
    0x03D4: "CGA_CRTC_6845_IDX",
    0x03D5: "CGA_CRTC_6845_DATA",
    0x03D8: "CGA_MODE_CTRL",
    0x03D9: "CGA_COLOR_SEL",
    0x03DA: "CGA_STATUS",
    0x03F2: "FDC_uPD765_DOR",
    0x03F4: "FDC_uPD765_MSR",
    0x03F5: "FDC_uPD765_DATA",
    0x03F8: "COM1_UART_8250_THR",
    0x03FD: "COM1_UART_8250_LSR",
}

BIOS_INT_NAMES: dict[int, str] = {
    0x10: "BIOS_VIDEO",
    0x11: "BIOS_EQUIPMENT",
    0x12: "BIOS_MEMSIZE_KB",
    0x13: "BIOS_DISK_IO",
    0x14: "BIOS_SERIAL",
    0x16: "BIOS_KEYBOARD",
    0x17: "BIOS_PRINTER",
    0x1A: "BIOS_CLOCK",
    0xE0: "CCPM86_INT_E0",
}


def _require_capstone() -> Any:
    if Cs is None:
        raise RuntimeError("Capstone is required for 16-bit x86 disassembly")
    md = Cs(CS_ARCH_X86, CS_MODE_16)
    md.detail = False
    return md


def _parse_imm(op: str) -> int | None:
    tok = op.strip()
    try:
        return int(tok, 0)
    except ValueError:
        return None


def _extract_cl_assignment(insns: list[tuple[int, str, str]]) -> int | None:
    """Scan backwards over a small instruction window to recover immediate CL / CX value."""
    skip_cx_for_rep = False
    for _addr, mnem, ops in reversed(insns):
        if mnem.startswith("rep"):
            skip_cx_for_rep = True
            continue
        if mnem == "mov":
            parts = [p.strip() for p in ops.split(",")]
            if len(parts) == 2 and parts[0] == "cl":
                val = _parse_imm(parts[1])
                if val is not None:
                    return val & 0xFF
            elif len(parts) == 2 and parts[0] == "cx" and not skip_cx_for_rep:
                val = _parse_imm(parts[1])
                if val is not None:
                    return val & 0xFF
        elif mnem == "xor":
            parts = [p.strip() for p in ops.split(",")]
            if len(parts) == 2 and parts[0] == parts[1] and parts[0] in ("cl", "cx"):
                return 0
    return None


def disassemble_region(
    blob: bytes,
    *,
    segment: int = 0x0000,
    base_offset: int = 0x0000,
    max_instructions: int = 20000,
) -> tuple[list[tuple[int, bytes, str, str]], dict[str, Any]]:
    """Linearly disassemble a 16-bit x86 code region and collect INT / I/O port telemetry."""
    md = _require_capstone()
    insns: list[tuple[int, bytes, str, str]] = []
    int_counts: dict[int, int] = {}
    ports_seen: dict[int, int] = {}
    dx_imm: int | None = None

    for idx, ins in enumerate(md.disasm(blob, base_offset)):
        if idx >= max_instructions:
            break
        insns.append((ins.address, bytes(ins.bytes), ins.mnemonic, ins.op_str))
        if ins.mnemonic == "mov" and ins.op_str.startswith("dx, "):
            dx_imm = _parse_imm(ins.op_str.split(",", 1)[1])
        elif ins.mnemonic in ("in", "out"):
            parts = [p.strip() for p in ins.op_str.split(",")]
            port_op = parts[1] if ins.mnemonic == "in" else parts[0]
            pval = dx_imm if port_op == "dx" else _parse_imm(port_op)
            if pval is not None:
                ports_seen[pval] = ports_seen.get(pval, 0) + 1
        elif ins.mnemonic == "int":
            ival = _parse_imm(ins.op_str)
            if ival is not None:
                int_counts[ival] = int_counts.get(ival, 0) + 1

    telemetry = {
        "segment": f"0x{segment:04x}",
        "base_offset": f"0x{base_offset:04x}",
        "byte_length": len(blob),
        "instruction_count": len(insns),
        "interrupts": {
            f"0x{k:02x}": {"name": BIOS_INT_NAMES.get(k, f"INT_{k:02X}"), "count": v}
            for k, v in sorted(int_counts.items())
        },
        "io_ports": {
            f"0x{k:04x}": {"device": IBM_PC_PORT_NAMES.get(k, "UNKNOWN_PORT"), "count": v}
            for k, v in sorted(ports_seen.items())
        },
    }
    return insns, telemetry


def format_annotated_listing(
    insns: list[tuple[int, bytes, str, str]],
    *,
    segment: int,
    title: str,
) -> str:
    """Format a clean human-readable 16-bit x86 disassembly listing with BIOS/INT E0h comments."""
    lines = [f"; {title} (segment 0x{segment:04x}, {len(insns)} instructions)"]
    window: list[tuple[int, str, str]] = []
    for addr, raw, mnem, ops in insns:
        comment = ""
        if mnem == "int":
            ival = _parse_imm(ops)
            if ival == 0xE0:
                fn = _extract_cl_assignment(window[-6:])
                if fn is not None:
                    comment = f" ; INT E0h Fn {fn}: {CCPM86_SYSCALL_NAMES.get(fn, 'UNKNOWN')}"
                else:
                    comment = " ; INT E0h (dynamic CL)"
            elif ival is not None and ival in BIOS_INT_NAMES:
                comment = f" ; {BIOS_INT_NAMES[ival]}"
        hex_b = raw.hex()
        lines.append(f"{segment:04x}:{addr:04x}  {hex_b:<16s} {mnem:<8s} {ops}{comment}")
        window.append((addr, mnem, ops))
    return "\n".join(lines) + "\n"


def analyze_cmd86_binary(img: Cmd86Image, *, name: str | None = None) -> dict[str, Any]:
    """Deeply analyze a CP/M-86 .CMD binary: direct ASM-86 and indirect PL/M-86 INT E0h recovery."""
    code_grp = img.code_group
    if code_grp is None:
        raise ValueError(f"{img.source} has no CODE group")
    insns, telemetry = disassemble_region(code_grp.data, segment=code_grp.base_paragraph, base_offset=0)

    # 1. Direct `int 0xe0` sites
    direct_sites: list[dict[str, Any]] = []
    direct_fns: set[int] = set()
    e0_addrs: list[int] = []

    simple_insns = [(a, m, o) for a, _b, m, o in insns]
    for i, (addr, mnem, ops) in enumerate(simple_insns):
        if mnem == "int" and _parse_imm(ops) == 0xE0:
            e0_addrs.append(addr)
            fn = _extract_cl_assignment(simple_insns[max(0, i - 6) : i])
            if fn is not None:
                direct_fns.add(fn)
            direct_sites.append({"addr": f"0x{addr:04x}", "fn": fn})

    # 2. Detect PL/M-86 / runtime-stub single INT E0h wrapper functions:
    # A small subroutine starting within 24 bytes before an `int 0xe0` and ending soon after with `ret`.
    stub_entries: set[int] = set()
    for e_addr in e0_addrs:
        # Find candidate call targets inside [e_addr - 24, e_addr]
        for target_addr, mnem, ops in simple_insns:
            if mnem == "call":
                tgt = _parse_imm(ops)
                if tgt is not None and (e_addr - 24) <= tgt <= e_addr:
                    stub_entries.add(tgt)

    indirect_fns: set[int] = set()
    indirect_call_count = 0
    for i, (addr, mnem, ops) in enumerate(simple_insns):
        if mnem == "call":
            tgt = _parse_imm(ops)
            if tgt in stub_entries:
                indirect_call_count += 1
                fn = _extract_cl_assignment(simple_insns[max(0, i - 6) : i])
                if fn is not None:
                    indirect_fns.add(fn)
                else:
                    # PL/M-86 often passes function number via `mov cl, imm` or `push imm` before stub call
                    for _a2, m2, o2 in reversed(simple_insns[max(0, i - 6) : i]):
                        if m2 == "mov" and (o2.startswith("al, ") or o2.startswith("ax, ") or o2.startswith("bl, ")):
                            val = _parse_imm(o2.split(",", 1)[1])
                            if val is not None and val in CCPM86_SYSCALL_NAMES:
                                indirect_fns.add(val)
                                break

    all_fns = sorted(direct_fns | indirect_fns)
    toolchain = "PL/M-86_OR_RUNTIME_STUB" if (len(e0_addrs) <= 2 and indirect_call_count >= 3) else "ASM86_DIRECT"

    # Extract clean provenance / banner strings from CODE + DATA
    payload = b"".join(g.data for g in img.groups)
    banners = [
        m.group(0).decode("ascii", errors="replace").strip()
        for m in re.finditer(rb"[\x20-\x7e]{12,80}", payload)
        if any(k in m.group(0).upper() for k in (b"DIGITAL", b"COPYRIGHT", b"CONCURRENT", b"VERSION", b"CCP/M", b"DDT86", b"PIP", b"SUBMIT"))
    ]

    return {
        "name": name or img.source,
        "sha256": img.sha256,
        "total_bytes": img.total_bytes,
        "memory_model": "8080_COMBINED" if img.is_8080_model else "SMALL_SPLIT",
        "code_bytes": code_grp.length_bytes,
        "data_bytes": img.data_group.length_bytes if img.data_group else 0,
        "toolchain_style": toolchain,
        "int_e0_sites": len(e0_addrs),
        "stub_entries": [f"0x{a:04x}" for a in sorted(stub_entries)],
        "indirect_stub_calls": indirect_call_count,
        "direct_syscalls": sorted(direct_fns),
        "indirect_syscalls": sorted(indirect_fns),
        "resolved_syscalls": [
            {"fn": fn, "name": CCPM86_SYSCALL_NAMES.get(fn, f"UNASSIGNED_{fn}")}
            for fn in all_fns
        ],
        "telemetry": telemetry,
        "provenance_banners": banners[:5],
    }


def analyze_boot_track(boot_track: bytes) -> dict[str, Any]:
    """Disassemble and inspect the 4,096-byte Track 0 boot loader of Concurrent CP/M-86 1.0."""
    nz = [i for i, b in enumerate(boot_track) if b != 0]
    active_len = (max(nz) + 1) if nz else 0
    insns, telemetry = disassemble_region(boot_track[:active_len], segment=0x07C0, base_offset=0x0000)

    # Check INT 12h memory threshold (`cmp ax, 0x80` = 128 KiB)
    min_ram_kb = None
    for i, (_a, _b, mnem, ops) in enumerate(insns[:30]):
        if mnem == "int" and _parse_imm(ops) == 0x12 and i + 1 < len(insns):
            nxt = insns[i + 1]
            if nxt[2] == "cmp" and nxt[3].startswith("ax, "):
                min_ram_kb = _parse_imm(nxt[3].split(",", 1)[1])

    reloc_seg = None
    for _a, _b, mnem, ops in insns[:40]:
        if mnem == "ljmp" and ":" in ops and not ops.startswith("0x7c0"):
            reloc_seg = ops.split(":", 1)[0].strip()
            break

    strings = [m.group(0).decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{6,}", boot_track[:active_len])]
    return {
        "track_bytes": len(boot_track),
        "active_bytes": active_len,
        "boot_sig_hex": boot_track[510:512].hex() if len(boot_track) >= 512 else "",
        "requires_seabios_55aa_stamp": len(boot_track) >= 512 and boot_track[510:512] == b"\x00\x00",
        "min_ram_kb_checked": min_ram_kb,
        "relocation_segment": reloc_seg,
        "telemetry": telemetry,
        "strings": strings[:20],
        "instruction_count": len(insns),
    }


def analyze_ccpm_kernel_code(
    img: Cmd86Image,
    kmap: CcpmKernelMap,
) -> dict[str, Any]:
    """Disassemble all 6 CCPM.SYS kernel modules and summarize interrupts and IBM PC I/O ports."""
    code = img.code_group.data if img.code_group else b""
    data = img.data_group.data if img.data_group else b""
    mod_summaries: list[dict[str, Any]] = []

    for mod in kmap.modules:
        if mod.code_offset is not None and mod.size_bytes is not None:
            blob = code[mod.code_offset : mod.code_offset + mod.size_bytes]
            _ins, tel = disassemble_region(blob, segment=mod.entry_segment, base_offset=0)
        else:
            # XIOS lives inside DATA segment; follow its 26-entry jump table at 05DB:110D plus init 05DB:2F68
            import struct as _st

            starts: list[int] = [0x10E7, 0x2F68]
            if len(data) >= 0x110D + 52:
                for i in range(26):
                    ptr = _st.unpack_from("<H", data, 0x110D + i * 2)[0]
                    if 0x1100 <= ptr < min(len(data), 0x3400):
                        starts.append(ptr)
            merged_ints: dict[str, dict[str, Any]] = {}
            merged_ports: dict[str, dict[str, Any]] = {}
            total_ins = 0
            for st_off in sorted(set(starts)):
                _ins, tsub = disassemble_region(
                    data[st_off : min(st_off + 512, 0x3400)],
                    segment=kmap.data_base_seg,
                    base_offset=st_off,
                )
                total_ins += tsub["instruction_count"]
                for k, v in tsub["interrupts"].items():
                    if k in merged_ints:
                        merged_ints[k]["count"] += v["count"]
                    else:
                        merged_ints[k] = dict(v)
                for k, v in tsub["io_ports"].items():
                    if k in merged_ports:
                        merged_ports[k]["count"] += v["count"]
                    else:
                        merged_ports[k] = dict(v)
            tel = {
                "segment": f"0x{kmap.data_base_seg:04x}",
                "base_offset": "0x1000",
                "byte_length": min(len(data), 0x3400) - 0x1000,
                "instruction_count": total_ins,
                "jump_table_entries": len(set(starts)),
                "interrupts": dict(sorted(merged_ints.items())),
                "io_ports": dict(sorted(merged_ports.items())),
            }
        mod_summaries.append({"module": mod.name, **tel})

    return {
        "source": kmap.source,
        "modules": mod_summaries,
    }
