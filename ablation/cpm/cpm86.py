"""Pure-stdlib parser and 16-bit x86 disassembler for Digital Research CP/M-86 .CMD binaries."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import struct

HEADER_SIZE = 128
GROUP_COUNT = 8
GROUP_ENTRY_SIZE = 9
MAX_IMAGE_BYTES = 16 * 1024 * 1024

GROUP_FORM_NAMES: dict[int, str] = {
    0: "EMPTY",
    1: "CODE",
    2: "DATA",
    3: "EXTRA",
    4: "STACK",
    5: "AUX1",
    6: "AUX2",
    7: "AUX3",
    8: "AUX4",
    9: "SHARED_CODE",
}

CPM86_BDOS_NAMES: dict[int, str] = {
    0: "P_TERMCPM",
    1: "C_READ",
    2: "C_WRITE",
    6: "C_RAWIO",
    9: "C_WRITESTR",
    10: "C_READSTR",
    11: "C_STAT",
    12: "S_BDOSVER",
    13: "DRV_ALLRESET",
    14: "DRV_SET",
    15: "F_OPEN",
    16: "F_CLOSE",
    17: "F_SFIRST",
    18: "F_SNEXT",
    19: "F_DELETE",
    20: "F_READ",
    21: "F_WRITE",
    22: "F_MAKE",
    23: "F_RENAME",
    25: "DRV_GET",
    26: "F_DMAOFF",
    32: "F_USERNUM",
    33: "F_READRAND",
    34: "F_WRITERAND",
    35: "F_SIZE",
    45: "F_ERRMODE",
    50: "S_BIOS",
    51: "F_DMASEG",
    53: "MC_MAX",
    54: "MC_ABSMAX",
    55: "MC_ALLOC",
    56: "MC_ABSALLOC",
    57: "MC_FREE",
    58: "MC_ALLFREE",
    59: "P_LOAD",
}


class Cpm86CmdError(ValueError):
    """Raised when an input buffer is not a valid CP/M-86 .CMD executable."""


@dataclass(frozen=True)
class Cpm86Group:
    index: int
    form: int
    form_name: str
    length_paragraphs: int
    length_bytes: int
    base_paragraph: int
    min_paragraphs: int
    max_paragraphs: int
    file_offset: int
    data: bytes

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "form": self.form,
            "form_name": self.form_name,
            "length_paragraphs": self.length_paragraphs,
            "length_bytes": self.length_bytes,
            "base_paragraph": f"0x{self.base_paragraph:04x}",
            "min_paragraphs": self.min_paragraphs,
            "max_paragraphs": self.max_paragraphs,
            "file_offset": f"0x{self.file_offset:x}",
            "stored_bytes": len(self.data),
        }


@dataclass(frozen=True)
class Cpm86CmdImage:
    source: str
    sha256: str
    sha384: str
    file_size: int
    groups: tuple[Cpm86Group, ...]
    trailing_bytes: int

    def to_dict(self) -> dict[str, object]:
        return {
            "format": "cpm86_cmd",
            "source": self.source,
            "sha256": self.sha256,
            "sha384": self.sha384,
            "file_size": self.file_size,
            "group_count": len(self.groups),
            "trailing_bytes": self.trailing_bytes,
            "groups": [g.to_dict() for g in self.groups],
        }


def is_cpm86_cmd(data: bytes) -> bool:
    if len(data) < HEADER_SIZE or len(data) > MAX_IMAGE_BYTES:
        return False
    if data[:2] in (b"MZ", b"PK") or data[:4] == b"\x7fELF":
        return False
    seen_code = False
    total_payload = 0
    for idx in range(GROUP_COUNT):
        off = idx * GROUP_ENTRY_SIZE
        form, g_len, _base, g_min, g_max = struct.unpack_from("<BHHHH", data, off)
        if form == 0:
            continue
        if form not in GROUP_FORM_NAMES:
            return False
        if g_len == 0 and g_min == 0:
            return False
        if g_max != 0 and g_max < g_min:
            return False
        if form in (1, 9):
            seen_code = True
        total_payload += g_len * 16
    if not seen_code or total_payload == 0:
        return False
    return HEADER_SIZE + total_payload <= len(data)


def parse_cpm86_cmd(data: bytes, source: str = "<bytes>") -> Cpm86CmdImage:
    """Parse a 128-byte CP/M-86 .CMD header and slice its group payloads."""
    if len(data) < HEADER_SIZE:
        raise Cpm86CmdError(f"buffer too short ({len(data)} B < {HEADER_SIZE} B)")
    if data[:2] in (b"MZ", b"PK") or data[:4] == b"\x7fELF":
        raise Cpm86CmdError("not a CP/M-86 .CMD file (foreign executable/archive magic)")

    groups: list[Cpm86Group] = []
    cursor = HEADER_SIZE
    seen_code = False

    for idx in range(GROUP_COUNT):
        off = idx * GROUP_ENTRY_SIZE
        form, g_len, a_base, g_min, g_max = struct.unpack_from("<BHHHH", data, off)
        if form == 0:
            continue
        if form not in GROUP_FORM_NAMES:
            raise Cpm86CmdError(f"invalid CP/M-86 group form {form} at descriptor {idx}")
        if g_max != 0 and g_max < g_min:
            raise Cpm86CmdError(f"group {idx} max_paragraphs ({g_max}) < min_paragraphs ({g_min})")
        byte_len = g_len * 16
        if cursor + byte_len > len(data):
            raise Cpm86CmdError(
                f"group {idx} ({GROUP_FORM_NAMES[form]}) overflows buffer: need {cursor + byte_len} B, got {len(data)} B"
            )
        payload = data[cursor : cursor + byte_len]
        groups.append(
            Cpm86Group(
                index=idx,
                form=form,
                form_name=GROUP_FORM_NAMES[form],
                length_paragraphs=g_len,
                length_bytes=byte_len,
                base_paragraph=a_base,
                min_paragraphs=g_min,
                max_paragraphs=g_max,
                file_offset=cursor,
                data=payload,
            )
        )
        cursor += byte_len
        if form in (1, 9):
            seen_code = True

    if not groups or not seen_code:
        raise Cpm86CmdError("CP/M-86 .CMD header contains no CODE group")

    return Cpm86CmdImage(
        source=source,
        sha256=hashlib.sha256(data).hexdigest(),
        sha384=hashlib.sha384(data).hexdigest(),
        file_size=len(data),
        groups=tuple(groups),
        trailing_bytes=len(data) - cursor,
    )


_MOV_CL_RE = re.compile(r"cl\s*,\s*(?:0x([0-9a-fA-F]+)|(\d+))")


def disassemble_cpm86_cmd(img: Cpm86CmdImage, *, limit: int = 200) -> dict[str, object]:
    """Disassemble 16-bit 8086 CODE group with optional Capstone and annotate INT 0xE0 BDOS calls."""
    try:
        import capstone  # type: ignore[import-not-found]
    except Exception as exc:  # pragma: no cover
        return {"available": False, "error": f"capstone unavailable: {exc}", "instructions": []}

    code_group = next((g for g in img.groups if g.form in (1, 9) and g.data), None)
    if code_group is None:
        return {"available": True, "arch": "x86-16", "instruction_count": 0, "int_e0_calls": [], "instructions": []}

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    insns: list[dict[str, object]] = []
    int_e0: list[dict[str, object]] = []
    last_cl: int | None = None

    for insn in md.disasm(code_group.data, 0):
        mnem = insn.mnemonic.lower()
        op = insn.op_str.lower()
        note = ""
        if mnem == "mov":
            m = _MOV_CL_RE.search(op)
            if m:
                last_cl = int(m.group(1), 16) if m.group(1) else int(m.group(2))
        elif mnem == "xor" and op.replace(" ", "") == "cl,cl":
            last_cl = 0
        elif mnem == "int" and ("0xe0" in op or "224" in op):
            fn_name = CPM86_BDOS_NAMES.get(last_cl, "UNKNOWN_BDOS86") if last_cl is not None else "DYNAMIC_CL"
            note = f"CP/M-86 BDOS INT 0xE0 -> CL={last_cl} ({fn_name})"
            int_e0.append({"offset": f"0x{insn.address:04x}", "cl": last_cl, "name": fn_name})

        if len(insns) < limit:
            insns.append(
                {
                    "offset": f"0x{insn.address:04x}",
                    "bytes": insn.bytes.hex(),
                    "mnemonic": insn.mnemonic,
                    "op_str": insn.op_str,
                    "note": note,
                }
            )

    return {
        "available": True,
        "arch": "x86-16",
        "code_bytes": len(code_group.data),
        "instruction_count_shown": len(insns),
        "int_e0_total_count": len(int_e0),
        "int_e0_calls": int_e0[:50],
        "instructions": insns,
    }
