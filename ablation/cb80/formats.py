"""Pure-stdlib static parsers for Digital Research .REL, CBASIC .INT, CB-80 .COM/.OVL, and CB-86 .EXE/.OVR."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import struct
from typing import Any

from .bcd import scan_bcd_constants, scan_cb80_strings, scan_cbasic_v2_strings

_REJECT_MAGICS = (
    b"\x7fELF",
    b"\xca\xfe\xba\xbe",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"hsqs",
    b"PK\x03\x04",
    b"\x1f\x8b",
    b"%PDF-",
)

_RT_SYMBOL_RE = re.compile(rb"\?[A-Z][A-Z0-9.]{2,11}")
_ASCII_TOKEN_RE = re.compile(rb"[ -~]{4,80}")

KNOWN_CB80_RT_SYMBOLS: frozenset[str] = frozenset(
    {"?GETS", "?RELS", "?MFRE", "?IFRE", "?IMUL", "?IDIV", "?RSQR", "?GSX", "?SPACE"}
)

REL_SPECIAL_NAMES: dict[int, str] = {
    0b0000: "ENTRY_SYMBOL",
    0b0001: "SELECT_COMMON",
    0b0010: "PROGRAM_NAME",
    0b0011: "REQUEST_LIBRARY",
    0b0100: "EXTENSION_LINK",
    0b0101: "DEFINE_COMMON_SIZE",
    0b0110: "CHAIN_EXTERNAL",
    0b0111: "DEFINE_ENTRY_POINT",
    0b1000: "EXTERNAL_MINUS_OFFSET",
    0b1001: "EXTERNAL_PLUS_OFFSET",
    0b1010: "DEFINE_DATA_SIZE",
    0b1011: "SET_LOCATION_COUNTER",
    0b1100: "CHAIN_ADDRESS",
    0b1101: "DEFINE_PROGRAM_SIZE",
    0b1110: "END_MODULE",
    0b1111: "END_FILE",
}


class CB80FormatError(ValueError):
    """Raised when an input buffer fails static CB-80 / CBASIC format validation."""


def _check_not_foreign_container(data: bytes) -> None:
    for magic in _REJECT_MAGICS:
        if data.startswith(magic):
            raise CB80FormatError(f"Rejected foreign binary container matching magic {magic!r}")
    # Reject PE32/PE32+ executables embedded after MZ header
    if len(data) >= 64 and data[:2] == b"MZ":
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if 0x40 <= e_lfanew <= len(data) - 4 and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            raise CB80FormatError("Rejected Windows PE/PE32+ executable (not DOS 16-bit CB-86 MZ)")


class _RelBitReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._bit_pos = 0
        self._total_bits = len(data) * 8

    @property
    def remaining(self) -> int:
        return self._total_bits - self._bit_pos

    def read_bits(self, count: int) -> int:
        if count > self.remaining:
            raise CB80FormatError("Truncated .REL bitstream")
        val = 0
        for _ in range(count):
            byte_idx = self._bit_pos >> 3
            shift = 7 - (self._bit_pos & 7)
            val = (val << 1) | ((self._data[byte_idx] >> shift) & 1)
            self._bit_pos += 1
        return val

    def read_a_field(self) -> tuple[int, int]:
        addr_type = self.read_bits(2)
        lo = self.read_bits(8)
        hi = self.read_bits(8)
        return addr_type, (hi << 8) | lo

    def read_b_field(self) -> str:
        length = self.read_bits(3)
        raw = bytes(self.read_bits(8) for _ in range(length))
        if not all(0x20 <= b <= 0x7E for b in raw):
            raise CB80FormatError(f"Non-ASCII .REL B-field symbol: {raw!r}")
        return raw.decode("ascii")

    def align_byte(self) -> None:
        rem = self._bit_pos & 7
        if rem:
            self.read_bits(8 - rem)


@dataclass(frozen=True)
class DriRelModule:
    source: str
    sha256: str
    sha384: str
    program_name: str
    entry_symbols: tuple[str, ...]
    defined_entries: tuple[dict[str, Any], ...]
    external_chains: tuple[dict[str, Any], ...]
    libraries: tuple[str, ...]
    commons: tuple[dict[str, Any], ...]
    program_size: int
    data_size: int
    code_bytes: bytes
    data_bytes: bytes
    bcd_constants: tuple[dict[str, Any], ...]
    cb80_strings: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "format": "dri_rel",
            "sha256": self.sha256,
            "sha384": self.sha384,
            "program_name": self.program_name,
            "entry_symbols": list(self.entry_symbols),
            "defined_entries": list(self.defined_entries),
            "external_chains": list(self.external_chains),
            "libraries": list(self.libraries),
            "commons": list(self.commons),
            "program_size": self.program_size,
            "data_size": self.data_size,
            "code_bytes_len": len(self.code_bytes),
            "data_bytes_len": len(self.data_bytes),
            "bcd_constants": list(self.bcd_constants),
            "cb80_strings": list(self.cb80_strings),
        }


def parse_dri_rel(data: bytes, *, source: str = "<bytes>") -> DriRelModule:
    """Decode Microsoft / Digital Research bit-packed .REL object module."""
    if len(data) < 6:
        raise CB80FormatError("Buffer too short for .REL module")
    _check_not_foreign_container(data)
    if data.startswith(b"MZ") or data.startswith(b"CB2I"):
        raise CB80FormatError("Not a .REL bitstream")

    rdr = _RelBitReader(data)
    prog_name = ""
    entries: list[str] = []
    def_entries: list[dict[str, Any]] = []
    ext_chains: list[dict[str, Any]] = []
    libs: list[str] = []
    commons: list[dict[str, Any]] = []
    prog_size = 0
    data_size = 0
    cur_seg = 1  # 1=code, 2=data
    code_buf = bytearray()
    data_buf = bytearray()
    saw_end_module = False
    saw_end_file = False
    items = 0

    while rdr.remaining >= 1 and items < 200_000:
        items += 1
        bit0 = rdr.read_bits(1)
        if bit0 == 0:
            b = rdr.read_bits(8)
            if cur_seg == 2:
                data_buf.append(b)
            else:
                code_buf.append(b)
            continue
        ctrl = rdr.read_bits(2)
        if ctrl != 0b00:
            # Segment-relative 16-bit word
            lo = rdr.read_bits(8)
            hi = rdr.read_bits(8)
            target = data_buf if cur_seg == 2 else code_buf
            target.extend((lo, hi))
            continue
        code = rdr.read_bits(4)
        if code == 0b0000:
            entries.append(rdr.read_b_field())
        elif code == 0b0001:
            rdr.read_b_field()
        elif code == 0b0010:
            prog_name = rdr.read_b_field()
        elif code == 0b0011:
            libs.append(rdr.read_b_field())
        elif code == 0b0100:
            rdr.read_b_field()
        elif code == 0b0101:
            atype, sz = rdr.read_a_field()
            cname = rdr.read_b_field()
            commons.append({"name": cname, "addr_type": atype, "size": sz})
        elif code == 0b0110:
            atype, off = rdr.read_a_field()
            sname = rdr.read_b_field()
            ext_chains.append({"symbol": sname, "addr_type": atype, "offset": off})
        elif code == 0b0111:
            atype, off = rdr.read_a_field()
            sname = rdr.read_b_field()
            def_entries.append({"symbol": sname, "addr_type": atype, "offset": off})
        elif code in (0b1000, 0b1001, 0b1100):
            rdr.read_a_field()
        elif code == 0b1010:
            _, data_size = rdr.read_a_field()
        elif code == 0b1011:
            cur_seg, _ = rdr.read_a_field()
        elif code == 0b1101:
            _, prog_size = rdr.read_a_field()
        elif code == 0b1110:
            rdr.read_a_field()
            rdr.align_byte()
            saw_end_module = True
        elif code == 0b1111:
            saw_end_file = True
            break

    if not (saw_end_module and saw_end_file and prog_name):
        raise CB80FormatError("Buffer is not a valid terminated Microsoft/DRI .REL module")

    db = bytes(data_buf)
    cb = bytes(code_buf)
    return DriRelModule(
        source=source,
        sha256=hashlib.sha256(data).hexdigest(),
        sha384=hashlib.sha384(data).hexdigest(),
        program_name=prog_name,
        entry_symbols=tuple(entries),
        defined_entries=tuple(def_entries),
        external_chains=tuple(ext_chains),
        libraries=tuple(libs),
        commons=tuple(commons),
        program_size=prog_size,
        data_size=data_size,
        code_bytes=cb,
        data_bytes=db,
        bcd_constants=tuple(scan_bcd_constants(db)),
        cb80_strings=tuple(scan_cb80_strings(db)),
    )


def is_dri_rel(data: bytes) -> bool:
    try:
        parse_dri_rel(data)
        return True
    except CB80FormatError:
        return False


@dataclass(frozen=True)
class CBasicIntImage:
    source: str
    sha256: str
    sha384: str
    version_hex: str
    line_debug_e: bool
    pcode_bytes: int
    bcd_bytes: int
    string_pool_bytes: int
    line_table_bytes: int
    bcd_constants: tuple[dict[str, Any], ...]
    strings_v2: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "format": "cbasic_int",
            "sha256": self.sha256,
            "sha384": self.sha384,
            "version_hex": self.version_hex,
            "line_debug_e": self.line_debug_e,
            "pcode_bytes": self.pcode_bytes,
            "bcd_bytes": self.bcd_bytes,
            "string_pool_bytes": self.string_pool_bytes,
            "line_table_bytes": self.line_table_bytes,
            "bcd_constants": list(self.bcd_constants),
            "strings_v2": list(self.strings_v2),
        }


def parse_cbasic_int(data: bytes, *, source: str = "<bytes>") -> CBasicIntImage:
    """Parse CBASIC v2 / CBASIC-80 .INT p-code container."""
    if len(data) < 16:
        raise CB80FormatError("Buffer too short for CBASIC .INT container")
    _check_not_foreign_container(data)
    if not data.startswith(b"CB2I"):
        raise CB80FormatError("Missing CB2I CBASIC .INT container header")
    _magic, ver, flags, pcode_len, bcd_len, str_len, line_len = struct.unpack_from("<4sHHHHHH", data, 0)
    expected = 16 + pcode_len + bcd_len + str_len + line_len
    if expected > len(data):
        raise CB80FormatError(f"Truncated CBASIC .INT container: need {expected} bytes, got {len(data)}")
    off_bcd = 16 + pcode_len
    off_str = off_bcd + bcd_len
    bcd_slice = data[off_bcd : off_bcd + bcd_len]
    str_slice = data[off_str : off_str + str_len]
    return CBasicIntImage(
        source=source,
        sha256=hashlib.sha256(data).hexdigest(),
        sha384=hashlib.sha384(data).hexdigest(),
        version_hex=f"0x{ver:04X}",
        line_debug_e=bool(flags & 0x0001),
        pcode_bytes=pcode_len,
        bcd_bytes=bcd_len,
        string_pool_bytes=str_len,
        line_table_bytes=line_len,
        bcd_constants=tuple(scan_bcd_constants(bcd_slice)),
        strings_v2=tuple(scan_cbasic_v2_strings(str_slice)),
    )


def is_cbasic_int(data: bytes) -> bool:
    try:
        parse_cbasic_int(data)
        return True
    except CB80FormatError:
        return False


def disassemble_prologue(data: bytes, *, arch: str = "8080", max_insns: int = 16) -> list[dict[str, Any]]:
    """Lightweight static prologue disassembler for 8080/Z80 and 16-bit 8086 CB-80/CB-86 code."""
    insns: list[dict[str, Any]] = []
    i = 0
    n = len(data)
    while i < n and len(insns) < max_insns:
        op = data[i]
        if arch == "8080":
            if op == 0x00:
                insns.append({"offset": i, "bytes": "00", "mnemonic": "NOP"})
                i += 1
            elif op == 0xC9:
                insns.append({"offset": i, "bytes": "C9", "mnemonic": "RET"})
                i += 1
            elif op == 0x0E and i + 1 < n:
                insns.append({"offset": i, "bytes": data[i : i + 2].hex().upper(), "mnemonic": f"MVI C,0x{data[i + 1]:02X}"})
                i += 2
            elif op in (0x11, 0x21, 0x31, 0x2A, 0xCD) and i + 2 < n:
                imm = struct.unpack_from("<H", data, i + 1)[0]
                m = {0x11: "LXI D,", 0x21: "LXI H,", 0x31: "LXI SP,", 0x2A: "LHLD ", 0xCD: "CALL "}[op]
                insns.append({"offset": i, "bytes": data[i : i + 3].hex().upper(), "mnemonic": f"{m}0x{imm:04X}"})
                i += 3
            elif op == 0x23:
                insns.append({"offset": i, "bytes": "23", "mnemonic": "INX H"})
                i += 1
            else:
                insns.append({"offset": i, "bytes": f"{op:02X}", "mnemonic": f"DB 0x{op:02X}"})
                i += 1
        else:
            if op == 0x55:
                insns.append({"offset": i, "bytes": "55", "mnemonic": "PUSH BP"})
                i += 1
            elif op == 0x5D:
                insns.append({"offset": i, "bytes": "5D", "mnemonic": "POP BP"})
                i += 1
            elif op == 0xFC:
                insns.append({"offset": i, "bytes": "FC", "mnemonic": "CLD"})
                i += 1
            elif op == 0x90:
                insns.append({"offset": i, "bytes": "90", "mnemonic": "NOP"})
                i += 1
            elif op == 0x40:
                insns.append({"offset": i, "bytes": "40", "mnemonic": "INC AX"})
                i += 1
            elif op == 0x89 and i + 1 < n and data[i + 1] == 0xE5:
                insns.append({"offset": i, "bytes": "89E5", "mnemonic": "MOV BP,SP"})
                i += 2
            elif op == 0x33 and i + 1 < n and data[i + 1] == 0xC0:
                insns.append({"offset": i, "bytes": "33C0", "mnemonic": "XOR AX,AX"})
                i += 2
            elif op == 0xB4 and i + 1 < n:
                insns.append({"offset": i, "bytes": data[i : i + 2].hex().upper(), "mnemonic": f"MOV AH,0x{data[i + 1]:02X}"})
                i += 2
            elif op == 0xCD and i + 1 < n:
                insns.append({"offset": i, "bytes": data[i : i + 2].hex().upper(), "mnemonic": f"INT 0x{data[i + 1]:02X}"})
                i += 2
            elif op in (0xB8, 0xB9) and i + 2 < n:
                imm = struct.unpack_from("<H", data, i + 1)[0]
                reg = "AX" if op == 0xB8 else "CX"
                insns.append({"offset": i, "bytes": data[i : i + 3].hex().upper(), "mnemonic": f"MOV {reg},0x{imm:04X}"})
                i += 3
            else:
                insns.append({"offset": i, "bytes": f"{op:02X}", "mnemonic": f"DB 0x{op:02X}"})
                i += 1
    return insns


def inspect_cb80_binary(data: bytes, *, source: str = "<bytes>") -> dict[str, Any]:
    """Static inspection of CB-80 (.COM/.OVL + GENGRAF) and CB-86 (MZ .EXE/.OVR) binaries."""
    if not data:
        raise CB80FormatError("Empty input buffer")
    _check_not_foreign_container(data)

    rt_symbols = sorted({m.group(0).decode("ascii") for m in _RT_SYMBOL_RE.finditer(data)})
    ascii_tokens = [m.group(0).decode("ascii") for m in _ASCII_TOKEN_RE.finditer(data)][:64]
    bcd_hits = scan_bcd_constants(data)
    str_hits = scan_cb80_strings(data)

    is_mz = len(data) >= 32 and data[:2] == b"MZ"
    is_lk80_ovl = data.startswith(b"LK80OVL\x00")
    is_link86_ovl = data.startswith(b"LINK86OV")
    has_gengraf = b"GENGRAF" in data or b"\x0e\x73\xcd\x05\x00" in data
    has_gsx86_int_ef = b"\xb9\x73\x04\xcd\xef" in data or b"GRAPHICS.CMD" in data
    has_cb86_lib = b"CB86.L86" in data or b"LINK86" in data
    has_lk80_root = b"LK80ROOT" in data
    has_cberr = b"CBERR:" in data

    mz_info: dict[str, Any] | None = None
    code_start = 0
    arch = "8080"
    if is_mz:
        cblp, cp, crlc, cparhdr, minalloc, maxalloc, ss, sp, _csum, ip, cs, lfarlc, ovno = struct.unpack_from(
            "<HHHHHHHHHHHHH", data, 2
        )
        code_start = cparhdr * 16
        cgroup_bytes = ss * 16
        dgroup_bytes = max(0, len(data) - code_start - cgroup_bytes)
        mz_info = {
            "header_bytes": code_start,
            "pages_512": cp,
            "last_page_bytes": cblp,
            "relocations": crlc,
            "e_cs": cs,
            "e_ip": ip,
            "e_ss": ss,
            "e_sp": sp,
            "e_ovno": ovno,
            "small_model_valid": cgroup_bytes <= 65535 and dgroup_bytes <= 65535,
            "cgroup_bytes_est": cgroup_bytes,
            "dgroup_bytes_est": dgroup_bytes,
        }
        arch = "8086"
    elif is_link86_ovl and len(data) >= 32:
        code_start = 32
        arch = "8086"
    elif is_lk80_ovl and len(data) >= 14:
        code_start = 14
        arch = "8080"

    disasm = disassemble_prologue(data[code_start : code_start + 48], arch=arch, max_insns=14)

    return {
        "source": source,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha384": hashlib.sha384(data).hexdigest(),
        "arch": arch,
        "is_mz_exe": is_mz,
        "mz_small_model": mz_info,
        "is_lk80_ovl": is_lk80_ovl,
        "is_link86_ovr": is_link86_ovl,
        "has_lk80_root": has_lk80_root,
        "has_cb86_lib": has_cb86_lib,
        "has_gengraf_gsx": has_gengraf,
        "has_gsx86_int_ef": has_gsx86_int_ef,
        "has_cberr_table": has_cberr,
        "runtime_symbols": rt_symbols,
        "known_rt_matches": sorted(set(rt_symbols) & KNOWN_CB80_RT_SYMBOLS),
        "bcd_constants": bcd_hits,
        "cb80_strings": str_hits,
        "ascii_markers": ascii_tokens[:24],
        "prologue_disasm": disasm,
    }
