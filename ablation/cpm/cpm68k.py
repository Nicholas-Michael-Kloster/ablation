"""Pure-stdlib fail-closed parser for Digital Research CP/M-68K .68K/.O binaries.

Grounded in CP/M-68K Programmer's Guide (Jun 1983), Ch. 3 (Figs 3-1, 3-2, 3-3;
Tables 3-1, 3-2) and Ch. 4 (Table 4-1), plus CP/M-68K System Guide (Jan 1983),
Ch. 4 (Table 4-2).
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import struct

MAGIC_CONTIGUOUS = 0x601A
MAGIC_NONCONTIGUOUS = 0x601B
HEADER_SIZE_CONTIGUOUS = 28
HEADER_SIZE_NONCONTIGUOUS = 36
SYMBOL_ENTRY_SIZE = 14
MAX_SEGMENT_BYTES = 16 * 1024 * 1024

SYMBOL_TYPE_FLAGS: tuple[tuple[int, str], ...] = (
    (0x8000, "defined"),
    (0x4000, "equated"),
    (0x2000, "global"),
    (0x1000, "equreg"),
    (0x0800, "external"),
    (0x0400, "data"),
    (0x0200, "text"),
    (0x0100, "bss"),
)

RELOC_KIND_NAMES: dict[int, str] = {
    0: "ABS",
    1: "DATA_REL",
    2: "TEXT_REL",
    3: "BSS_REL",
    4: "EXT_SYM",
    5: "LONG_UPPER",
    6: "PC_REL16",
    7: "INSTR_FIRST",
}

CPM68K_BDOS_NAMES: dict[int, str] = {
    0: "P_TERMCPM (System Reset)",
    1: "C_READ (Console Input)",
    2: "C_WRITE (Console Output)",
    3: "A_READ (Auxiliary Input)",
    4: "A_WRITE (Auxiliary Output)",
    5: "L_WRITE (List Output)",
    6: "C_RAWIO (Direct Console I/O)",
    7: "GET_IOBYTE",
    8: "SET_IOBYTE",
    9: "C_WRITESTR (Print String)",
    10: "C_READSTR (Read Console Buffer)",
    11: "C_STAT (Get Console Status)",
    12: "S_BDOSVER (Return Version Number)",
    13: "DRV_ALLRESET (Reset Disk System)",
    14: "DRV_SET (Select Disk)",
    15: "F_OPEN (Open File)",
    16: "F_CLOSE (Close File)",
    17: "F_SFIRST (Search for First)",
    18: "F_SNEXT (Search for Next)",
    19: "F_DELETE (Delete File)",
    20: "F_READ (Read Sequential)",
    21: "F_WRITE (Write Sequential)",
    22: "F_MAKE (Make File)",
    23: "F_RENAME (Rename File)",
    24: "DRV_LOGINVEC (Return Login Vector)",
    25: "DRV_GET (Return Current Disk)",
    26: "F_DMAOFF (Set DMA Address)",
    28: "DRV_SETRO (Write Protect Disk)",
    29: "DRV_ROVEC (Get Read-Only Vector)",
    30: "F_ATTRIB (Set File Attributes)",
    31: "DRV_DPB (Get Disk Parameters)",
    32: "F_USERNUM (Set/Get User Code)",
    33: "F_READRAND (Read Random)",
    34: "F_WRITERAND (Write Random)",
    35: "F_SIZE (Compute File Size)",
    36: "F_RANDREC (Set Random Record)",
    37: "DRV_RESET (Reset Drive)",
    40: "F_WRITEZF (Write Random Zero Fill)",
    46: "DRV_SPACE (Get Disk Free Space)",
    47: "P_CHAIN (Chain To Program)",
    48: "DRV_FLUSH (Flush Buffers)",
    50: "S_BIOS (Direct BIOS Call)",
    59: "P_LOAD (Program Load)",
    61: "S_EXCVEC (Set Exception Vector)",
    62: "S_SUPERVISOR (Set Supervisor State)",
    63: "S_TPA (Get/Set TPA Limits)",
}

CPM68K_BIOS_NAMES: dict[int, str] = {
    0: "INIT (Cold Boot)",
    1: "WBOOT (Warm Boot)",
    2: "CONST (Console Status)",
    3: "CONIN (Console Input)",
    4: "CONOUT (Console Output)",
    5: "LIST (List Output)",
    6: "AUXOUT (Auxiliary Output)",
    7: "AUXIN (Auxiliary Input)",
    8: "HOME (Track 00)",
    9: "SELDSK (Select Disk)",
    10: "SETTRK (Set Track)",
    11: "SETSEC (Set Sector)",
    12: "SETDMA (Set DMA Address)",
    13: "READ (Read Sector)",
    14: "WRITE (Write Sector)",
    15: "LISTST (List Status)",
    16: "SECTRAN (Sector Translate)",
    18: "GETMRT (Get Memory Region Table)",
    19: "GETIOB (Get I/O Byte)",
    20: "SETIOB (Set I/O Byte)",
    21: "FLUSH (Flush Buffers)",
    22: "SETEXC (Set Exception Handler)",
}


class Cpm68kError(ValueError):
    """Raised when an input buffer is not a valid CP/M-68K 0x601A/0x601B image."""


@dataclass(frozen=True)
class Cpm68kSymbol:
    index: int
    name: str
    sym_type: int
    flags: tuple[str, ...]
    value: int

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "name": self.name,
            "type_hex": f"0x{self.sym_type:04x}",
            "flags": list(self.flags),
            "value": self.value,
            "value_hex": f"0x{self.value:08x}",
        }


@dataclass(frozen=True)
class Cpm68kReloc:
    word_index: int
    segment: str
    offset_in_image: int
    raw_word: int
    kind_code: int
    kind_name: str
    symbol_index: int | None

    def to_dict(self) -> dict[str, object]:
        return {
            "word_index": self.word_index,
            "segment": self.segment,
            "offset_in_image": self.offset_in_image,
            "raw_word": f"0x{self.raw_word:04x}",
            "kind_code": self.kind_code,
            "kind_name": self.kind_name,
            "symbol_index": self.symbol_index,
        }


@dataclass(frozen=True)
class Cpm68kImage:
    source: str
    sha256: str
    sha384: str
    magic: int
    contiguous: bool
    header_size: int
    tlen: int
    dlen: int
    blen: int
    slen: int
    reserved: int
    tbase: int
    dbase: int
    bbase: int
    reloc_flag: int
    has_reloc: bool
    text: bytes
    data: bytes
    symbols: tuple[Cpm68kSymbol, ...]
    relocations: tuple[Cpm68kReloc, ...]
    warnings: tuple[str, ...]

    def to_dict(self, *, include_symbols: bool = False, include_relocs: bool = False) -> dict[str, object]:
        out: dict[str, object] = {
            "format": "cpm68k_contiguous" if self.contiguous else "cpm68k_noncontiguous",
            "source": self.source,
            "sha256": self.sha256,
            "sha384": self.sha384,
            "magic": f"0x{self.magic:04x}",
            "contiguous": self.contiguous,
            "header_size": self.header_size,
            "tlen": self.tlen,
            "dlen": self.dlen,
            "blen": self.blen,
            "slen": self.slen,
            "tbase": f"0x{self.tbase:08x}",
            "dbase": f"0x{self.dbase:08x}",
            "bbase": f"0x{self.bbase:08x}",
            "reloc_flag": f"0x{self.reloc_flag:04x}",
            "has_reloc": self.has_reloc,
            "symbol_count": len(self.symbols),
            "reloc_word_count": len(self.relocations),
            "reloc_active_count": sum(1 for r in self.relocations if r.kind_code in (1, 2, 3, 4, 5, 6)),
            "warnings": list(self.warnings),
        }
        if include_symbols:
            out["symbols"] = [s.to_dict() for s in self.symbols]
        if include_relocs:
            out["relocations"] = [r.to_dict() for r in self.relocations if r.kind_code in (1, 2, 3, 4, 5, 6)]
        return out


def is_cpm68k(data: bytes) -> bool:
    """Fast fail-closed magic and bounds check for CP/M-68K 0x601A / 0x601B images."""
    if len(data) < HEADER_SIZE_CONTIGUOUS:
        return False
    magic = struct.unpack_from(">H", data, 0)[0]
    if magic == MAGIC_CONTIGUOUS:
        hdr_sz = HEADER_SIZE_CONTIGUOUS
    elif magic == MAGIC_NONCONTIGUOUS:
        if len(data) < HEADER_SIZE_NONCONTIGUOUS:
            return False
        hdr_sz = HEADER_SIZE_NONCONTIGUOUS
    else:
        return False
    tlen, dlen, blen, slen, reserved = struct.unpack_from(">IIIII", data, 2)
    if reserved != 0:
        return False
    if any(v > MAX_SEGMENT_BYTES for v in (tlen, dlen, blen, slen)):
        return False
    if (tlen & 1) or (dlen & 1):
        return False
    if slen % SYMBOL_ENTRY_SIZE != 0:
        return False
    return hdr_sz + tlen + dlen + slen <= len(data)


def _decode_symbol_flags(sym_type: int) -> tuple[str, ...]:
    flags = [name for bit, name in SYMBOL_TYPE_FLAGS if sym_type & bit]
    if not flags:
        flags.append("abs")
    return tuple(flags)


def parse_cpm68k(data: bytes, source: str = "<bytes>") -> Cpm68kImage:
    """Parse a CP/M-68K contiguous (0x601A) or non-contiguous (0x601B) binary."""
    if len(data) < HEADER_SIZE_CONTIGUOUS:
        raise Cpm68kError(f"buffer too short ({len(data)} B < {HEADER_SIZE_CONTIGUOUS} B)")
    magic, tlen, dlen, blen, slen, reserved, tbase, reloc_flag = struct.unpack_from(">HIIIIIIH", data, 0)
    if magic == MAGIC_CONTIGUOUS:
        contiguous = True
        hdr_sz = HEADER_SIZE_CONTIGUOUS
        dbase = tbase + tlen
        bbase = dbase + dlen
    elif magic == MAGIC_NONCONTIGUOUS:
        if len(data) < HEADER_SIZE_NONCONTIGUOUS:
            raise Cpm68kError(f"0x601B header truncated ({len(data)} B < {HEADER_SIZE_NONCONTIGUOUS} B)")
        contiguous = False
        hdr_sz = HEADER_SIZE_NONCONTIGUOUS
        dbase, bbase = struct.unpack_from(">II", data, 28)
    else:
        raise Cpm68kError(f"invalid CP/M-68K magic 0x{magic:04x} (expected 0x601A or 0x601B)")

    warnings: list[str] = []
    if reserved != 0:
        warnings.append(f"non-zero reserved header longword: 0x{reserved:08x}")
    if any(v > MAX_SEGMENT_BYTES for v in (tlen, dlen, blen, slen)):
        raise Cpm68kError("segment length exceeds 16 MiB safety cap")
    if (tlen & 1) or (dlen & 1):
        raise Cpm68kError(f"odd TEXT ({tlen}) or DATA ({dlen}) length violates MC68000 word alignment")
    if slen % SYMBOL_ENTRY_SIZE != 0:
        raise Cpm68kError(f"symbol table size {slen} is not a multiple of {SYMBOL_ENTRY_SIZE}")

    text_off = hdr_sz
    data_off = text_off + tlen
    sym_off = data_off + dlen
    reloc_off = sym_off + slen
    if reloc_off > len(data):
        raise Cpm68kError(
            f"truncated image: need {reloc_off} B for header+text+data+symbols, got {len(data)} B"
        )

    text = data[text_off:data_off]
    seg_data = data[data_off:sym_off]

    symbols: list[Cpm68kSymbol] = []
    for idx in range(slen // SYMBOL_ENTRY_SIZE):
        off = sym_off + idx * SYMBOL_ENTRY_SIZE
        raw_name = data[off : off + 8]
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace").rstrip()
        sym_type, val = struct.unpack_from(">HI", data, off + 8)
        symbols.append(Cpm68kSymbol(idx, name, sym_type, _decode_symbol_flags(sym_type), val))

    has_reloc = reloc_flag == 0
    relocations: list[Cpm68kReloc] = []
    if has_reloc:
        total_words = (tlen + dlen) // 2
        reloc_bytes_needed = total_words * 2
        if reloc_off + reloc_bytes_needed > len(data):
            raise Cpm68kError(
                f"truncated relocation table: need {reloc_bytes_needed} B at 0x{reloc_off:x}, "
                f"available {len(data) - reloc_off} B"
            )
        for widx in range(total_words):
            rw = struct.unpack_from(">H", data, reloc_off + widx * 2)[0]
            kind = rw & 0x7
            sym_idx = (rw >> 3) if kind == 4 else None
            byte_off = widx * 2
            seg_name = "TEXT" if byte_off < tlen else "DATA"
            relocations.append(
                Cpm68kReloc(
                    word_index=widx,
                    segment=seg_name,
                    offset_in_image=byte_off,
                    raw_word=rw,
                    kind_code=kind,
                    kind_name=RELOC_KIND_NAMES.get(kind, f"UNK_{kind}"),
                    symbol_index=sym_idx,
                )
            )
        trailing = len(data) - (reloc_off + reloc_bytes_needed)
        if trailing > 127:
            warnings.append(f"{trailing} trailing bytes after relocation table (beyond 128-byte CP/M record pad)")

    return Cpm68kImage(
        source=source,
        sha256=hashlib.sha256(data).hexdigest(),
        sha384=hashlib.sha384(data).hexdigest(),
        magic=magic,
        contiguous=contiguous,
        header_size=hdr_sz,
        tlen=tlen,
        dlen=dlen,
        blen=blen,
        slen=slen,
        reserved=reserved,
        tbase=tbase,
        dbase=dbase,
        bbase=bbase,
        reloc_flag=reloc_flag,
        has_reloc=has_reloc,
        text=text,
        data=seg_data,
        symbols=tuple(symbols),
        relocations=tuple(relocations),
        warnings=tuple(warnings),
    )


_IMM_D0_RE = re.compile(r"#(?:\$([0-9a-fA-F]+)|0x([0-9a-fA-F]+)|(-?\d+))\s*,\s*d0\b")
_TRAP_NUM_RE = re.compile(r"#(?:\$([0-9a-fA-F]+)|0x([0-9a-fA-F]+)|(\d+))")


def disassemble_cpm68k(img: Cpm68kImage, *, limit: int = 200) -> dict[str, object]:
    """Disassemble MC68000 TEXT segment with optional Capstone and annotate TRAP #2/#3 calls."""
    try:
        import capstone  # type: ignore[import-not-found]
    except Exception as exc:  # pragma: no cover
        return {"available": False, "error": f"capstone unavailable: {exc}", "instructions": []}

    md = capstone.Cs(capstone.CS_ARCH_M68K, capstone.CS_MODE_M68K_000)
    insns: list[dict[str, object]] = []
    traps: list[dict[str, object]] = []
    last_d0: int | None = None

    for insn in md.disasm(img.text, img.tbase):
        mnem = insn.mnemonic.lower()
        op = insn.op_str.lower()
        note = ""
        if mnem in ("move.w", "move.l", "moveq", "clr.w", "clr.l"):
            if mnem.startswith("clr") and "d0" in op:
                last_d0 = 0
            else:
                m = _IMM_D0_RE.search(op)
                if m:
                    if m.group(1):
                        last_d0 = int(m.group(1), 16)
                    elif m.group(2):
                        last_d0 = int(m.group(2), 16)
                    else:
                        last_d0 = int(m.group(3))
        elif mnem == "trap":
            tm = _TRAP_NUM_RE.search(op)
            tnum = None
            if tm:
                if tm.group(1):
                    tnum = int(tm.group(1), 16)
                elif tm.group(2):
                    tnum = int(tm.group(2), 16)
                else:
                    tnum = int(tm.group(3))
            if tnum == 2:
                fn_name = CPM68K_BDOS_NAMES.get(last_d0, "UNKNOWN_BDOS") if last_d0 is not None else "DYNAMIC_D0"
                note = f"BDOS TRAP #2 -> D0={last_d0} ({fn_name})"
                traps.append({"addr": f"0x{insn.address:08x}", "trap": 2, "kind": "BDOS", "d0": last_d0, "name": fn_name})
            elif tnum == 3:
                fn_name = CPM68K_BIOS_NAMES.get(last_d0, "UNKNOWN_BIOS") if last_d0 is not None else "DYNAMIC_D0"
                note = f"BIOS TRAP #3 -> D0={last_d0} ({fn_name})"
                traps.append({"addr": f"0x{insn.address:08x}", "trap": 3, "kind": "BIOS", "d0": last_d0, "name": fn_name})
        insns.append(
            {
                "addr": f"0x{insn.address:08x}",
                "bytes": insn.bytes.hex(),
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
                "note": note,
            }
        )
        if len(insns) >= limit:
            break

    return {
        "available": True,
        "arch": "m68k-000",
        "tbase": f"0x{img.tbase:08x}",
        "instruction_count": len(insns),
        "trap_calls": traps,
        "instructions": insns,
    }
