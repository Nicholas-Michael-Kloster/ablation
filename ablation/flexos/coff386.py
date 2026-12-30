"""Pure-stdlib parser for 1987 Digital Research FlexOS 386 COFF binaries."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import struct

COFF_I386_MAGIC = 0x014C
COFF_FILHDR_SIZE = 20
COFF_AOUTHDR_STD_SIZE = 28
COFF_EXTHDR_FLEXOS_SIZE = 36
COFF_SCNHDR_SIZE = 40
COFF_RELOC_SIZE = 10
COFF_SYMENT_SIZE = 18
PAGE_SIZE = 4096

AOUTHDR_OMAGIC = 0x0107
AOUTHDR_NMAGIC = 0x0108
AOUTHDR_ZMAGIC = 0x010B
AOUTHDR_FASTLOAD_MAGIC = 0x01C0  # Octal 0700: FlexOS 386 Fast Program Load

AOUTHDR_MAGIC_NAMES: dict[int, str] = {
    AOUTHDR_OMAGIC: "OMAGIC_0407",
    AOUTHDR_NMAGIC: "NMAGIC_0410",
    AOUTHDR_ZMAGIC: "ZMAGIC_0413",
    AOUTHDR_FASTLOAD_MAGIC: "FLEXOS_FASTLOAD_0700",
}

FILE_FLAG_NAMES: tuple[tuple[int, str], ...] = (
    (0x0001, "F_RELFLG"),
    (0x0002, "F_EXEC"),
    (0x0004, "F_LNNO"),
    (0x0008, "F_LSYMS"),
    (0x0010, "F_MINMAL"),
    (0x0020, "F_UPDATE"),
    (0x0040, "F_SWABD"),
    (0x0080, "F_AR16WR"),
    (0x0100, "F_AR32WR"),
    (0x0200, "F_AR32W"),
    (0x0400, "F_PATCH"),
    (0x1000, "F_NODF"),
)

SECTION_FLAG_NAMES: tuple[tuple[int, str], ...] = (
    (0x00000001, "STYP_DSECT"),
    (0x00000002, "STYP_NOLOAD"),
    (0x00000004, "STYP_GROUP"),
    (0x00000008, "STYP_PAD"),
    (0x00000010, "STYP_COPY"),
    (0x00000020, "STYP_TEXT"),
    (0x00000040, "STYP_DATA"),
    (0x00000080, "STYP_BSS"),
    (0x00000200, "STYP_INFO"),
    (0x00000400, "STYP_OVER"),
    (0x00000800, "STYP_LIB"),
)

STYP_BSS = 0x00000080
STYP_NOLOAD = 0x00000002

MAX_SECTIONS = 1024
MAX_RELOCS_PER_SECTION = 500_000
MAX_TOTAL_RELOCS = 1_000_000
MAX_SYMBOLS = 1_000_000
MAX_STRING_TABLE_BYTES = 64 * 1024 * 1024

_FILHDR_STRUCT = struct.Struct("<HHIIIHH")
_AOUTHDR_STD_STRUCT = struct.Struct("<HHIIIIII")
_EXTHDR_FLEXOS_STRUCT = struct.Struct("<HHIIIIIIII")
_SCNHDR_STRUCT = struct.Struct("<8sIIIIIIHHI")
_RELOC_STRUCT = struct.Struct("<IIH")
_SYMENT_STRUCT = struct.Struct("<8sIhHBB")

_REJECT_PREFIXES = (
    b"MZ",
    b"\x7fELF",
    b"\xca\xfe\xba\xbe",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"hsqs",
    b"PK\x03\x04",
    b"IMD ",
)


class FlexOsCoff386Error(ValueError):
    """Raised when an input buffer is not a valid FlexOS 386 COFF binary."""


def align_4096(value: int) -> int:
    """Round a non-negative byte offset up to the next 4 KiB page boundary."""
    if not isinstance(value, int) or value < 0:
        raise FlexOsCoff386Error(f"Page alignment requires non-negative integer, got {value!r}")
    return ((value + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE


def _decode_flags(value: int, table: tuple[tuple[int, str], ...]) -> tuple[str, ...]:
    return tuple(name for bit, name in table if (value & bit) != 0)


@dataclass(frozen=True)
class Coff386FileHeader:
    f_magic: int
    f_nscns: int
    f_timdat: int
    f_symptr: int
    f_nsyms: int
    f_opthdr: int
    f_flags: int
    flag_names: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        ts_iso = datetime.fromtimestamp(self.f_timdat, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "f_magic": f"0x{self.f_magic:04x}",
            "f_nscns": self.f_nscns,
            "f_timdat": self.f_timdat,
            "f_timdat_iso": ts_iso,
            "f_symptr": self.f_symptr,
            "f_nsyms": self.f_nsyms,
            "f_opthdr": self.f_opthdr,
            "f_flags": f"0x{self.f_flags:04x}",
            "flag_names": list(self.flag_names),
        }


@dataclass(frozen=True)
class Coff386OptionalHeader:
    magic: int
    magic_name: str
    vstamp: int
    tsize: int
    dsize: int
    bsize: int
    entry: int
    text_start: int
    data_start: int
    res: int
    stk_size: int
    is_flexos_exthdr: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "magic": f"0x{self.magic:04x}",
            "magic_name": self.magic_name,
            "vstamp": self.vstamp,
            "tsize": self.tsize,
            "tsize_hex": f"0x{self.tsize:x}",
            "dsize": self.dsize,
            "dsize_hex": f"0x{self.dsize:x}",
            "bsize": self.bsize,
            "bsize_hex": f"0x{self.bsize:x}",
            "entry": self.entry,
            "entry_hex": f"0x{self.entry:x}",
            "text_start": self.text_start,
            "text_start_hex": f"0x{self.text_start:x}",
            "data_start": self.data_start,
            "data_start_hex": f"0x{self.data_start:x}",
            "res": self.res,
            "res_hex": f"0x{self.res:x}",
            "stk_size": self.stk_size,
            "stk_size_hex": f"0x{self.stk_size:x}",
            "is_flexos_exthdr": self.is_flexos_exthdr,
        }


@dataclass(frozen=True)
class Coff386FastLoadCheck:
    """Theorem T6 FlexOS 386 COFF 0x01C0 Fast-Load 4 KiB page-alignment verification."""

    applicable: bool
    fast_load_aligned: bool
    text_start: int
    tsize: int
    text_end_aligned: int
    stk_size: int
    stk_size_aligned: int
    expected_data_start: int
    actual_data_start: int
    residual_bytes: int
    text_page_aligned: bool
    stack_nonzero: bool
    pages_disjoint: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "applicable": self.applicable,
            "fast_load_aligned": self.fast_load_aligned,
            "text_start": f"0x{self.text_start:x}",
            "tsize": f"0x{self.tsize:x}",
            "text_end_aligned": f"0x{self.text_end_aligned:x}",
            "stk_size": f"0x{self.stk_size:x}",
            "stk_size_aligned": f"0x{self.stk_size_aligned:x}",
            "expected_data_start": f"0x{self.expected_data_start:x}",
            "actual_data_start": f"0x{self.actual_data_start:x}",
            "residual_bytes": self.residual_bytes,
            "text_page_aligned": self.text_page_aligned,
            "stack_nonzero": self.stack_nonzero,
            "pages_disjoint": self.pages_disjoint,
            "formula": "align_4096(text_start + tsize) + align_4096(stk_size) == data_start",
        }


@dataclass(frozen=True)
class Coff386Relocation:
    vaddr: int
    symndx: int
    rtype: int

    def to_dict(self) -> dict[str, object]:
        return {
            "vaddr": f"0x{self.vaddr:x}",
            "symndx": self.symndx,
            "rtype": self.rtype,
        }


@dataclass(frozen=True)
class Coff386Section:
    index: int
    name: str
    paddr: int
    vaddr: int
    size: int
    scnptr: int
    relptr: int
    lnnoptr: int
    nreloc: int
    nlnno: int
    flags: int
    flag_names: tuple[str, ...]
    relocations: tuple[Coff386Relocation, ...]

    def to_dict(self, *, include_relocations: bool = False) -> dict[str, object]:
        payload: dict[str, object] = {
            "index": self.index,
            "name": self.name,
            "paddr": f"0x{self.paddr:x}",
            "vaddr": f"0x{self.vaddr:x}",
            "size": self.size,
            "size_hex": f"0x{self.size:x}",
            "scnptr": f"0x{self.scnptr:x}",
            "relptr": f"0x{self.relptr:x}",
            "lnnoptr": f"0x{self.lnnoptr:x}",
            "nreloc": self.nreloc,
            "nlnno": self.nlnno,
            "flags": f"0x{self.flags:08x}",
            "flag_names": list(self.flag_names),
        }
        if include_relocations:
            payload["relocations"] = [r.to_dict() for r in self.relocations]
        return payload


@dataclass(frozen=True)
class Coff386Symbol:
    index: int
    name: str
    value: int
    scnum: int
    sym_type: int
    sclass: int
    numaux: int

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "name": self.name,
            "value": f"0x{self.value:x}",
            "scnum": self.scnum,
            "sym_type": self.sym_type,
            "sclass": self.sclass,
            "numaux": self.numaux,
        }


@dataclass(frozen=True)
class Coff386Image:
    source: str
    sha256: str
    size_bytes: int
    file_header: Coff386FileHeader
    optional_header: Coff386OptionalHeader | None
    fast_load: Coff386FastLoadCheck
    sections: tuple[Coff386Section, ...]
    symbols: tuple[Coff386Symbol, ...]
    string_table_size: int

    @property
    def fast_load_aligned(self) -> bool:
        return self.fast_load.fast_load_aligned

    def to_dict(self, *, include_details: bool = False) -> dict[str, object]:
        total_relocs = sum(len(s.relocations) for s in self.sections)
        payload: dict[str, object] = {
            "source": self.source,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "format": "FLEXOS_COFF386",
            "file_header": self.file_header.to_dict(),
            "optional_header": self.optional_header.to_dict() if self.optional_header else None,
            "fast_load": self.fast_load.to_dict(),
            "fast_load_aligned": self.fast_load.fast_load_aligned,
            "counts": {
                "sections": len(self.sections),
                "relocations": total_relocs,
                "symbols": len(self.symbols),
                "raw_symbol_slots": self.file_header.f_nsyms,
                "string_table_bytes": self.string_table_size,
            },
            "sections": [s.to_dict(include_relocations=include_details) for s in self.sections],
        }
        if include_details:
            payload["symbols"] = [sym.to_dict() for sym in self.symbols]
        return payload


def verify_fast_load_alignment(opt: Coff386OptionalHeader | None) -> Coff386FastLoadCheck:
    """Verify Theorem T6: align_4096(text_start + tsize) + align_4096(stk_size) == data_start."""
    if opt is None or not opt.is_flexos_exthdr or opt.magic != AOUTHDR_FASTLOAD_MAGIC:
        return Coff386FastLoadCheck(
            applicable=False,
            fast_load_aligned=False,
            text_start=opt.text_start if opt else 0,
            tsize=opt.tsize if opt else 0,
            text_end_aligned=0,
            stk_size=opt.stk_size if opt else 0,
            stk_size_aligned=0,
            expected_data_start=0,
            actual_data_start=opt.data_start if opt else 0,
            residual_bytes=0,
            text_page_aligned=False,
            stack_nonzero=False,
            pages_disjoint=False,
        )

    text_end_aligned = align_4096(opt.text_start + opt.tsize)
    stk_size_aligned = align_4096(opt.stk_size)
    expected_data_start = text_end_aligned + stk_size_aligned
    residual = opt.data_start - expected_data_start
    text_page_aligned = (opt.text_start % PAGE_SIZE) == 0
    stack_nonzero = opt.stk_size > 0
    # Pairwise disjoint 4 KiB page intervals: [text_start, text_end_aligned),
    # [text_end_aligned, expected_data_start), [data_start, align_4096(data_start + dsize)).
    pages_disjoint = (
        opt.text_start < text_end_aligned
        and text_end_aligned < expected_data_start
        and expected_data_start <= opt.data_start
    )
    aligned = (
        text_page_aligned
        and stack_nonzero
        and (residual == 0)
        and pages_disjoint
    )
    return Coff386FastLoadCheck(
        applicable=True,
        fast_load_aligned=aligned,
        text_start=opt.text_start,
        tsize=opt.tsize,
        text_end_aligned=text_end_aligned,
        stk_size=opt.stk_size,
        stk_size_aligned=stk_size_aligned,
        expected_data_start=expected_data_start,
        actual_data_start=opt.data_start,
        residual_bytes=residual,
        text_page_aligned=text_page_aligned,
        stack_nonzero=stack_nonzero,
        pages_disjoint=pages_disjoint,
    )


def _read_string_table_name(strtab: bytes, offset: int) -> str:
    if offset < 4 or offset >= len(strtab):
        raise FlexOsCoff386Error(
            f"COFF string table offset {offset} out of bounds (table size {len(strtab)})"
        )
    end = strtab.find(b"\x00", offset)
    if end == -1:
        end = len(strtab)
    return strtab[offset:end].decode("ascii", errors="replace")


def _decode_name8(raw_name: bytes, strtab: bytes | None) -> str:
    if len(raw_name) != 8:
        raise FlexOsCoff386Error("Expected 8-byte COFF name field")
    zeroes, str_off = struct.unpack("<II", raw_name)
    if zeroes == 0 and strtab is not None:
        return _read_string_table_name(strtab, str_off)
    return raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")


def is_flexos_coff386(data: bytes, *, total_size: int | None = None) -> bool:
    """Return True if *data* matches a valid 1987 FlexOS 386 COFF binary header."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return False
    actual_len = len(data) if total_size is None else total_size
    if len(data) < COFF_FILHDR_SIZE or actual_len < COFF_FILHDR_SIZE:
        return False
    head = bytes(data[: min(len(data), 512)])
    for prefix in _REJECT_PREFIXES:
        if head.startswith(prefix):
            return False

    f_magic, f_nscns, _timdat, f_symptr, f_nsyms, f_opthdr, _flags = _FILHDR_STRUCT.unpack_from(
        head, 0
    )
    if f_magic != COFF_I386_MAGIC:
        return False
    if f_nscns == 0 or f_nscns > MAX_SECTIONS:
        return False
    if f_opthdr not in (0, COFF_AOUTHDR_STD_SIZE, COFF_EXTHDR_FLEXOS_SIZE):
        return False

    scn_table_end = COFF_FILHDR_SIZE + f_opthdr + (f_nscns * COFF_SCNHDR_SIZE)
    if scn_table_end > actual_len:
        return False
    if f_nsyms > 0:
        if f_nsyms > MAX_SYMBOLS:
            return False
        if f_symptr < scn_table_end or f_symptr + (f_nsyms * COFF_SYMENT_SIZE) > actual_len:
            return False

    if f_opthdr in (COFF_AOUTHDR_STD_SIZE, COFF_EXTHDR_FLEXOS_SIZE):
        if len(head) < COFF_FILHDR_SIZE + f_opthdr:
            return False
        aout_magic = struct.unpack_from("<H", head, COFF_FILHDR_SIZE)[0]
        if aout_magic not in AOUTHDR_MAGIC_NAMES:
            return False

    if len(head) >= COFF_FILHDR_SIZE + f_opthdr + COFF_SCNHDR_SIZE:
        raw_s0_name = head[COFF_FILHDR_SIZE + f_opthdr : COFF_FILHDR_SIZE + f_opthdr + 8]
        s0_name = raw_s0_name.split(b"\x00", 1)[0]
        if not s0_name or any(b < 0x20 or b >= 0x7F for b in s0_name):
            return False

    return True


def parse_coff386(data: bytes, source: str = "<bytes>") -> Coff386Image:
    """Parse an authentic 1987 FlexOS 386 COFF binary (strictly read-only and bounds-checked)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise FlexOsCoff386Error("Input must be bytes-like")
    buf = bytes(data)
    size_bytes = len(buf)
    if size_bytes < COFF_FILHDR_SIZE:
        raise FlexOsCoff386Error(
            f"Truncated COFF header ({size_bytes} < {COFF_FILHDR_SIZE} bytes) in {source}"
        )
    for prefix in _REJECT_PREFIXES:
        if buf.startswith(prefix):
            raise FlexOsCoff386Error(f"Input is not a COFF-386 binary (matched {prefix!r}) in {source}")

    f_magic, f_nscns, f_timdat, f_symptr, f_nsyms, f_opthdr, f_flags = _FILHDR_STRUCT.unpack_from(
        buf, 0
    )
    if f_magic != COFF_I386_MAGIC:
        raise FlexOsCoff386Error(
            f"Expected I386MAGIC 0x{COFF_I386_MAGIC:04x}, got 0x{f_magic:04x} in {source}"
        )
    if f_nscns > MAX_SECTIONS:
        raise FlexOsCoff386Error(f"Section count {f_nscns} exceeds limit {MAX_SECTIONS} in {source}")
    if f_opthdr not in (0, COFF_AOUTHDR_STD_SIZE, COFF_EXTHDR_FLEXOS_SIZE):
        raise FlexOsCoff386Error(
            f"Unsupported COFF optional header size {f_opthdr} (expected 0, 28, or 36) in {source}"
        )

    scn_table_off = COFF_FILHDR_SIZE + f_opthdr
    scn_table_end = scn_table_off + (f_nscns * COFF_SCNHDR_SIZE)
    if scn_table_end > size_bytes:
        raise FlexOsCoff386Error(
            f"COFF section table overflows image ({scn_table_end} > {size_bytes}) in {source}"
        )

    file_header = Coff386FileHeader(
        f_magic=f_magic,
        f_nscns=f_nscns,
        f_timdat=f_timdat,
        f_symptr=f_symptr,
        f_nsyms=f_nsyms,
        f_opthdr=f_opthdr,
        f_flags=f_flags,
        flag_names=_decode_flags(f_flags, FILE_FLAG_NAMES),
    )

    optional_header: Coff386OptionalHeader | None = None
    if f_opthdr == COFF_EXTHDR_FLEXOS_SIZE:
        (
            a_magic,
            vstamp,
            tsize,
            dsize,
            bsize,
            entry,
            text_start,
            data_start,
            res,
            stk_size,
        ) = _EXTHDR_FLEXOS_STRUCT.unpack_from(buf, COFF_FILHDR_SIZE)
        optional_header = Coff386OptionalHeader(
            magic=a_magic,
            magic_name=AOUTHDR_MAGIC_NAMES.get(a_magic, f"UNKNOWN_0x{a_magic:04x}"),
            vstamp=vstamp,
            tsize=tsize,
            dsize=dsize,
            bsize=bsize,
            entry=entry,
            text_start=text_start,
            data_start=data_start,
            res=res,
            stk_size=stk_size,
            is_flexos_exthdr=True,
        )
    elif f_opthdr == COFF_AOUTHDR_STD_SIZE:
        (
            a_magic,
            vstamp,
            tsize,
            dsize,
            bsize,
            entry,
            text_start,
            data_start,
        ) = _AOUTHDR_STD_STRUCT.unpack_from(buf, COFF_FILHDR_SIZE)
        optional_header = Coff386OptionalHeader(
            magic=a_magic,
            magic_name=AOUTHDR_MAGIC_NAMES.get(a_magic, f"UNKNOWN_0x{a_magic:04x}"),
            vstamp=vstamp,
            tsize=tsize,
            dsize=dsize,
            bsize=bsize,
            entry=entry,
            text_start=text_start,
            data_start=data_start,
            res=0,
            stk_size=0,
            is_flexos_exthdr=False,
        )

    # Parse symbol table + string table first so long section/symbol names can resolve.
    strtab: bytes | None = None
    string_table_size = 0
    symbols: list[Coff386Symbol] = []
    if f_nsyms > 0:
        if f_nsyms > MAX_SYMBOLS:
            raise FlexOsCoff386Error(
                f"Symbol count {f_nsyms} exceeds limit {MAX_SYMBOLS} in {source}"
            )
        sym_end = f_symptr + (f_nsyms * COFF_SYMENT_SIZE)
        if f_symptr == 0 or f_symptr < scn_table_end or sym_end > size_bytes:
            raise FlexOsCoff386Error(
                f"COFF symbol table out of bounds ({f_symptr}..{sym_end} vs {size_bytes}) in {source}"
            )
        if sym_end + 4 <= size_bytes:
            declared_strtab_sz = struct.unpack_from("<I", buf, sym_end)[0]
            if declared_strtab_sz < 4 or declared_strtab_sz > MAX_STRING_TABLE_BYTES:
                raise FlexOsCoff386Error(
                    f"Invalid COFF string table size {declared_strtab_sz} in {source}"
                )
            if sym_end + declared_strtab_sz > size_bytes:
                raise FlexOsCoff386Error(
                    f"COFF string table overflows image ({sym_end} + {declared_strtab_sz} > {size_bytes}) in {source}"
                )
            strtab = buf[sym_end : sym_end + declared_strtab_sz]
            string_table_size = declared_strtab_sz

        idx = 0
        while idx < f_nsyms:
            off = f_symptr + (idx * COFF_SYMENT_SIZE)
            raw_name, val, scnum, sym_type, sclass, numaux = _SYMENT_STRUCT.unpack_from(buf, off)
            if idx + 1 + numaux > f_nsyms:
                raise FlexOsCoff386Error(
                    f"COFF symbol {idx} numaux={numaux} overflows f_nsyms={f_nsyms} in {source}"
                )
            name = _decode_name8(raw_name, strtab)
            symbols.append(
                Coff386Symbol(
                    index=idx,
                    name=name,
                    value=val,
                    scnum=scnum,
                    sym_type=sym_type,
                    sclass=sclass,
                    numaux=numaux,
                )
            )
            idx += 1 + numaux

    sections: list[Coff386Section] = []
    total_relocs = 0
    for s_idx in range(f_nscns):
        off = scn_table_off + (s_idx * COFF_SCNHDR_SIZE)
        (
            raw_name,
            paddr,
            vaddr,
            scn_size,
            scnptr,
            relptr,
            lnnoptr,
            nreloc,
            nlnno,
            sflags,
        ) = _SCNHDR_STRUCT.unpack_from(buf, off)
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if name.startswith("/") and name[1:].isdigit() and strtab is not None:
            name = _read_string_table_name(strtab, int(name[1:]))

        is_uninitialized = bool(sflags & (STYP_BSS | STYP_NOLOAD)) or name == ".bss"
        if scnptr > 0 and scn_size > 0 and not is_uninitialized:
            if scnptr + scn_size > size_bytes:
                raise FlexOsCoff386Error(
                    f"Section {s_idx} ({name!r}) payload overflows image "
                    f"({scnptr} + {scn_size} > {size_bytes}) in {source}"
                )

        if nreloc > MAX_RELOCS_PER_SECTION:
            raise FlexOsCoff386Error(
                f"Section {s_idx} ({name!r}) relocation count {nreloc} exceeds limit in {source}"
            )
        total_relocs += nreloc
        if total_relocs > MAX_TOTAL_RELOCS:
            raise FlexOsCoff386Error(
                f"Total relocation count exceeds limit {MAX_TOTAL_RELOCS} in {source}"
            )

        relocs: list[Coff386Relocation] = []
        if nreloc > 0:
            rel_end = relptr + (nreloc * COFF_RELOC_SIZE)
            if relptr == 0 or rel_end > size_bytes:
                raise FlexOsCoff386Error(
                    f"Section {s_idx} ({name!r}) relocation table out of bounds "
                    f"({relptr}..{rel_end} vs {size_bytes}) in {source}"
                )
            for r_idx in range(nreloc):
                rvaddr, rsymndx, rtype = _RELOC_STRUCT.unpack_from(
                    buf, relptr + (r_idx * COFF_RELOC_SIZE)
                )
                relocs.append(Coff386Relocation(vaddr=rvaddr, symndx=rsymndx, rtype=rtype))

        sections.append(
            Coff386Section(
                index=s_idx,
                name=name,
                paddr=paddr,
                vaddr=vaddr,
                size=scn_size,
                scnptr=scnptr,
                relptr=relptr,
                lnnoptr=lnnoptr,
                nreloc=nreloc,
                nlnno=nlnno,
                flags=sflags,
                flag_names=_decode_flags(sflags, SECTION_FLAG_NAMES),
                relocations=tuple(relocs),
            )
        )

    fast_load = verify_fast_load_alignment(optional_header)
    return Coff386Image(
        source=source,
        sha256=hashlib.sha256(buf).hexdigest(),
        size_bytes=size_bytes,
        file_header=file_header,
        optional_header=optional_header,
        fast_load=fast_load,
        sections=tuple(sections),
        symbols=tuple(symbols),
        string_table_size=string_table_size,
    )


def read_coff386(path: str | Path) -> Coff386Image:
    """Read and parse a FlexOS 386 COFF binary from disk."""
    p = Path(path)
    return parse_coff386(p.read_bytes(), source=str(p))
