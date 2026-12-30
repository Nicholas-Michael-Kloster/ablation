"""Pure-stdlib Intel OMF-86 .OBJ record walker and DRI LIB-86 .L86 library inspector."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct

OMF_THEADR = 0x80
OMF_LHEADR = 0x82
OMF_COMENT = 0x88
OMF_MODEND = 0x8A
OMF_MODEND32 = 0x8B
OMF_EXTDEF = 0x8C
OMF_TYPDEF = 0x8E
OMF_PUBDEF = 0x90
OMF_PUBDEF32 = 0x91
OMF_LOCSYM = 0x92
OMF_LINNUM = 0x94
OMF_LNAMES = 0x96
OMF_SEGDEF = 0x98
OMF_SEGDEF32 = 0x99
OMF_GRPDEF = 0x9A
OMF_FIXUPP = 0x9C
OMF_FIXUPP32 = 0x9D
OMF_LEDATA = 0xA0
OMF_LEDATA32 = 0xA1
OMF_LIDATA = 0xA2
OMF_LIDATA32 = 0xA3
OMF_LIBHED = 0xA4
OMF_LIBNAM = 0xA6
OMF_LIBLOC = 0xA8
OMF_LIBDIC = 0xAA

OMF_RECORD_NAMES: dict[int, str] = {
    0x80: "THEADR",
    0x82: "LHEADR",
    0x88: "COMENT",
    0x8A: "MODEND",
    0x8B: "MODEND32",
    0x8C: "EXTDEF",
    0x8E: "TYPDEF",
    0x90: "PUBDEF",
    0x91: "PUBDEF32",
    0x92: "LOCSYM",
    0x94: "LINNUM",
    0x95: "LINNUM32",
    0x96: "LNAMES",
    0x98: "SEGDEF",
    0x99: "SEGDEF32",
    0x9A: "GRPDEF",
    0x9C: "FIXUPP",
    0x9D: "FIXUPP32",
    0xA0: "LEDATA",
    0xA1: "LEDATA32",
    0xA2: "LIDATA",
    0xA3: "LIDATA32",
    0xA4: "LIBHED",
    0xA6: "LIBNAM",
    0xA8: "LIBLOC",
    0xAA: "LIBDIC",
    0xB0: "COMDEF",
    0xB2: "BAKPAT",
    0xB4: "LEXTDEF",
    0xB6: "LPUBDEF",
    0xB8: "LCOMDEF",
    0xBC: "CEXTDEF",
    0xC2: "COMDAT",
    0xC6: "ALIAS",
}

MAX_OMF_RECORDS = 200_000
MAX_L86_MODULES = 10_000


class FlexOsOmf86Error(ValueError):
    """Raised when an input is not a valid Intel OMF-86 .OBJ or DRI LIB-86 .L86 file."""


@dataclass(frozen=True)
class Omf86Record:
    index: int
    offset: int
    rec_type: int
    rec_name: str
    rec_length: int
    checksum_byte: int
    checksum_valid: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "offset": self.offset,
            "rec_type": f"0x{self.rec_type:02x}",
            "rec_name": self.rec_name,
            "rec_length": self.rec_length,
            "checksum_byte": f"0x{self.checksum_byte:02x}",
            "checksum_valid": self.checksum_valid,
        }


@dataclass(frozen=True)
class Omf86Comment:
    comment_type: int
    comment_class: int
    text: str
    raw_hex: str

    def to_dict(self) -> dict[str, object]:
        return {
            "comment_type": f"0x{self.comment_type:02x}",
            "comment_class": f"0x{self.comment_class:02x}",
            "text": self.text,
            "raw_hex": self.raw_hex,
        }


@dataclass(frozen=True)
class Omf86Segment:
    index: int
    acbp: int
    length_bytes: int
    name: str
    class_name: str
    overlay_name: str

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "acbp": f"0x{self.acbp:02x}",
            "length_bytes": self.length_bytes,
            "name": self.name,
            "class_name": self.class_name,
            "overlay_name": self.overlay_name,
        }


@dataclass(frozen=True)
class Omf86Group:
    index: int
    name: str
    segment_indices: tuple[int, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "name": self.name,
            "segment_indices": list(self.segment_indices),
        }


@dataclass(frozen=True)
class Omf86PublicSymbol:
    name: str
    group_index: int
    segment_index: int
    offset: int
    type_index: int

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "group_index": self.group_index,
            "segment_index": self.segment_index,
            "offset": f"0x{self.offset:04x}",
            "type_index": self.type_index,
        }


@dataclass(frozen=True)
class Omf86Module:
    source: str
    sha256: str
    size_bytes: int
    parsed_bytes: int
    module_name: str
    comments: tuple[Omf86Comment, ...]
    lnames: tuple[str, ...]
    segments: tuple[Omf86Segment, ...]
    groups: tuple[Omf86Group, ...]
    externals: tuple[str, ...]
    publics: tuple[Omf86PublicSymbol, ...]
    ledata_count: int
    ledata_bytes: int
    fixupp_count: int
    reached_modend: bool
    is_main_module: bool
    has_start_address: bool
    record_counts: dict[str, int]
    checksum_errors: tuple[int, ...]
    records: tuple[Omf86Record, ...]

    @property
    def all_checksums_valid(self) -> bool:
        return len(self.checksum_errors) == 0

    def to_dict(self, *, include_records: bool = False) -> dict[str, object]:
        payload: dict[str, object] = {
            "source": self.source,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "parsed_bytes": self.parsed_bytes,
            "format": "OMF86_OBJ",
            "module_name": self.module_name,
            "reached_modend": self.reached_modend,
            "is_main_module": self.is_main_module,
            "has_start_address": self.has_start_address,
            "all_checksums_valid": self.all_checksums_valid,
            "checksum_error_indices": list(self.checksum_errors),
            "counts": {
                "records": len(self.records),
                "comments": len(self.comments),
                "lnames": len(self.lnames),
                "segments": len(self.segments),
                "groups": len(self.groups),
                "externals": len(self.externals),
                "publics": len(self.publics),
                "ledata_records": self.ledata_count,
                "ledata_bytes": self.ledata_bytes,
                "fixupp_records": self.fixupp_count,
                "checksum_errors": len(self.checksum_errors),
            },
            "record_counts": dict(self.record_counts),
            "comments": [c.to_dict() for c in self.comments],
            "segments": [s.to_dict() for s in self.segments],
            "groups": [g.to_dict() for g in self.groups],
            "externals": list(self.externals),
            "publics": [p.to_dict() for p in self.publics],
        }
        if include_records:
            payload["lnames"] = list(self.lnames)
            payload["records"] = [r.to_dict() for r in self.records]
        return payload


@dataclass(frozen=True)
class L86ModuleEntry:
    index: int
    libnam_name: str
    file_offset: int
    dict_symbols: tuple[str, ...]
    module: Omf86Module

    def to_dict(self, *, include_module_records: bool = False) -> dict[str, object]:
        return {
            "index": self.index,
            "libnam_name": self.libnam_name,
            "file_offset": self.file_offset,
            "dict_symbol_count": len(self.dict_symbols),
            "dict_symbols": list(self.dict_symbols),
            "module": self.module.to_dict(include_records=include_module_records),
        }


@dataclass(frozen=True)
class L86Library:
    source: str
    sha256: str
    size_bytes: int
    declared_module_count: int
    dict_block: int
    dict_byte_offset: int
    dict_file_offset: int
    header_checksum_valid: bool
    has_libnam: bool
    has_libloc: bool
    has_libdic: bool
    modules: tuple[L86ModuleEntry, ...]
    checksum_errors: int

    def to_dict(self, *, include_details: bool = False) -> dict[str, object]:
        total_dict_syms = sum(len(m.dict_symbols) for m in self.modules)
        total_pub_syms = sum(len(m.module.publics) for m in self.modules)
        compilers = sorted(
            {
                c.text
                for m in self.modules
                for c in m.module.comments
                if c.text
            }
        )
        payload: dict[str, object] = {
            "source": self.source,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "format": "DRI_LIB86_L86",
            "declared_module_count": self.declared_module_count,
            "parsed_module_count": len(self.modules),
            "dict_block": self.dict_block,
            "dict_byte_offset": self.dict_byte_offset,
            "dict_file_offset": self.dict_file_offset,
            "header_checksum_valid": self.header_checksum_valid,
            "directory_records": {
                "libnam_0xa6": self.has_libnam,
                "libloc_0xa8": self.has_libloc,
                "libdic_0xaa": self.has_libdic,
            },
            "counts": {
                "modules": len(self.modules),
                "dict_symbols": total_dict_syms,
                "public_symbols": total_pub_syms,
                "checksum_errors": self.checksum_errors,
            },
            "compiler_comments": compilers,
            "module_names": [m.libnam_name or m.module.module_name for m in self.modules],
        }
        if include_details:
            payload["modules"] = [m.to_dict(include_module_records=False) for m in self.modules]
        else:
            payload["module_inventory"] = [
                {
                    "index": m.index,
                    "name": m.libnam_name or m.module.module_name,
                    "theadr": m.module.module_name,
                    "file_offset": m.file_offset,
                    "publics": len(m.module.publics),
                    "externals": len(m.module.externals),
                    "dict_symbols": len(m.dict_symbols),
                    "ledata_bytes": m.module.ledata_bytes,
                    "checksums_valid": m.module.all_checksums_valid,
                }
                for m in self.modules
            ]
        return payload


def _read_omf_index(body: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(body):
        raise FlexOsOmf86Error("Truncated OMF index field")
    first = body[pos]
    if first & 0x80:
        if pos + 1 >= len(body):
            raise FlexOsOmf86Error("Truncated 2-byte OMF index field")
        val = ((first & 0x7F) << 8) | body[pos + 1]
        return val, pos + 2
    return first, pos + 1


def _read_len_str(body: bytes, pos: int) -> tuple[str, int]:
    if pos >= len(body):
        raise FlexOsOmf86Error("Truncated OMF length-prefixed string")
    ln = body[pos]
    pos += 1
    if pos + ln > len(body):
        raise FlexOsOmf86Error(f"OMF string length {ln} overflows record body ({len(body) - pos} left)")
    text = body[pos : pos + ln].decode("ascii", errors="replace")
    return text, pos + ln


def _resolve_lname(lnames: list[str], idx: int) -> str:
    if idx == 0:
        return ""
    if 1 <= idx <= len(lnames):
        return lnames[idx - 1]
    return f"<lname#{idx}>"


def _is_printable_ascii(blob: bytes) -> bool:
    return bool(blob) and all(0x20 <= b < 0x7F for b in blob)


def is_omf86_obj(data: bytes) -> bool:
    """Return True if *data* begins with a valid Intel OMF-86 THEADR/LHEADR record."""
    if not isinstance(data, (bytes, bytearray, memoryview)) or len(data) < 5:
        return False
    buf = bytes(data)
    rec_type = buf[0]
    if rec_type not in (OMF_THEADR, OMF_LHEADR):
        return False
    rec_len = struct.unpack_from("<H", buf, 1)[0]
    if rec_len < 2 or 3 + rec_len > len(buf):
        return False
    if (sum(buf[: 3 + rec_len]) & 0xFF) != 0:
        return False
    name_len = buf[3]
    if 1 + name_len != rec_len - 1:
        return False
    name_bytes = buf[4 : 4 + name_len]
    return _is_printable_ascii(name_bytes)


def is_l86_library(data: bytes) -> bool:
    """Return True if *data* begins with a valid DRI LIB-86 (0xA4 LIBHED) header."""
    if not isinstance(data, (bytes, bytearray, memoryview)) or len(data) < 10:
        return False
    buf = bytes(data)
    if buf[0] != OMF_LIBHED:
        return False
    rec_len = struct.unpack_from("<H", buf, 1)[0]
    if rec_len != 7:
        return False
    if (sum(buf[:10]) & 0xFF) != 0:
        return False
    mod_count, dict_blk, dict_off = struct.unpack_from("<HHH", buf, 3)
    if mod_count == 0 or mod_count > MAX_L86_MODULES:
        return False
    dict_pos = dict_blk * 128 + dict_off
    if dict_pos < 10 or dict_pos > len(buf):
        return False
    return True


def _parse_omf86_at(
    buf: bytes,
    start_offset: int,
    end_limit: int,
    source: str,
    *,
    strict_checksums: bool = False,
) -> tuple[Omf86Module, int]:
    if start_offset >= end_limit or start_offset + 5 > end_limit:
        raise FlexOsOmf86Error(f"Truncated OMF-86 module at offset {start_offset} in {source}")
    if buf[start_offset] not in (OMF_THEADR, OMF_LHEADR):
        raise FlexOsOmf86Error(
            f"Expected THEADR/LHEADR (0x80/0x82), got 0x{buf[start_offset]:02x} at offset {start_offset} in {source}"
        )

    pos = start_offset
    records: list[Omf86Record] = []
    record_counts: dict[str, int] = {}
    checksum_errors: list[int] = []
    module_name = ""
    comments: list[Omf86Comment] = []
    lnames: list[str] = []
    segments: list[Omf86Segment] = []
    groups: list[Omf86Group] = []
    externals: list[str] = []
    publics: list[Omf86PublicSymbol] = []
    ledata_count = 0
    ledata_bytes = 0
    fixupp_count = 0
    reached_modend = False
    is_main_module = False
    has_start_address = False

    while pos < end_limit:
        if len(records) >= MAX_OMF_RECORDS:
            raise FlexOsOmf86Error(f"OMF record count exceeds limit {MAX_OMF_RECORDS} in {source}")
        rec_type = buf[pos]
        if rec_type == 0x1A:
            break
        if pos + 3 > end_limit:
            raise FlexOsOmf86Error(
                f"Truncated OMF record header at offset {pos}/{end_limit} in {source}"
            )
        rec_len = struct.unpack_from("<H", buf, pos + 1)[0]
        if rec_len < 1 or pos + 3 + rec_len > end_limit:
            raise FlexOsOmf86Error(
                f"OMF record 0x{rec_type:02x} at offset {pos} length {rec_len} overflows {end_limit} in {source}"
            )

        rec_slice = buf[pos : pos + 3 + rec_len]
        body = rec_slice[3:-1]
        cksum_byte = rec_slice[-1]
        cksum_valid = (sum(rec_slice) & 0xFF) == 0
        rec_idx = len(records)
        if not cksum_valid:
            checksum_errors.append(rec_idx)
            if strict_checksums:
                raise FlexOsOmf86Error(
                    f"OMF checksum mismatch on record #{rec_idx} (0x{rec_type:02x}) at offset {pos} in {source}"
                )

        rec_name = OMF_RECORD_NAMES.get(rec_type, f"REC_0x{rec_type:02X}")
        record_counts[rec_name] = record_counts.get(rec_name, 0) + 1
        records.append(
            Omf86Record(
                index=rec_idx,
                offset=pos,
                rec_type=rec_type,
                rec_name=rec_name,
                rec_length=rec_len,
                checksum_byte=cksum_byte,
                checksum_valid=cksum_valid,
            )
        )

        if rec_type in (OMF_THEADR, OMF_LHEADR):
            if body:
                module_name, _ = _read_len_str(body, 0)
        elif rec_type == OMF_COMENT:
            if len(body) >= 2:
                ctype, cclass = body[0], body[1]
                payload = body[2:]
                stripped = payload.rstrip(b"\x00 ")
                text = stripped.decode("ascii", errors="replace") if _is_printable_ascii(stripped) else ""
                comments.append(
                    Omf86Comment(
                        comment_type=ctype,
                        comment_class=cclass,
                        text=text,
                        raw_hex=payload.hex(),
                    )
                )
        elif rec_type == OMF_LNAMES:
            p = 0
            while p < len(body):
                name, p = _read_len_str(body, p)
                lnames.append(name)
        elif rec_type in (OMF_SEGDEF, OMF_SEGDEF32):
            if len(body) >= 3:
                acbp = body[0]
                align = (acbp >> 5) & 0x07
                p = 1
                if align == 0:
                    p += 3  # 2-byte frame + 1-byte offset
                if rec_type == OMF_SEGDEF32 and p + 4 <= len(body):
                    seg_len = struct.unpack_from("<I", body, p)[0]
                    p += 4
                elif p + 2 <= len(body):
                    seg_len = struct.unpack_from("<H", body, p)[0]
                    p += 2
                    if (acbp & 0x02) and seg_len == 0:
                        seg_len = 65536
                else:
                    seg_len = 0
                sname_idx, p = _read_omf_index(body, p) if p < len(body) else (0, p)
                cname_idx, p = _read_omf_index(body, p) if p < len(body) else (0, p)
                oname_idx, p = _read_omf_index(body, p) if p < len(body) else (0, p)
                segments.append(
                    Omf86Segment(
                        index=len(segments) + 1,
                        acbp=acbp,
                        length_bytes=seg_len,
                        name=_resolve_lname(lnames, sname_idx),
                        class_name=_resolve_lname(lnames, cname_idx),
                        overlay_name=_resolve_lname(lnames, oname_idx),
                    )
                )
        elif rec_type == OMF_GRPDEF:
            if body:
                gname_idx, p = _read_omf_index(body, 0)
                seg_idxs: list[int] = []
                while p < len(body):
                    tag = body[p]
                    p += 1
                    if tag == 0xFF and p < len(body):
                        sidx, p = _read_omf_index(body, p)
                        seg_idxs.append(sidx)
                    else:
                        break
                groups.append(
                    Omf86Group(
                        index=len(groups) + 1,
                        name=_resolve_lname(lnames, gname_idx),
                        segment_indices=tuple(seg_idxs),
                    )
                )
        elif rec_type == OMF_EXTDEF:
            p = 0
            while p < len(body):
                ename, p = _read_len_str(body, p)
                if p < len(body):
                    _tidx, p = _read_omf_index(body, p)
                externals.append(ename)
        elif rec_type in (OMF_PUBDEF, OMF_PUBDEF32):
            if len(body) >= 2:
                gidx, p = _read_omf_index(body, 0)
                sidx, p = _read_omf_index(body, p)
                if sidx == 0 and p + 2 <= len(body):
                    p += 2  # base frame
                off_sz = 4 if rec_type == OMF_PUBDEF32 else 2
                while p < len(body):
                    pname, p = _read_len_str(body, p)
                    if p + off_sz > len(body):
                        break
                    poff = struct.unpack_from("<I" if off_sz == 4 else "<H", body, p)[0]
                    p += off_sz
                    tidx = 0
                    if p < len(body):
                        tidx, p = _read_omf_index(body, p)
                    publics.append(
                        Omf86PublicSymbol(
                            name=pname,
                            group_index=gidx,
                            segment_index=sidx,
                            offset=poff,
                            type_index=tidx,
                        )
                    )
        elif rec_type in (OMF_LEDATA, OMF_LEDATA32):
            ledata_count += 1
            if body:
                _sidx, p = _read_omf_index(body, 0)
                hdr_off = 4 if rec_type == OMF_LEDATA32 else 2
                if p + hdr_off <= len(body):
                    ledata_bytes += len(body) - (p + hdr_off)
        elif rec_type in (OMF_FIXUPP, OMF_FIXUPP32):
            fixupp_count += 1
        elif rec_type in (OMF_MODEND, OMF_MODEND32):
            reached_modend = True
            if body:
                mtype = body[0]
                is_main_module = bool(mtype & 0x80)
                has_start_address = bool(mtype & 0x40)
            pos += 3 + rec_len
            break

        pos += 3 + rec_len

    module_slice = buf[start_offset:pos]
    mod = Omf86Module(
        source=source,
        sha256=hashlib.sha256(module_slice).hexdigest(),
        size_bytes=end_limit - start_offset,
        parsed_bytes=pos - start_offset,
        module_name=module_name,
        comments=tuple(comments),
        lnames=tuple(lnames),
        segments=tuple(segments),
        groups=tuple(groups),
        externals=tuple(externals),
        publics=tuple(publics),
        ledata_count=ledata_count,
        ledata_bytes=ledata_bytes,
        fixupp_count=fixupp_count,
        reached_modend=reached_modend,
        is_main_module=is_main_module,
        has_start_address=has_start_address,
        record_counts=dict(sorted(record_counts.items())),
        checksum_errors=tuple(checksum_errors),
        records=tuple(records),
    )
    return mod, pos


def parse_omf86_obj(
    data: bytes,
    source: str = "<bytes>",
    *,
    strict_checksums: bool = False,
) -> Omf86Module:
    """Parse an Intel OMF-86 .OBJ object module (pure stdlib, read-only, bounds-checked)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise FlexOsOmf86Error("Input must be bytes-like")
    buf = bytes(data)
    if len(buf) < 5:
        raise FlexOsOmf86Error(f"Truncated OMF-86 object ({len(buf)} bytes) in {source}")
    if buf[0] == OMF_LIBHED:
        raise FlexOsOmf86Error(
            f"Input {source} begins with DRI LIB-86 0xA4 header; use parse_l86_library()"
        )
    mod, _end = _parse_omf86_at(buf, 0, len(buf), source, strict_checksums=strict_checksums)
    # Use full-file SHA-256 for top-level .OBJ files.
    return Omf86Module(
        source=mod.source,
        sha256=hashlib.sha256(buf).hexdigest(),
        size_bytes=len(buf),
        parsed_bytes=mod.parsed_bytes,
        module_name=mod.module_name,
        comments=mod.comments,
        lnames=mod.lnames,
        segments=mod.segments,
        groups=mod.groups,
        externals=mod.externals,
        publics=mod.publics,
        ledata_count=mod.ledata_count,
        ledata_bytes=mod.ledata_bytes,
        fixupp_count=mod.fixupp_count,
        reached_modend=mod.reached_modend,
        is_main_module=mod.is_main_module,
        has_start_address=mod.has_start_address,
        record_counts=mod.record_counts,
        checksum_errors=mod.checksum_errors,
        records=mod.records,
    )


def read_omf86_obj(path: str | Path, *, strict_checksums: bool = False) -> Omf86Module:
    """Read and parse an Intel OMF-86 .OBJ file from disk."""
    p = Path(path)
    return parse_omf86_obj(p.read_bytes(), source=str(p), strict_checksums=strict_checksums)


def parse_l86_library(
    data: bytes,
    source: str = "<bytes>",
    *,
    strict_checksums: bool = False,
) -> L86Library:
    """Parse a DRI LIB-86 .L86 archive (0xA4 LIBHED + embedded OMF modules + 0xA6/0xA8/0xAA)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise FlexOsOmf86Error("Input must be bytes-like")
    buf = bytes(data)
    size_bytes = len(buf)
    if size_bytes < 10:
        raise FlexOsOmf86Error(f"Truncated LIB-86 header ({size_bytes} < 10 bytes) in {source}")
    if buf[0] != OMF_LIBHED:
        raise FlexOsOmf86Error(
            f"Expected DRI LIB-86 0xA4 LIBHED, got 0x{buf[0]:02x} in {source}"
        )

    rec_len = struct.unpack_from("<H", buf, 1)[0]
    if rec_len != 7:
        raise FlexOsOmf86Error(f"Unexpected LIBHED length {rec_len} (expected 7) in {source}")

    hdr_cksum_ok = (sum(buf[:10]) & 0xFF) == 0
    if strict_checksums and not hdr_cksum_ok:
        raise FlexOsOmf86Error(f"LIBHED checksum mismatch in {source}")

    mod_count, dict_blk, dict_off = struct.unpack_from("<HHH", buf, 3)
    if mod_count == 0 or mod_count > MAX_L86_MODULES:
        raise FlexOsOmf86Error(
            f"Invalid LIB-86 module count {mod_count} in {source}"
        )
    dict_pos = dict_blk * 128 + dict_off
    if dict_pos < 10 or dict_pos > size_bytes:
        raise FlexOsOmf86Error(
            f"LIB-86 directory offset {dict_pos} out of bounds (file size {size_bytes}) in {source}"
        )

    # Parse trailing LIBNAM (0xA6), LIBLOC (0xA8), LIBDIC (0xAA) if present at dict_pos.
    libnam_names: list[str] = []
    libloc_offsets: list[int] = []
    libdic_groups: list[tuple[str, ...]] = []
    has_libnam = False
    has_libloc = False
    has_libdic = False
    dir_cksum_errors = 0 if hdr_cksum_ok else 1

    dpos = dict_pos
    while dpos + 3 <= size_bytes:
        rt = buf[dpos]
        if rt == 0x1A:
            break
        rl = struct.unpack_from("<H", buf, dpos + 1)[0]
        if rl < 1 or dpos + 3 + rl > size_bytes:
            raise FlexOsOmf86Error(
                f"LIB-86 directory record 0x{rt:02x} overflows file at offset {dpos} in {source}"
            )
        rslice = buf[dpos : dpos + 3 + rl]
        if (sum(rslice) & 0xFF) != 0:
            dir_cksum_errors += 1
            if strict_checksums:
                raise FlexOsOmf86Error(
                    f"LIB-86 directory record 0x{rt:02x} checksum mismatch at offset {dpos} in {source}"
                )
        body = rslice[3:-1]
        if rt == OMF_LIBNAM:
            has_libnam = True
            p = 0
            while p < len(body):
                nm, p = _read_len_str(body, p)
                libnam_names.append(nm)
        elif rt == OMF_LIBLOC:
            has_libloc = True
            if len(body) % 4 != 0:
                raise FlexOsOmf86Error(f"Malformed LIBLOC body size {len(body)} in {source}")
            for i in range(0, len(body), 4):
                blk, boff = struct.unpack_from("<HH", body, i)
                libloc_offsets.append(blk * 128 + boff)
        elif rt == OMF_LIBDIC:
            has_libdic = True
            p = 0
            cur_group: list[str] = []
            while p < len(body):
                ln = body[p]
                p += 1
                if ln == 0:
                    libdic_groups.append(tuple(cur_group))
                    cur_group = []
                else:
                    if p + ln > len(body):
                        raise FlexOsOmf86Error(f"Truncated LIBDIC symbol in {source}")
                    cur_group.append(body[p : p + ln].decode("ascii", errors="replace"))
                    p += ln
            if cur_group:
                libdic_groups.append(tuple(cur_group))
        dpos += 3 + rl

    # Walk embedded OMF-86 modules sequentially from offset 10 up to dict_pos.
    modules: list[L86ModuleEntry] = []
    mpos = 10
    total_ck_errors = dir_cksum_errors
    for idx in range(mod_count):
        if mpos >= dict_pos:
            raise FlexOsOmf86Error(
                f"LIB-86 declared {mod_count} modules, reached dict_pos {dict_pos} at module {idx} in {source}"
            )
        mod_start = libloc_offsets[idx] if idx < len(libloc_offsets) else mpos
        if mod_start < 10 or mod_start >= dict_pos:
            raise FlexOsOmf86Error(
                f"LIB-86 module {idx} offset {mod_start} out of range 10..{dict_pos} in {source}"
            )
        mod_label = f"{source}#{idx}"
        mod, next_pos = _parse_omf86_at(
            buf, mod_start, dict_pos, mod_label, strict_checksums=strict_checksums
        )
        total_ck_errors += len(mod.checksum_errors)
        lib_name = libnam_names[idx] if idx < len(libnam_names) else mod.module_name
        dic_syms = libdic_groups[idx] if idx < len(libdic_groups) else ()
        modules.append(
            L86ModuleEntry(
                index=idx,
                libnam_name=lib_name,
                file_offset=mod_start,
                dict_symbols=dic_syms,
                module=mod,
            )
        )
        mpos = next_pos

    return L86Library(
        source=source,
        sha256=hashlib.sha256(buf).hexdigest(),
        size_bytes=size_bytes,
        declared_module_count=mod_count,
        dict_block=dict_blk,
        dict_byte_offset=dict_off,
        dict_file_offset=dict_pos,
        header_checksum_valid=hdr_cksum_ok,
        has_libnam=has_libnam,
        has_libloc=has_libloc,
        has_libdic=has_libdic,
        modules=tuple(modules),
        checksum_errors=total_ck_errors,
    )


def read_l86_library(path: str | Path, *, strict_checksums: bool = False) -> L86Library:
    """Read and parse a DRI LIB-86 .L86 archive from disk."""
    p = Path(path)
    return parse_l86_library(p.read_bytes(), source=str(p), strict_checksums=strict_checksums)
