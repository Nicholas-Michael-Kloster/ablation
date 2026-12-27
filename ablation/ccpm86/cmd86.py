"""Pure-stdlib parser for 1982 Digital Research CP/M-86 / Concurrent CP/M-86 .CMD/.SYS binaries."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct
from typing import Any

CMD86_HEADER_SIZE = 128
CMD86_GROUP_SIZE = 9
CMD86_MAX_GROUPS = 8

CMD86_GROUP_TYPES: dict[int, str] = {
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

_REJECT_MAGICS = (
    b"MZ",
    b"\x7fELF",
    b"PK\x03\x04",
    b"IMD ",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
)


class Cmd86Error(ValueError):
    """Raised when an input buffer is not a valid CP/M-86 128-byte header .CMD/.SYS binary."""


@dataclass(frozen=True)
class Cmd86Group:
    index: int
    group_type: int
    type_name: str
    length_paragraphs: int
    length_bytes: int
    base_paragraph: int
    min_paragraphs: int
    min_bytes: int
    max_paragraphs: int
    max_bytes: int
    file_offset: int
    data: bytes

    @property
    def is_fixed_base(self) -> bool:
        return self.base_paragraph != 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "group_type": self.group_type,
            "type_name": self.type_name,
            "length_paragraphs": self.length_paragraphs,
            "length_bytes": self.length_bytes,
            "base_paragraph": self.base_paragraph,
            "base_hex": f"0x{self.base_paragraph:04x}",
            "min_paragraphs": self.min_paragraphs,
            "min_bytes": self.min_bytes,
            "max_paragraphs": self.max_paragraphs,
            "max_bytes": self.max_bytes,
            "file_offset": self.file_offset,
            "stored_bytes": len(self.data),
            "fixed_base": self.is_fixed_base,
        }


@dataclass(frozen=True)
class Cmd86Image:
    source: str
    sha256: str
    total_bytes: int
    groups: tuple[Cmd86Group, ...]
    header_tail_nonzero: int
    trailing_padding_bytes: int

    @property
    def code_group(self) -> Cmd86Group | None:
        for grp in self.groups:
            if grp.group_type in (1, 9):
                return grp
        return None

    @property
    def data_group(self) -> Cmd86Group | None:
        for grp in self.groups:
            if grp.group_type == 2:
                return grp
        return None

    @property
    def is_8080_model(self) -> bool:
        """True when executable has CODE without a separate DATA group (small/8080 memory model)."""
        return self.code_group is not None and self.data_group is None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "sha256": self.sha256,
            "total_bytes": self.total_bytes,
            "memory_model": "8080_COMBINED" if self.is_8080_model else "SMALL_SPLIT",
            "group_count": len(self.groups),
            "header_tail_nonzero": self.header_tail_nonzero,
            "trailing_padding_bytes": self.trailing_padding_bytes,
            "groups": [g.to_dict() for g in self.groups],
        }


def is_cmd86(data: bytes) -> bool:
    """Return True if `data` passes structural validation as a 1982 CP/M-86 .CMD/.SYS file."""
    try:
        parse_cmd86(data)
        return True
    except Cmd86Error:
        return False


def parse_cmd86(data: bytes, *, source: str = "<memory>") -> Cmd86Image:
    """Parse a 128-byte header CP/M-86 / Concurrent CP/M-86 .CMD or .SYS executable."""
    if len(data) < CMD86_HEADER_SIZE:
        raise Cmd86Error(f"Input shorter than 128-byte CP/M-86 header ({len(data)} B)")
    for magic in _REJECT_MAGICS:
        if data.startswith(magic):
            raise Cmd86Error(f"Input starts with non-CMD86 signature {magic!r}")

    groups: list[Cmd86Group] = []
    cursor = CMD86_HEADER_SIZE
    seen_code = False

    for idx in range(CMD86_MAX_GROUPS):
        off = idx * CMD86_GROUP_SIZE
        gtype = data[off]
        if gtype == 0:
            break
        if gtype not in CMD86_GROUP_TYPES:
            raise Cmd86Error(f"Invalid CMD86 group type {gtype} at descriptor {idx}")

        g_len, g_base, g_min, g_max = struct.unpack_from("<HHHH", data, off + 1)
        length_bytes = g_len * 16
        min_bytes = g_min * 16
        max_bytes = g_max * 16

        if gtype in (1, 9):
            seen_code = True
        if length_bytes > 0:
            if cursor + length_bytes > len(data):
                raise Cmd86Error(
                    f"Group {idx} ({CMD86_GROUP_TYPES[gtype]}) overflows file "
                    f"({cursor + length_bytes} > {len(data)})"
                )
            payload = data[cursor : cursor + length_bytes]
            file_off = cursor
            cursor += length_bytes
        else:
            payload = b""
            file_off = cursor

        groups.append(
            Cmd86Group(
                index=idx,
                group_type=gtype,
                type_name=CMD86_GROUP_TYPES[gtype],
                length_paragraphs=g_len,
                length_bytes=length_bytes,
                base_paragraph=g_base,
                min_paragraphs=g_min,
                min_bytes=min_bytes,
                max_paragraphs=g_max,
                max_bytes=max_bytes,
                file_offset=file_off,
                data=payload,
            )
        )

    if not groups or not seen_code:
        raise Cmd86Error("CMD86 header has no CODE group descriptor")

    header_tail_nonzero = sum(1 for b in data[72:128] if b != 0)
    trailing = len(data) - cursor

    return Cmd86Image(
        source=source,
        sha256=hashlib.sha256(data).hexdigest(),
        total_bytes=len(data),
        groups=tuple(groups),
        header_tail_nonzero=header_tail_nonzero,
        trailing_padding_bytes=trailing,
    )


def read_cmd86(path: str | Path) -> Cmd86Image:
    """Read and parse a CP/M-86 .CMD/.SYS file from disk."""
    p = Path(path)
    return parse_cmd86(p.read_bytes(), source=str(p))
