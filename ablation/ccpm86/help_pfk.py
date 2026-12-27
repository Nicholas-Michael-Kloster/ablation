"""Pure-stdlib decoders for Concurrent CP/M-86 1.0 HELP.HLP, DATA.PFK, and $n$.SUP files."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import struct
from typing import Any

CPM_RECORD_SIZE = 128
HELP_INDEX_ENTRY_SIZE = 16


@dataclass(frozen=True)
class HelpTopic:
    index: int
    title: str
    record_number: int
    level: int
    raw_flag_word: int
    body_offset: int
    body_length: int
    body_preview: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "title": self.title,
            "record_number": self.record_number,
            "level": self.level,
            "raw_flag_word": f"0x{self.raw_flag_word:04x}",
            "body_offset": self.body_offset,
            "body_length": self.body_length,
            "body_preview": self.body_preview,
        }


@dataclass(frozen=True)
class PfkBinding:
    key_name: str
    key_number: int
    scan_tag: str
    raw_macro: str
    expanded_command: str
    auto_submit: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_name": self.key_name,
            "key_number": self.key_number,
            "scan_tag": self.scan_tag,
            "raw_macro": self.raw_macro,
            "expanded_command": self.expanded_command,
            "auto_submit": self.auto_submit,
        }


def parse_help_hlp(data: bytes) -> dict[str, Any]:
    """Decode a Concurrent CP/M-86 1.0 indexed HELP.HLP database.

    The file begins with 16-byte index records `[12B ASCII title][uint16 rec_no][uint8 offset][uint8 level]`
    terminated by `0x24` (`$`) or `0x1A` (`^Z`), followed by 128-byte-aligned topic text bodies.
    """
    raw_entries: list[tuple[str, int, int, int]] = []
    pos = 0
    while pos + HELP_INDEX_ENTRY_SIZE <= len(data):
        rec = data[pos : pos + HELP_INDEX_ENTRY_SIZE]
        first = rec[0]
        if first in (0x00, 0x1A, 0x24):
            break
        if not all(32 <= b < 127 for b in rec[:12]):
            break
        title = rec[:12].decode("ascii").rstrip()
        rec_no, flag_word = struct.unpack_from("<HH", rec, 12)
        level = (flag_word >> 8) & 0xFF
        raw_entries.append((title, rec_no, level, flag_word))
        pos += HELP_INDEX_ENTRY_SIZE

    topics: list[HelpTopic] = []
    for idx, (title, rec_no, level, flag_word) in enumerate(raw_entries):
        body_off = rec_no * CPM_RECORD_SIZE
        if idx + 1 < len(raw_entries):
            next_off = raw_entries[idx + 1][1] * CPM_RECORD_SIZE
        else:
            next_off = len(data)
        body_end = max(body_off, min(next_off, len(data)))
        chunk = data[body_off:body_end]
        eof = chunk.find(b"\x1a")
        if eof >= 0:
            chunk = chunk[:eof]
        text = chunk.decode("ascii", errors="replace").replace("\r\n", "\n").strip()
        preview = " ".join(text.splitlines()[:2])[:140]
        topics.append(
            HelpTopic(
                index=idx,
                title=title,
                record_number=rec_no,
                level=level,
                raw_flag_word=flag_word,
                body_offset=body_off,
                body_length=len(chunk),
                body_preview=preview,
            )
        )

    return {
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "index_bytes": pos,
        "topic_count": len(topics),
        "top_level_topics": [t.title for t in topics if t.level == 1],
        "topics": [t.to_dict() for t in topics],
    }


_PFK_LINE_RE = re.compile(r"^Function\s+key\s+(F(\d+))\s+(\S)(.*)$", re.IGNORECASE)


def parse_data_pfk(data: bytes) -> dict[str, Any]:
    """Decode Concurrent CP/M-86 1.0 DATA.PFK programmable function key definitions."""
    eof = data.find(b"\x1a")
    body = data[:eof] if eof >= 0 else data
    text = body.decode("ascii", errors="replace")
    bindings: list[PfkBinding] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = _PFK_LINE_RE.match(line)
        if not m:
            continue
        key_name = m.group(1).upper()
        key_num = int(m.group(2))
        scan_tag = m.group(3)
        macro = m.group(4)
        auto_submit = "\\0D" in macro.upper()
        expanded = re.sub(r"\\00$", "", macro, flags=re.IGNORECASE)
        expanded = re.sub(r"\\0D", "", expanded, flags=re.IGNORECASE)
        bindings.append(
            PfkBinding(
                key_name=key_name,
                key_number=key_num,
                scan_tag=scan_tag,
                raw_macro=macro,
                expanded_command=expanded,
                auto_submit=auto_submit,
            )
        )

    return {
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "binding_count": len(bindings),
        "bindings": [b.to_dict() for b in bindings],
    }


def parse_sup_startup(data: bytes, *, console_id: int | None = None) -> dict[str, Any]:
    """Decode a Concurrent CP/M-86 `$n$.SUP` virtual console startup command file."""
    eof = data.find(b"\x1a")
    body = data[:eof] if eof >= 0 else data
    lines = [ln.strip() for ln in body.decode("ascii", errors="replace").splitlines() if ln.strip()]
    return {
        "console_id": console_id,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "commands": lines,
    }
