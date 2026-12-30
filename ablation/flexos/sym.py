"""Pure-stdlib parser, taxonomy classifier, and diff engine for DRI .SYM symbol tables."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re

MAX_SYM_BYTES = 16 * 1024 * 1024
MAX_SYM_ENTRIES = 250_000

VALID_SECTION_KINDS = frozenset({"LABELS", "VARIABLES"})

TAXONOMY_CATEGORIES: tuple[str, ...] = (
    "mmu_paging",
    "v86_dae",
    "isr_asr_sched",
    "evb_swi",
    "sasid_debug",
    "security_net_pipe_wm",
    "other",
)

_SEGMENT_HEADER_RE = re.compile(
    r"^([0-9A-Fa-f]{4})\s+(LABELS|VARIABLES)\s+([0-9A-Fa-f]{4})\s+([A-Za-z0-9_$.@-]+)\s*$"
)
_PAIR_RE = re.compile(r"([0-9A-Fa-f]{4})\s+([^\s]+)")

# Ordered high-specificity regex taxonomy for FlexOS 286/386 kernel symbols.
_TAXONOMY_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "v86_dae",
        re.compile(
            r"(V86|VM86|EXGATE|DAE|DOSFE|INT21|PM2V86)",
            re.IGNORECASE,
        ),
    ),
    (
        "sasid_debug",
        re.compile(
            r"(SASID|NODR6|DR[0-7]$|_DR[0-7]|FLEX_TRACE|E_TRACE|TRACE|BREAK|BRKPT|BRKRECT|SID_|SIDOFF|SIDSEG|SIDDEBUG|MDB_.*SID|NOSASID|DEBUG|DBG)",
            re.IGNORECASE,
        ),
    ),
    (
        "evb_swi",
        re.compile(
            r"(EVB|EVFLG|EVWAIT|EV_CANCEL|EV_NOCANCEL|AWEVENT|SWI|ACANCEL|AACANCEL|E_CANCEL|FLAGCLR|FLAGSET|E_FLAG|CURP_FLAG|MWAIT|BWAIT|RWAIT|EVENT)",
            re.IGNORECASE,
        ),
    ),
    (
        "security_net_pipe_wm",
        re.compile(
            r"(RWED|SECUR|PERM|PASSW|EM_NET|NET_|PIPE|SHM|SHMEM|SM_|SMDLE|AWINFORK|BLD_WIND|WMEX|VFRAME|SPOOL|SPL_|SPLDRV|SUBDR|DVR_CON|DVR_PIPE|DVR_SHMEM|CONMAN|ED_CON|ED_PIPE|EM_CON)",
            re.IGNORECASE,
        ),
    ),
    (
        "isr_asr_sched",
        re.compile(
            r"(ISR|ASR|SCHED|DISP|TICK|TIKFLG|TIKCNT|SYSPD|PROC|IDLECNT|DOINT|INT[0-9]|INTCNT|IRQ|IRET|GOIRET|SYSTAK|PRIOR|UPTIME|COMFRM)",
            re.IGNORECASE,
        ),
    ),
    (
        "mmu_paging",
        re.compile(
            r"(SYSPT|LOADCR3|CR3|VIR2PHY|LOG2PHY|SETPE|GETPE|PAGE|PGDT|PGD|PTE|MMU|GDT|LDT|TSS|MRANGE|ALIAS|USERSEL|COPYMEM|FMEMBITM|FSMEMSIZ|E_MEMORY|E_NOMEM|MEM|UNMAP|MAPBUF)",
            re.IGNORECASE,
        ),
    ),
)


class FlexOsSymError(ValueError):
    """Raised when an input is not a valid Digital Research .SYM file."""


def classify_sym_name(name: str) -> str:
    """Classify a FlexOS kernel symbol name into one of the canonical taxonomy categories."""
    for category, pattern in _TAXONOMY_RULES:
        if pattern.search(name):
            return category
    return "other"


@dataclass(frozen=True)
class SymSegmentBlock:
    index: int
    section_kind: str
    segment_value: int
    segment_name: str
    symbol_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "section_kind": self.section_kind,
            "segment_value": f"0x{self.segment_value:04x}",
            "segment_name": self.segment_name,
            "symbol_count": self.symbol_count,
        }


@dataclass(frozen=True)
class SymEntry:
    name: str
    offset: int
    section_kind: str
    segment_value: int
    segment_name: str
    block_index: int
    category: str

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "offset": f"0x{self.offset:04x}",
            "section_kind": self.section_kind,
            "segment_value": f"0x{self.segment_value:04x}",
            "segment_name": self.segment_name,
            "block_index": self.block_index,
            "category": self.category,
        }


@dataclass(frozen=True)
class SymTable:
    source: str
    sha256: str
    size_bytes: int
    blocks: tuple[SymSegmentBlock, ...]
    entries: tuple[SymEntry, ...]
    unique_names_count: int
    duplicate_names: tuple[str, ...]
    category_counts: dict[str, int]
    section_counts: dict[str, int]

    def to_dict(
        self,
        *,
        include_entries: bool = True,
        category_filter: str | None = None,
        limit: int | None = None,
    ) -> dict[str, object]:
        filtered = self.entries
        if category_filter is not None:
            filtered = tuple(e for e in filtered if e.category == category_filter)
        if limit is not None:
            filtered = filtered[: max(0, limit)]
        payload: dict[str, object] = {
            "source": self.source,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "format": "DRI_SYM",
            "counts": {
                "total_symbols": len(self.entries),
                "unique_names": self.unique_names_count,
                "duplicate_names": len(self.duplicate_names),
                "segment_blocks": len(self.blocks),
            },
            "section_counts": dict(self.section_counts),
            "category_counts": dict(self.category_counts),
            "duplicate_names": list(self.duplicate_names),
        }
        if include_entries:
            payload["returned_entries"] = len(filtered)
            payload["entries"] = [e.to_dict() for e in filtered]
        return payload


@dataclass(frozen=True)
class SymRelocatedEntry:
    name: str
    category: str
    old_section_kind: str
    old_segment_value: int
    old_offset: int
    new_section_kind: str
    new_segment_value: int
    new_offset: int

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "category": self.category,
            "old": {
                "section_kind": self.old_section_kind,
                "segment_value": f"0x{self.old_segment_value:04x}",
                "offset": f"0x{self.old_offset:04x}",
            },
            "new": {
                "section_kind": self.new_section_kind,
                "segment_value": f"0x{self.new_segment_value:04x}",
                "offset": f"0x{self.new_offset:04x}",
            },
        }


@dataclass(frozen=True)
class SymDiffResult:
    old_source: str
    new_source: str
    old_total: int
    new_total: int
    net_total_delta: int
    old_unique: int
    new_unique: int
    net_unique_delta: int
    added: tuple[SymEntry, ...]
    removed: tuple[SymEntry, ...]
    relocated: tuple[SymRelocatedEntry, ...]
    unchanged_count: int
    category_deltas: dict[str, dict[str, int]]

    def to_dict(self, *, include_details: bool = False) -> dict[str, object]:
        payload: dict[str, object] = {
            "old_source": self.old_source,
            "new_source": self.new_source,
            "old_total": self.old_total,
            "new_total": self.new_total,
            "net_total_delta": self.net_total_delta,
            "old_unique": self.old_unique,
            "new_unique": self.new_unique,
            "net_unique_delta": self.net_unique_delta,
            "counts": {
                "added_unique": len(self.added),
                "removed_unique": len(self.removed),
                "relocated_unique": len(self.relocated),
                "unchanged_unique": self.unchanged_count,
            },
            "category_deltas": {k: dict(v) for k, v in self.category_deltas.items()},
            "added_names": [e.name for e in self.added],
            "removed_names": [e.name for e in self.removed],
        }
        if include_details:
            payload["added"] = [e.to_dict() for e in self.added]
            payload["removed"] = [e.to_dict() for e in self.removed]
            payload["relocated"] = [r.to_dict() for r in self.relocated]
        return payload


def _strip_cpm_eof(raw: bytes) -> bytes:
    eof_idx = raw.find(b"\x1a")
    return raw[:eof_idx] if eof_idx != -1 else raw


def is_dri_sym(data: bytes) -> bool:
    """Return True if *data* begins like a Digital Research .SYM table."""
    if not isinstance(data, (bytes, bytearray, memoryview)) or not data:
        return False
    probe = _strip_cpm_eof(bytes(data[:4096]))
    if not probe:
        return False
    # Reject NULs and non-ASCII binary control bytes outside whitespace.
    for b in probe:
        if b in (0x09, 0x0A, 0x0D):
            continue
        if b < 0x20 or b >= 0x7F:
            return False
    text = probe.decode("ascii", errors="strict")
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        return _SEGMENT_HEADER_RE.match(s) is not None
    return False


def parse_dri_sym(data: bytes | str, source: str = "<bytes>") -> SymTable:
    """Parse a Digital Research .SYM symbol table (0000 LABELS / 0000 VARIABLES)."""
    if isinstance(data, str):
        raw = data.encode("ascii", errors="strict")
    elif isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
    else:
        raise FlexOsSymError("Input must be bytes-like or str")

    if len(raw) > MAX_SYM_BYTES:
        raise FlexOsSymError(
            f"SYM input size {len(raw)} exceeds limit {MAX_SYM_BYTES} in {source}"
        )

    sha = hashlib.sha256(raw).hexdigest()
    body = _strip_cpm_eof(raw)
    if not body:
        raise FlexOsSymError(f"Empty .SYM file in {source}")

    for idx, b in enumerate(body):
        if b in (0x09, 0x0A, 0x0D):
            continue
        if b < 0x20 or b >= 0x7F:
            raise FlexOsSymError(
                f"Non-ASCII byte 0x{b:02x} at offset {idx} in DRI .SYM {source}"
            )

    text = body.decode("ascii")
    blocks_meta: list[list[object]] = []
    entries: list[SymEntry] = []
    cur_block_idx = -1
    cur_kind = ""
    cur_seg = 0
    cur_seg_name = ""

    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s:
            continue
        m_hdr = _SEGMENT_HEADER_RE.match(s)
        if m_hdr:
            cur_kind = m_hdr.group(2)
            cur_seg = int(m_hdr.group(3), 16)
            cur_seg_name = m_hdr.group(4)
            cur_block_idx = len(blocks_meta)
            blocks_meta.append([cur_block_idx, cur_kind, cur_seg, cur_seg_name, 0])
            continue

        if cur_block_idx < 0:
            raise FlexOsSymError(
                f"Symbol entry before segment header at line {lineno} in {source}: {s!r}"
            )

        pairs = _PAIR_RE.findall(s)
        reconstructed = " ".join(f"{addr} {name}" for addr, name in pairs)
        normalized = " ".join(s.split())
        if not pairs or reconstructed != normalized:
            raise FlexOsSymError(
                f"Malformed .SYM line {lineno} in {source}: {s!r}"
            )

        for addr_s, sym_name in pairs:
            if len(entries) >= MAX_SYM_ENTRIES:
                raise FlexOsSymError(
                    f"Symbol count exceeds limit {MAX_SYM_ENTRIES} in {source}"
                )
            entries.append(
                SymEntry(
                    name=sym_name,
                    offset=int(addr_s, 16),
                    section_kind=cur_kind,
                    segment_value=cur_seg,
                    segment_name=cur_seg_name,
                    block_index=cur_block_idx,
                    category=classify_sym_name(sym_name),
                )
            )
            blocks_meta[cur_block_idx][4] = int(blocks_meta[cur_block_idx][4]) + 1

    if not blocks_meta:
        raise FlexOsSymError(f"No LABELS/VARIABLES segment headers found in {source}")

    blocks = tuple(
        SymSegmentBlock(
            index=int(b[0]),
            section_kind=str(b[1]),
            segment_value=int(b[2]),
            segment_name=str(b[3]),
            symbol_count=int(b[4]),
        )
        for b in blocks_meta
    )

    name_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {cat: 0 for cat in TAXONOMY_CATEGORIES}
    section_counts: dict[str, int] = {"LABELS": 0, "VARIABLES": 0}
    for entry in entries:
        name_counts[entry.name] = name_counts.get(entry.name, 0) + 1
        category_counts[entry.category] = category_counts.get(entry.category, 0) + 1
        section_counts[entry.section_kind] = section_counts.get(entry.section_kind, 0) + 1

    duplicate_names = tuple(sorted(name for name, cnt in name_counts.items() if cnt > 1))

    return SymTable(
        source=source,
        sha256=sha,
        size_bytes=len(raw),
        blocks=blocks,
        entries=tuple(entries),
        unique_names_count=len(name_counts),
        duplicate_names=duplicate_names,
        category_counts=category_counts,
        section_counts=section_counts,
    )


def read_dri_sym(path: str | Path) -> SymTable:
    """Read and parse a DRI .SYM file from disk."""
    p = Path(path)
    return parse_dri_sym(p.read_bytes(), source=str(p))


def diff_sym_tables(old: SymTable, new: SymTable) -> SymDiffResult:
    """Deterministically diff two DRI .SYM tables (e.g. FLEX386.SYM 198707 vs 198804)."""
    # Index first canonical occurrence per symbol name deterministically.
    old_by_name: dict[str, SymEntry] = {}
    for entry in old.entries:
        if entry.name not in old_by_name:
            old_by_name[entry.name] = entry

    new_by_name: dict[str, SymEntry] = {}
    for entry in new.entries:
        if entry.name not in new_by_name:
            new_by_name[entry.name] = entry

    old_names = set(old_by_name)
    new_names = set(new_by_name)

    added = tuple(new_by_name[name] for name in sorted(new_names - old_names))
    removed = tuple(old_by_name[name] for name in sorted(old_names - new_names))

    relocated_list: list[SymRelocatedEntry] = []
    unchanged_count = 0
    for name in sorted(old_names & new_names):
        o = old_by_name[name]
        n = new_by_name[name]
        if (
            o.section_kind != n.section_kind
            or o.segment_value != n.segment_value
            or o.offset != n.offset
        ):
            relocated_list.append(
                SymRelocatedEntry(
                    name=name,
                    category=n.category,
                    old_section_kind=o.section_kind,
                    old_segment_value=o.segment_value,
                    old_offset=o.offset,
                    new_section_kind=n.section_kind,
                    new_segment_value=n.segment_value,
                    new_offset=n.offset,
                )
            )
        else:
            unchanged_count += 1

    category_deltas: dict[str, dict[str, int]] = {}
    for cat in TAXONOMY_CATEGORIES:
        old_c = old.category_counts.get(cat, 0)
        new_c = new.category_counts.get(cat, 0)
        add_c = sum(1 for e in added if e.category == cat)
        rem_c = sum(1 for e in removed if e.category == cat)
        category_deltas[cat] = {
            "old_total": old_c,
            "new_total": new_c,
            "net_delta": new_c - old_c,
            "added_unique": add_c,
            "removed_unique": rem_c,
        }

    return SymDiffResult(
        old_source=old.source,
        new_source=new.source,
        old_total=len(old.entries),
        new_total=len(new.entries),
        net_total_delta=len(new.entries) - len(old.entries),
        old_unique=old.unique_names_count,
        new_unique=new.unique_names_count,
        net_unique_delta=new.unique_names_count - old.unique_names_count,
        added=added,
        removed=removed,
        relocated=tuple(relocated_list),
        unchanged_count=unchanged_count,
        category_deltas=category_deltas,
    )
