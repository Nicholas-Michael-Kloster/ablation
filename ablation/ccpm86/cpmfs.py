"""Pure-stdlib CP/M-86 / Concurrent CP/M-86 floppy filesystem parser and safe extractor."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from typing import Any

from .imd import assert_not_inside_git_repo

CPM_RECORD_SIZE = 128
CPM_DIR_ENTRY_SIZE = 32
DEFAULT_MAX_OUTPUT = 16 * 1024 * 1024
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9$_\-#@!%^&()~+.]+$")


class Cpm86FsError(ValueError):
    """Raised when a raw disk image cannot be parsed as a valid CP/M-86 filesystem."""


@dataclass(frozen=True)
class Cpm86Geometry:
    name: str
    disk_bytes: int
    track_bytes: int
    reserved_tracks: int
    block_size: int
    dir_entries: int
    block_ptr_bytes: int
    sector_skew: int = 0

    @property
    def dir_offset(self) -> int:
        return self.reserved_tracks * self.track_bytes

    @property
    def total_blocks(self) -> int:
        return (self.disk_bytes - self.dir_offset) // self.block_size

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "disk_bytes": self.disk_bytes,
            "track_bytes": self.track_bytes,
            "reserved_tracks": self.reserved_tracks,
            "dir_offset": self.dir_offset,
            "block_size": self.block_size,
            "dir_entries": self.dir_entries,
            "block_ptr_bytes": self.block_ptr_bytes,
            "sector_skew": self.sector_skew,
            "total_blocks": self.total_blocks,
        }


IBMPC_160K_GEOMETRY = Cpm86Geometry(
    name="IBMPC_160K_CCPM86_1_0",
    disk_bytes=163840,
    track_bytes=4096,
    reserved_tracks=1,
    block_size=1024,
    dir_entries=64,
    block_ptr_bytes=1,
    sector_skew=0,
)

IBMPC_320K_GEOMETRY = Cpm86Geometry(
    name="IBMPC_320K_CPM86",
    disk_bytes=327680,
    track_bytes=4096,
    reserved_tracks=1,
    block_size=2048,
    dir_entries=64,
    block_ptr_bytes=1,
    sector_skew=0,
)

IBM8IN_SSSD_GEOMETRY = Cpm86Geometry(
    name="IBM_8IN_SSSD_250K",
    disk_bytes=256256,
    track_bytes=3328,
    reserved_tracks=2,
    block_size=1024,
    dir_entries=64,
    block_ptr_bytes=1,
    sector_skew=6,
)

KNOWN_GEOMETRIES: dict[int, Cpm86Geometry] = {
    163840: IBMPC_160K_GEOMETRY,
    327680: IBMPC_320K_GEOMETRY,
    256256: IBM8IN_SSSD_GEOMETRY,
}


@dataclass(frozen=True)
class Cpm86FileEntry:
    user: int
    name: str
    ext: str
    filename: str
    size_bytes: int
    records: int
    extents: int
    blocks: tuple[int, ...]
    read_only: bool
    system_file: bool
    archived: bool
    sha256: str
    data: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "user": self.user,
            "filename": self.filename,
            "size_bytes": self.size_bytes,
            "records": self.records,
            "extents": self.extents,
            "blocks": list(self.blocks),
            "read_only": self.read_only,
            "system_file": self.system_file,
            "archived": self.archived,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class Cpm86Filesystem:
    source: str
    geometry: Cpm86Geometry
    boot_track: bytes
    boot_active_bytes: int
    boot_sha256: str
    files: tuple[Cpm86FileEntry, ...]
    deleted_dir_entries: int

    def get_file(self, filename: str) -> Cpm86FileEntry | None:
        target = filename.upper()
        for entry in self.files:
            if entry.filename.upper() == target:
                return entry
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "geometry": self.geometry.to_dict(),
            "boot_track_bytes": len(self.boot_track),
            "boot_active_bytes": self.boot_active_bytes,
            "boot_sha256": self.boot_sha256,
            "file_count": len(self.files),
            "deleted_dir_entries": self.deleted_dir_entries,
            "files": [f.to_dict() for f in self.files],
        }


def detect_geometry(raw: bytes) -> Cpm86Geometry:
    """Detect CP/M-86 floppy geometry from raw linear disk byte length."""
    geom = KNOWN_GEOMETRIES.get(len(raw))
    if geom is None:
        raise Cpm86FsError(f"Unsupported CP/M-86 raw disk size: {len(raw)} bytes")
    return geom


def _apply_8in_skew(raw_track: bytes, nsec: int = 26, ssize: int = 128, skew: int = 6) -> bytes:
    """De-skew a standard 8-inch SSSD 26x128 track when skew > 0."""
    if skew <= 0:
        return raw_track
    # Build standard CP/M physical-to-logical sector translation table
    xlat: list[int] = []
    cur = 0
    used: set[int] = set()
    for _ in range(nsec):
        while cur in used:
            cur = (cur + 1) % nsec
        xlat.append(cur)
        used.add(cur)
        cur = (cur + skew) % nsec
    out = bytearray()
    for phys in xlat:
        out.extend(raw_track[phys * ssize : (phys + 1) * ssize])
    return bytes(out)


def parse_cpm86_fs(
    raw: bytes,
    *,
    geometry: Cpm86Geometry | None = None,
    source: str = "<memory>",
) -> Cpm86Filesystem:
    """Parse a raw linear CP/M-86 / Concurrent CP/M-86 floppy image into file entries."""
    geom = geometry or detect_geometry(raw)
    if len(raw) < geom.dir_offset + geom.dir_entries * CPM_DIR_ENTRY_SIZE:
        raise Cpm86FsError(f"Disk image truncated for geometry {geom.name}: {len(raw)} bytes")

    boot_track = raw[: geom.dir_offset]
    nz_indices = [i for i, b in enumerate(boot_track) if b != 0]
    boot_active = (max(nz_indices) + 1) if nz_indices else 0

    if geom.sector_skew > 0:
        # De-skew data tracks after reserved tracks
        data_area = bytearray()
        for off in range(geom.dir_offset, len(raw), geom.track_bytes):
            trk = raw[off : off + geom.track_bytes]
            if len(trk) == geom.track_bytes:
                data_area.extend(_apply_8in_skew(trk, skew=geom.sector_skew))
            else:
                data_area.extend(trk)
        fs_area = bytes(data_area)
    else:
        fs_area = raw[geom.dir_offset :]

    grouped: dict[tuple[int, str, str], list[tuple[int, int, list[int], bool, bool, bool]]] = {}
    deleted_count = 0

    for idx in range(geom.dir_entries):
        rec = fs_area[idx * CPM_DIR_ENTRY_SIZE : (idx + 1) * CPM_DIR_ENTRY_SIZE]
        user = rec[0]
        if user == 0xE5:
            deleted_count += 1
            continue
        if user > 15:
            continue

        raw_name = rec[1:9]
        raw_ext = rec[9:12]
        read_only = bool(raw_ext[0] & 0x80)
        system_file = bool(raw_ext[1] & 0x80)
        archived = bool(raw_ext[2] & 0x80)

        name_bytes = bytes(b & 0x7F for b in raw_name)
        ext_bytes = bytes(b & 0x7F for b in raw_ext)
        if not all(32 <= c < 127 for c in name_bytes + ext_bytes):
            continue
        name = name_bytes.decode("ascii").rstrip()
        ext = ext_bytes.decode("ascii").rstrip()
        if not name:
            continue

        ex_low = rec[12] & 0x1F
        s2 = rec[14] & 0x3F
        ex_num = ex_low + 32 * s2
        rc = rec[15]
        if geom.block_ptr_bytes == 1:
            blocks = [b for b in rec[16:32]]
        else:
            blocks = [int.from_bytes(rec[16 + i : 18 + i], "little") for i in range(0, 16, 2)]

        grouped.setdefault((user, name, ext), []).append((ex_num, rc, blocks, read_only, system_file, archived))

    max_block = len(fs_area) // geom.block_size
    entries: list[Cpm86FileEntry] = []

    for (user, name, ext), exts in sorted(grouped.items()):
        exts.sort(key=lambda item: item[0])
        buf = bytearray()
        used_blocks: list[int] = []
        total_records = 0
        ro = any(item[3] for item in exts)
        sysf = any(item[4] for item in exts)
        arch = any(item[5] for item in exts)

        for _ex_num, rc, blocks, _, _, _ in exts:
            ebuf = bytearray()
            for blk in blocks:
                if blk == 0:
                    continue
                if blk >= max_block:
                    raise Cpm86FsError(f"Block index {blk} out of bounds (max {max_block}) in {name}.{ext}")
                used_blocks.append(blk)
                start = blk * geom.block_size
                ebuf.extend(fs_area[start : start + geom.block_size])
            expected = rc * CPM_RECORD_SIZE
            total_records += rc
            buf.extend(ebuf[:expected] if expected <= len(ebuf) else ebuf)

        payload = bytes(buf)
        filename = f"{name}.{ext}" if ext else name
        entries.append(
            Cpm86FileEntry(
                user=user,
                name=name,
                ext=ext,
                filename=filename,
                size_bytes=len(payload),
                records=total_records,
                extents=len(exts),
                blocks=tuple(used_blocks),
                read_only=ro,
                system_file=sysf,
                archived=arch,
                sha256=hashlib.sha256(payload).hexdigest(),
                data=payload,
            )
        )

    return Cpm86Filesystem(
        source=source,
        geometry=geom,
        boot_track=boot_track,
        boot_active_bytes=boot_active,
        boot_sha256=hashlib.sha256(boot_track).hexdigest(),
        files=tuple(entries),
        deleted_dir_entries=deleted_count,
    )


def _safe_filename(name: str) -> str:
    cleaned = Path(name).name
    if cleaned != name or ".." in cleaned or "/" in cleaned or "\\" in cleaned or not _SAFE_NAME_RE.match(cleaned):
        raise Cpm86FsError(f"Unsafe CP/M-86 filename rejected during extraction: {name!r}")
    return cleaned


def extract_cpm86_fs(
    fs: Cpm86Filesystem,
    out_dir: str | Path,
    *,
    include_boot_track: bool = True,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT,
) -> dict[str, Any]:
    """Safely extract all CP/M-86 files outside any git repository with SHA-256 manifest."""
    dest = Path(out_dir)
    assert_not_inside_git_repo(dest)
    dest.mkdir(parents=True, exist_ok=True)

    written: list[dict[str, Any]] = []
    total_written = 0

    if include_boot_track:
        boot_path = dest / "TRACK0_BOOT.bin"
        boot_path.write_bytes(fs.boot_track)
        total_written += len(fs.boot_track)
        written.append(
            {
                "filename": "TRACK0_BOOT.bin",
                "path": str(boot_path),
                "size_bytes": len(fs.boot_track),
                "sha256": fs.boot_sha256,
            }
        )

    for entry in fs.files:
        safe = _safe_filename(entry.filename)
        total_written += entry.size_bytes
        if total_written > max_output_bytes:
            raise Cpm86FsError(f"Extraction output cap exceeded ({total_written} > {max_output_bytes})")
        sub = dest if entry.user == 0 else (dest / f"user{entry.user}")
        sub.mkdir(parents=True, exist_ok=True)
        out_path = sub / safe
        out_path.write_bytes(entry.data)
        written.append(
            {
                "user": entry.user,
                "filename": entry.filename,
                "path": str(out_path),
                "size_bytes": entry.size_bytes,
                "sha256": entry.sha256,
            }
        )

    return {
        "source": fs.source,
        "output_dir": str(dest),
        "geometry": fs.geometry.name,
        "extracted_count": len(written),
        "total_bytes": total_written,
        "files": written,
    }
