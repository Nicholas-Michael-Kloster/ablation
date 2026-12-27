"""Pure-stdlib Dave Dunfield ImageDisk (.IMD) decoder & CP/M 8-inch SSSD filesystem reader."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re

# Standard CP/M 8-inch SSSD 6-sector skew table (26 x 128 B sectors/track, 2 system tracks)
CPM_8INCH_SSSD_SKEW: tuple[int, ...] = (
    1, 7, 13, 19, 25, 5, 11, 17, 23, 3, 9, 15, 21,
    2, 8, 14, 20, 26, 6, 12, 18, 24, 4, 10, 16, 22,
)
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class ImageDiskError(ValueError):
    """Raised when an input buffer is not a valid ImageDisk (.IMD) container."""


@dataclass(frozen=True)
class ImdTrack:
    mode: int
    cylinder: int
    head: int
    sector_count: int
    sector_size: int
    sector_map: tuple[int, ...]
    sectors: dict[int, bytes]

    def to_dict(self) -> dict[str, object]:
        return {
            "cylinder": self.cylinder,
            "head": self.head,
            "mode": self.mode,
            "sector_count": self.sector_count,
            "sector_size": self.sector_size,
            "sector_map": list(self.sector_map),
        }


@dataclass(frozen=True)
class ImdImage:
    source: str
    sha256: str
    sha384: str
    comment: str
    tracks: dict[tuple[int, int], ImdTrack]

    def to_dict(self) -> dict[str, object]:
        cyls = sorted({c for c, _ in self.tracks})
        heads = sorted({h for _, h in self.tracks})
        sample = next(iter(self.tracks.values()), None)
        return {
            "format": "imagedisk_imd",
            "source": self.source,
            "sha256": self.sha256,
            "sha384": self.sha384,
            "comment": self.comment,
            "track_count": len(self.tracks),
            "cylinders": len(cyls),
            "heads": len(heads),
            "sample_sector_count": sample.sector_count if sample else 0,
            "sample_sector_size": sample.sector_size if sample else 0,
        }


@dataclass(frozen=True)
class CpmDiskFile:
    user: int
    name: str
    ext: str
    filename: str
    read_only: bool
    system_file: bool
    extent_count: int
    record_count: int
    size_bytes: int
    sha256: str
    data: bytes

    def to_dict(self) -> dict[str, object]:
        return {
            "user": self.user,
            "filename": self.filename,
            "read_only": self.read_only,
            "system_file": self.system_file,
            "extent_count": self.extent_count,
            "record_count": self.record_count,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
        }


def is_imd(data: bytes) -> bool:
    return data.startswith(b"IMD ") and (b"\x1a" in data[:4096])


def parse_imd(data: bytes, source: str = "<bytes>") -> ImdImage:
    """Decode all tracks and sectors of a Dave Dunfield ImageDisk (.IMD) container."""
    if not data.startswith(b"IMD "):
        raise ImageDiskError("missing 'IMD ' signature")
    eof_idx = data.find(b"\x1a")
    if eof_idx < 0:
        raise ImageDiskError("missing 0x1A header terminator")
    comment = data[:eof_idx].decode("latin1", errors="replace").strip()
    pos = eof_idx + 1
    tracks: dict[tuple[int, int], ImdTrack] = {}

    while pos < len(data):
        if pos + 5 > len(data):
            raise ImageDiskError(f"truncated track header at offset 0x{pos:x}")
        mode = data[pos]
        cyl = data[pos + 1]
        head_raw = data[pos + 2]
        nsec = data[pos + 3]
        sz_code = data[pos + 4]
        pos += 5
        if sz_code > 6:
            raise ImageDiskError(f"invalid IMD sector size code {sz_code} at cyl={cyl}")
        sec_sz = 128 << sz_code
        if pos + nsec > len(data):
            raise ImageDiskError(f"truncated sector map at cyl={cyl}")
        sec_map = tuple(data[pos : pos + nsec])
        pos += nsec
        if head_raw & 0x80:
            if pos + nsec > len(data):
                raise ImageDiskError(f"truncated cylinder map at cyl={cyl}")
            pos += nsec
        if head_raw & 0x40:
            if pos + nsec > len(data):
                raise ImageDiskError(f"truncated head map at cyl={cyl}")
            pos += nsec
        head = head_raw & 0x3F
        sectors: dict[int, bytes] = {}
        for sec_id in sec_map:
            if pos >= len(data):
                raise ImageDiskError(f"truncated sector record header at cyl={cyl} sec={sec_id}")
            stype = data[pos]
            pos += 1
            if stype == 0:
                sectors[sec_id] = b"\xe5" * sec_sz
            elif stype in (1, 3, 5, 7):
                if pos + sec_sz > len(data):
                    raise ImageDiskError(f"truncated normal sector data at cyl={cyl} sec={sec_id}")
                sectors[sec_id] = data[pos : pos + sec_sz]
                pos += sec_sz
            elif stype in (2, 4, 6, 8):
                if pos >= len(data):
                    raise ImageDiskError(f"truncated compressed sector fill byte at cyl={cyl} sec={sec_id}")
                sectors[sec_id] = bytes([data[pos]]) * sec_sz
                pos += 1
            else:
                raise ImageDiskError(f"unknown IMD sector type {stype} at cyl={cyl} sec={sec_id}")
        tracks[(cyl, head)] = ImdTrack(
            mode=mode,
            cylinder=cyl,
            head=head,
            sector_count=nsec,
            sector_size=sec_sz,
            sector_map=sec_map,
            sectors=sectors,
        )

    if not tracks:
        raise ImageDiskError("IMD image contains zero tracks")

    return ImdImage(
        source=source,
        sha256=hashlib.sha256(data).hexdigest(),
        sha384=hashlib.sha384(data).hexdigest(),
        comment=comment,
        tracks=tracks,
    )


def _linear_cpm_8inch_blocks(img: ImdImage, *, reserved_tracks: int = 2, block_size: int = 1024) -> list[bytes]:
    """Assemble logical 1024-byte CP/M allocation blocks starting at track 2 using 6-sector skew."""
    logical_sectors: list[bytes] = []
    max_cyl = max(c for c, h in img.tracks if h == 0)
    for cyl in range(reserved_tracks, max_cyl + 1):
        trk = img.tracks.get((cyl, 0))
        if trk is None or trk.sector_count != 26 or trk.sector_size != 128:
            raise ImageDiskError(
                f"track ({cyl}, 0) does not match CP/M 8-inch SSSD geometry (26x128 B)"
            )
        for phys_sec in CPM_8INCH_SSSD_SKEW:
            logical_sectors.append(trk.sectors.get(phys_sec, b"\xe5" * 128))
    sectors_per_block = block_size // 128
    blocks: list[bytes] = []
    for i in range(0, len(logical_sectors) - sectors_per_block + 1, sectors_per_block):
        blocks.append(b"".join(logical_sectors[i : i + sectors_per_block]))
    return blocks


def list_cpm_files(img: ImdImage) -> list[CpmDiskFile]:
    """Parse standard CP/M 8-inch SSSD directory (blocks 0..1 = 64 entries) and reassemble files."""
    blocks = _linear_cpm_8inch_blocks(img)
    if len(blocks) < 2:
        raise ImageDiskError("disk image too small to contain 2-block CP/M directory")
    dir_area = blocks[0] + blocks[1]

    grouped: dict[tuple[int, str, str], list[tuple[int, int, bool, bool, list[int]]]] = {}
    for off in range(0, len(dir_area), 32):
        ent = dir_area[off : off + 32]
        user = ent[0]
        if user == 0xE5 or user > 15:
            continue
        name = bytes(b & 0x7F for b in ent[1:9]).decode("ascii", errors="replace").strip()
        ext = bytes(b & 0x7F for b in ent[9:12]).decode("ascii", errors="replace").strip()
        if not name:
            continue
        read_only = bool(ent[9] & 0x80)
        system_file = bool(ent[10] & 0x80)
        ex_low = ent[12] & 0x1F
        s2 = ent[14] & 0x3F
        extent_num = (s2 << 5) | ex_low
        rc = ent[15]
        alloc_blocks = [b for b in ent[16:32] if b != 0]
        grouped.setdefault((user, name, ext), []).append((extent_num, rc, read_only, system_file, alloc_blocks))

    files: list[CpmDiskFile] = []
    for (user, name, ext), extents in sorted(grouped.items()):
        extents.sort(key=lambda e: e[0])
        buf = bytearray()
        total_records = 0
        ro = any(e[2] for e in extents)
        sysf = any(e[3] for e in extents)
        for _ex, rc, _ro, _sf, allocs in extents:
            ext_bytes = bytearray()
            for blk_id in allocs:
                if blk_id < len(blocks):
                    ext_bytes.extend(blocks[blk_id])
            want_bytes = min(len(ext_bytes), rc * 128)
            buf.extend(ext_bytes[:want_bytes])
            total_records += rc
        fname = f"{name}.{ext}" if ext else name
        raw = bytes(buf)
        files.append(
            CpmDiskFile(
                user=user,
                name=name,
                ext=ext,
                filename=fname,
                read_only=ro,
                system_file=sysf,
                extent_count=len(extents),
                record_count=total_records,
                size_bytes=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
                data=raw,
            )
        )
    return files


def extract_all_cpm_files(img: ImdImage, out_dir: Path, *, overwrite: bool = False) -> list[dict[str, object]]:
    """Safely extract CP/M files from an IMD image into out_dir with path-traversal guards."""
    out_root = out_dir.resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    extracted: list[dict[str, object]] = []
    for f in list_cpm_files(img):
        safe_name = f.filename.replace("/", "_").replace("\\", "_")
        if not SAFE_FILENAME_RE.match(safe_name) or safe_name in (".", ".."):
            raise ImageDiskError(f"unsafe CP/M filename rejected: {f.filename!r}")
        target = (out_root / safe_name).resolve()
        if out_root not in target.parents:
            raise ImageDiskError(f"path traversal rejected: {target}")
        if target.exists() and not overwrite:
            raise FileExistsError(f"refusing to overwrite existing file: {target}")
        target.write_bytes(f.data)
        row = f.to_dict()
        row["extracted_path"] = str(target)
        extracted.append(row)
    return extracted
