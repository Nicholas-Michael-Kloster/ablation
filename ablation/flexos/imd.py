"""Pure-stdlib ImageDisk .IMD v1.18 parser and non-mounting FAT12 filesystem reader."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import struct

from .dat import DEFAULT_MAX_FILES, DEFAULT_MAX_OUTPUT

IMD_TRANSFER_MODES: dict[int, str] = {
    0: "500kbps_FM",
    1: "300kbps_FM",
    2: "250kbps_FM",
    3: "500kbps_MFM",
    4: "300kbps_MFM",
    5: "250kbps_MFM",
}

IMD_SECTOR_MODES: dict[int, str] = {
    0: "unavailable",
    1: "normal",
    2: "compressed",
    3: "normal_deleted",
    4: "compressed_deleted",
    5: "normal_data_error",
    6: "compressed_data_error",
    7: "normal_deleted_data_error",
    8: "compressed_deleted_data_error",
}

MAX_COMMENT_BYTES = 65536
MAX_TRACKS = 512
MAX_SECTORS_PER_TRACK = 64
MAX_SECTOR_SIZE_CODE = 6  # 128 << 6 = 8192 bytes
MAX_RAW_IMAGE_BYTES = 16 * 1024 * 1024
MAX_FAT12_DIR_DEPTH = 32
MAX_FAT12_ENTRIES = 10000

_ATTR_READ_ONLY = 0x01
_ATTR_HIDDEN = 0x02
_ATTR_SYSTEM = 0x04
_ATTR_VOLUME_ID = 0x08
_ATTR_DIRECTORY = 0x10
_ATTR_ARCHIVE = 0x20
_ATTR_LFN = 0x0F


class FlexOsImdError(ValueError):
    """Raised when an input is not a valid ImageDisk .IMD container or fails FAT12/safety checks."""


@dataclass(frozen=True)
class ImdSector:
    sector_id: int
    cylinder_id: int
    head_id: int
    mode: int
    mode_name: str
    data: bytes
    unavailable: bool
    deleted: bool
    data_error: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "sector_id": self.sector_id,
            "cylinder_id": self.cylinder_id,
            "head_id": self.head_id,
            "mode": self.mode,
            "mode_name": self.mode_name,
            "size_bytes": len(self.data),
            "unavailable": self.unavailable,
            "deleted": self.deleted,
            "data_error": self.data_error,
        }


@dataclass(frozen=True)
class ImdTrack:
    index: int
    transfer_mode: int
    transfer_mode_name: str
    cylinder: int
    head: int
    has_cylinder_map: bool
    has_head_map: bool
    num_sectors: int
    sector_size: int
    sector_ids: tuple[int, ...]
    sectors: tuple[ImdSector, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "index": self.index,
            "transfer_mode": self.transfer_mode,
            "transfer_mode_name": self.transfer_mode_name,
            "cylinder": self.cylinder,
            "head": self.head,
            "has_cylinder_map": self.has_cylinder_map,
            "has_head_map": self.has_head_map,
            "num_sectors": self.num_sectors,
            "sector_size": self.sector_size,
            "sector_ids": list(self.sector_ids),
        }


@dataclass(frozen=True)
class Fat12Bpb:
    oem_id: str
    bytes_per_sector: int
    sectors_per_cluster: int
    reserved_sectors: int
    num_fats: int
    root_entry_count: int
    total_sectors: int
    media_descriptor: int
    sectors_per_fat: int
    sectors_per_track: int
    num_heads: int
    hidden_sectors: int
    boot_sig_hex: str
    boot_sig_class: str
    fat12_valid: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "oem_id": self.oem_id,
            "bytes_per_sector": self.bytes_per_sector,
            "sectors_per_cluster": self.sectors_per_cluster,
            "reserved_sectors": self.reserved_sectors,
            "num_fats": self.num_fats,
            "root_entry_count": self.root_entry_count,
            "total_sectors": self.total_sectors,
            "media_descriptor": f"0x{self.media_descriptor:02x}",
            "sectors_per_fat": self.sectors_per_fat,
            "sectors_per_track": self.sectors_per_track,
            "num_heads": self.num_heads,
            "hidden_sectors": self.hidden_sectors,
            "boot_sig_hex": self.boot_sig_hex,
            "boot_sig_class": self.boot_sig_class,
            "fat12_valid": self.fat12_valid,
        }


@dataclass(frozen=True)
class Fat12Entry:
    path: str
    name: str
    is_dir: bool
    size_bytes: int
    first_cluster: int
    attributes: int
    attribute_flags: str
    timestamp: str

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "name": self.name,
            "is_dir": self.is_dir,
            "size_bytes": self.size_bytes,
            "first_cluster": self.first_cluster,
            "attributes": f"0x{self.attributes:02x}",
            "attribute_flags": self.attribute_flags,
            "timestamp": self.timestamp,
        }


@dataclass(frozen=True)
class ImdImage:
    source: str
    sha256: str
    size_bytes: int
    header_comment: str
    imd_version: str
    cylinders: int
    heads: int
    sectors_per_track: int
    sector_size: int
    tracks: tuple[ImdTrack, ...]
    sector_mode_counts: dict[str, int]
    bpb: Fat12Bpb | None
    _sector_lookup: dict[tuple[int, int, int], bytes]

    def get_sector(self, cylinder: int, head: int, sector_id: int) -> bytes | None:
        return self._sector_lookup.get((cylinder, head, sector_id))

    def to_raw_bytes(self) -> bytes:
        """Materialize flat LBA-ordered floppy bytes (bounded by MAX_RAW_IMAGE_BYTES)."""
        if self.cylinders <= 0 or self.heads <= 0 or self.sectors_per_track <= 0 or self.sector_size <= 0:
            return b""
        total = self.cylinders * self.heads * self.sectors_per_track * self.sector_size
        if total > MAX_RAW_IMAGE_BYTES:
            raise FlexOsImdError(f"Decoded floppy size {total} exceeds limit {MAX_RAW_IMAGE_BYTES}")
        out = bytearray(total)
        zero_sec = b"\x00" * self.sector_size
        lba = 0
        for cyl in range(self.cylinders):
            for head in range(self.heads):
                for sec_id in range(1, self.sectors_per_track + 1):
                    sec = self._sector_lookup.get((cyl, head, sec_id), zero_sec)
                    off = lba * self.sector_size
                    if len(sec) == self.sector_size:
                        out[off : off + self.sector_size] = sec
                    else:
                        take = min(len(sec), self.sector_size)
                        out[off : off + take] = sec[:take]
                    lba += 1
        return bytes(out)

    def to_dict(self, *, include_tracks: bool = False) -> dict[str, object]:
        payload: dict[str, object] = {
            "source": self.source,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "format": "IMAGEDISK_IMD",
            "imd_version": self.imd_version,
            "header_comment": self.header_comment,
            "geometry": {
                "cylinders": self.cylinders,
                "heads": self.heads,
                "sectors_per_track": self.sectors_per_track,
                "sector_size": self.sector_size,
                "track_count": len(self.tracks),
                "raw_capacity_bytes": self.cylinders * self.heads * self.sectors_per_track * self.sector_size,
            },
            "sector_mode_counts": dict(self.sector_mode_counts),
            "bpb": self.bpb.to_dict() if self.bpb else None,
        }
        if include_tracks:
            payload["tracks"] = [t.to_dict() for t in self.tracks]
        return payload


def _classify_boot_signature(boot_sector: bytes, oem_id: str) -> tuple[str, str]:
    if len(boot_sector) < 512:
        return "", "missing"
    sig_bytes = boot_sector[510:512]
    sig_hex = sig_bytes.hex()
    if sig_bytes == b"\x55\xaa":
        return sig_hex, "standard_55aa"
    if sig_bytes == b"\x00\x00":
        if "DRI 5.0" in oem_id:
            return sig_hex, "dri_5_0_zero_sig"
        return sig_hex, "zero_sig"
    return sig_hex, "non_standard"


def _parse_bpb(boot_sector: bytes | None, geom_cyl: int, geom_head: int, geom_spt: int) -> Fat12Bpb | None:
    if boot_sector is None or len(boot_sector) < 512:
        return None
    oem_id = boot_sector[3:11].decode("ascii", errors="replace")
    bps, spc, reserved, nfats, nroot, tot16, media, spf, spt, heads = struct.unpack_from(
        "<HBHBHHBHHH", boot_sector, 11
    )
    hidden, tot32 = struct.unpack_from("<II", boot_sector, 28)
    total_sectors = tot16 if tot16 != 0 else tot32
    sig_hex, sig_class = _classify_boot_signature(boot_sector, oem_id)

    # Validate FAT12 BPB structural plausibility.
    fat12_valid = (
        bps in (128, 256, 512, 1024, 2048, 4096)
        and spc in (1, 2, 4, 8, 16, 32, 64, 128)
        and reserved >= 1
        and 1 <= nfats <= 4
        and nroot > 0
        and (nroot * 32) % bps == 0
        and spf >= 1
        and total_sectors > (reserved + nfats * spf + (nroot * 32) // bps)
    )
    if fat12_valid:
        root_secs = (nroot * 32 + bps - 1) // bps
        data_secs = total_sectors - (reserved + nfats * spf + root_secs)
        clusters = data_secs // spc
        if clusters <= 0 or clusters >= 4085:
            fat12_valid = False

    if spt == 0:
        spt = geom_spt
    if heads == 0:
        heads = geom_head
    if total_sectors == 0 and geom_cyl > 0 and geom_head > 0 and geom_spt > 0:
        total_sectors = geom_cyl * geom_head * geom_spt

    return Fat12Bpb(
        oem_id=oem_id,
        bytes_per_sector=bps,
        sectors_per_cluster=spc,
        reserved_sectors=reserved,
        num_fats=nfats,
        root_entry_count=nroot,
        total_sectors=total_sectors,
        media_descriptor=media,
        sectors_per_fat=spf,
        sectors_per_track=spt,
        num_heads=heads,
        hidden_sectors=hidden,
        boot_sig_hex=sig_hex,
        boot_sig_class=sig_class,
        fat12_valid=fat12_valid,
    )


def is_imd(data: bytes) -> bool:
    """Return True if *data* begins with an ImageDisk (.IMD) ASCII header and 0x1A sentinel."""
    if not isinstance(data, (bytes, bytearray, memoryview)) or len(data) < 10:
        return False
    probe = bytes(data[: min(len(data), MAX_COMMENT_BYTES + 1)])
    if not probe.startswith(b"IMD "):
        return False
    eof_idx = probe.find(b"\x1a")
    if eof_idx < 4:
        return False
    hdr = probe[:eof_idx]
    for b in hdr:
        if b in (0x09, 0x0A, 0x0D):
            continue
        if b < 0x20 or b >= 0x7F:
            return False
    return True


def parse_imd(data: bytes, source: str = "<bytes>") -> ImdImage:
    """Parse an ImageDisk .IMD v1.18 floppy image strictly read-only and bounds-checked."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise FlexOsImdError("Input must be bytes-like")
    buf = bytes(data)
    size_bytes = len(buf)
    if size_bytes < 6 or not buf.startswith(b"IMD "):
        raise FlexOsImdError(f"Not an ImageDisk .IMD file (missing 'IMD ' header) in {source}")

    eof_idx = buf.find(b"\x1a", 0, min(size_bytes, MAX_COMMENT_BYTES + 1))
    if eof_idx == -1:
        raise FlexOsImdError(
            f"Missing 0x1A comment terminator within {MAX_COMMENT_BYTES} bytes in {source}"
        )

    header_bytes = buf[:eof_idx]
    for idx, b in enumerate(header_bytes):
        if b in (0x09, 0x0A, 0x0D):
            continue
        if b < 0x20 or b >= 0x7F:
            raise FlexOsImdError(
                f"Non-ASCII byte 0x{b:02x} in IMD comment header at offset {idx} in {source}"
            )
    header_comment = header_bytes.decode("ascii")
    first_line = header_comment.splitlines()[0] if header_comment else ""
    parts = first_line.split()
    imd_version = parts[1].rstrip(":") if len(parts) >= 2 else "unknown"

    pos = eof_idx + 1
    tracks: list[ImdTrack] = []
    sector_lookup: dict[tuple[int, int, int], bytes] = {}
    sector_mode_counts: dict[str, int] = {}
    max_cyl = -1
    max_head = -1
    max_spt = 0
    primary_sector_size = 0
    total_decoded_bytes = 0

    while pos < size_bytes:
        if len(tracks) >= MAX_TRACKS:
            raise FlexOsImdError(f"Track count exceeds limit {MAX_TRACKS} in {source}")
        if pos + 5 > size_bytes:
            raise FlexOsImdError(
                f"Truncated track header at offset {pos}/{size_bytes} in {source}"
            )
        t_mode, cyl, head_raw, nsec, ssize_code = buf[pos : pos + 5]
        pos += 5

        if t_mode not in IMD_TRANSFER_MODES:
            raise FlexOsImdError(f"Invalid IMD transfer mode {t_mode} at track {len(tracks)} in {source}")
        if nsec > MAX_SECTORS_PER_TRACK:
            raise FlexOsImdError(
                f"Sector count {nsec} exceeds limit {MAX_SECTORS_PER_TRACK} at track {len(tracks)} in {source}"
            )
        if ssize_code > MAX_SECTOR_SIZE_CODE:
            raise FlexOsImdError(
                f"Invalid IMD sector size code {ssize_code} at track {len(tracks)} in {source}"
            )

        head = head_raw & 0x3F
        has_cyl_map = bool(head_raw & 0x80)
        has_head_map = bool(head_raw & 0x40)
        sec_size = 128 << ssize_code
        if primary_sector_size == 0 and nsec > 0:
            primary_sector_size = sec_size

        maps_bytes = nsec * (1 + int(has_cyl_map) + int(has_head_map))
        if pos + maps_bytes > size_bytes:
            raise FlexOsImdError(
                f"Truncated sector maps at track {len(tracks)} (cyl={cyl}, head={head}) in {source}"
            )
        sec_ids = tuple(buf[pos : pos + nsec])
        pos += nsec
        cyl_map = tuple(buf[pos : pos + nsec]) if has_cyl_map else (cyl,) * nsec
        if has_cyl_map:
            pos += nsec
        head_map = tuple(buf[pos : pos + nsec]) if has_head_map else (head,) * nsec
        if has_head_map:
            pos += nsec

        track_sectors: list[ImdSector] = []
        for si in range(nsec):
            if pos >= size_bytes:
                raise FlexOsImdError(
                    f"Truncated sector mode byte at track {len(tracks)} sector {si} in {source}"
                )
            smode = buf[pos]
            pos += 1
            if smode not in IMD_SECTOR_MODES:
                raise FlexOsImdError(
                    f"Invalid IMD sector mode {smode} at track {len(tracks)} sector {si} in {source}"
                )

            total_decoded_bytes += sec_size
            if total_decoded_bytes > MAX_RAW_IMAGE_BYTES:
                raise FlexOsImdError(
                    f"Decoded IMD payload exceeds limit {MAX_RAW_IMAGE_BYTES} bytes in {source}"
                )

            unavailable = smode == 0
            deleted = smode in (3, 4, 7, 8)
            data_error = smode in (5, 6, 7, 8)
            if smode == 0:
                sdata = b"\x00" * sec_size
            elif smode in (1, 3, 5, 7):
                if pos + sec_size > size_bytes:
                    raise FlexOsImdError(
                        f"Truncated normal sector data at track {len(tracks)} sector {si} in {source}"
                    )
                sdata = buf[pos : pos + sec_size]
                pos += sec_size
            else:
                if pos >= size_bytes:
                    raise FlexOsImdError(
                        f"Truncated compressed fill byte at track {len(tracks)} sector {si} in {source}"
                    )
                fill = buf[pos]
                pos += 1
                sdata = bytes([fill]) * sec_size

            smode_name = IMD_SECTOR_MODES[smode]
            sector_mode_counts[smode_name] = sector_mode_counts.get(smode_name, 0) + 1
            sector_obj = ImdSector(
                sector_id=sec_ids[si],
                cylinder_id=cyl_map[si],
                head_id=head_map[si],
                mode=smode,
                mode_name=smode_name,
                data=sdata,
                unavailable=unavailable,
                deleted=deleted,
                data_error=data_error,
            )
            track_sectors.append(sector_obj)
            # Store keyed by logical cylinder/head/sector_id (and physical track cyl/head fallback).
            sector_lookup[(cyl_map[si], head_map[si], sec_ids[si])] = sdata
            if (cyl, head, sec_ids[si]) not in sector_lookup:
                sector_lookup[(cyl, head, sec_ids[si])] = sdata

        tracks.append(
            ImdTrack(
                index=len(tracks),
                transfer_mode=t_mode,
                transfer_mode_name=IMD_TRANSFER_MODES[t_mode],
                cylinder=cyl,
                head=head,
                has_cylinder_map=has_cyl_map,
                has_head_map=has_head_map,
                num_sectors=nsec,
                sector_size=sec_size,
                sector_ids=sec_ids,
                sectors=tuple(track_sectors),
            )
        )
        max_cyl = max(max_cyl, cyl)
        max_head = max(max_head, head)
        max_spt = max(max_spt, nsec)

    if not tracks:
        raise FlexOsImdError(f"IMD image contains zero tracks in {source}")

    cylinders = max_cyl + 1
    heads = max_head + 1
    boot_sector = sector_lookup.get((0, 0, 1))
    bpb = _parse_bpb(boot_sector, cylinders, heads, max_spt)

    return ImdImage(
        source=source,
        sha256=hashlib.sha256(buf).hexdigest(),
        size_bytes=size_bytes,
        header_comment=header_comment,
        imd_version=imd_version,
        cylinders=cylinders,
        heads=heads,
        sectors_per_track=max_spt,
        sector_size=primary_sector_size,
        tracks=tuple(tracks),
        sector_mode_counts=dict(sorted(sector_mode_counts.items())),
        bpb=bpb,
        _sector_lookup=sector_lookup,
    )


def read_imd(path: str | Path) -> ImdImage:
    """Read and parse an ImageDisk .IMD file from disk."""
    p = Path(path)
    return parse_imd(p.read_bytes(), source=str(p))


def _decode_dos_datetime(time_word: int, date_word: int) -> str:
    if date_word == 0 and time_word == 0:
        return "1980-01-01T00:00:00"
    year = 1980 + ((date_word >> 9) & 0x7F)
    month = max(1, min(12, (date_word >> 5) & 0x0F))
    day = max(1, min(31, date_word & 0x1F))
    hour = min(23, (time_word >> 11) & 0x1F)
    minute = min(59, (time_word >> 5) & 0x3F)
    second = min(59, (time_word & 0x1F) * 2)
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}"


def _format_attr_flags(attr: int) -> str:
    chars = []
    for mask, ch in (
        (_ATTR_READ_ONLY, "R"),
        (_ATTR_HIDDEN, "H"),
        (_ATTR_SYSTEM, "S"),
        (_ATTR_VOLUME_ID, "V"),
        (_ATTR_DIRECTORY, "D"),
        (_ATTR_ARCHIVE, "A"),
    ):
        if attr & mask:
            chars.append(ch)
    return "".join(chars) or "-"


def _decode_83_name(raw11: bytes) -> str:
    name = raw11[:8].rstrip(b" ").decode("ascii", errors="replace")
    ext = raw11[8:11].rstrip(b" ").decode("ascii", errors="replace")
    if ext:
        return f"{name}.{ext}"
    return name


class _Fat12Reader:
    """Internal non-mounting FAT12 filesystem reader over an ImdImage."""

    def __init__(self, image: ImdImage) -> None:
        if image.bpb is None or not image.bpb.fat12_valid:
            raise FlexOsImdError(f"Image {image.source} does not contain a valid FAT12 BPB")
        self.image = image
        self.bpb = image.bpb
        self.bps = self.bpb.bytes_per_sector
        self.spc = self.bpb.sectors_per_cluster
        self.cluster_bytes = self.bps * self.spc
        self.spt = self.bpb.sectors_per_track or image.sectors_per_track
        self.heads = self.bpb.num_heads or image.heads
        if self.spt <= 0 or self.heads <= 0:
            raise FlexOsImdError(f"Invalid FAT12 geometry (spt={self.spt}, heads={self.heads})")

        self.fat_start_lba = self.bpb.reserved_sectors
        self.root_start_lba = self.fat_start_lba + (self.bpb.num_fats * self.bpb.sectors_per_fat)
        self.root_sectors = (self.bpb.root_entry_count * 32 + self.bps - 1) // self.bps
        self.data_start_lba = self.root_start_lba + self.root_sectors
        self.data_sectors = self.bpb.total_sectors - self.data_start_lba
        self.max_cluster = (self.data_sectors // self.spc) + 1
        self.fat_bytes = self._read_lba_span(self.fat_start_lba, self.bpb.sectors_per_fat)

    def _read_lba(self, lba: int) -> bytes:
        if lba < 0 or lba >= self.bpb.total_sectors:
            raise FlexOsImdError(f"FAT12 LBA {lba} out of bounds (total={self.bpb.total_sectors})")
        track_idx = lba // self.spt
        sec_id = (lba % self.spt) + 1
        cyl = track_idx // self.heads
        head = track_idx % self.heads
        sec = self.image.get_sector(cyl, head, sec_id)
        if sec is None:
            return b"\x00" * self.bps
        if len(sec) >= self.bps:
            return sec[: self.bps]
        return sec.ljust(self.bps, b"\x00")

    def _read_lba_span(self, start_lba: int, count: int) -> bytes:
        chunks = [self._read_lba(start_lba + i) for i in range(count)]
        return b"".join(chunks)

    def _next_cluster(self, cluster: int) -> int:
        byte_off = cluster + (cluster // 2)
        if byte_off + 2 > len(self.fat_bytes):
            return 0xFFF
        raw = struct.unpack_from("<H", self.fat_bytes, byte_off)[0]
        if cluster & 1:
            return (raw >> 4) & 0x0FFF
        return raw & 0x0FFF

    def read_cluster_chain(self, first_cluster: int, *, max_bytes: int) -> bytes:
        if first_cluster == 0:
            return b""
        if first_cluster < 2 or first_cluster > self.max_cluster:
            raise FlexOsImdError(
                f"Invalid FAT12 starting cluster {first_cluster} (valid 2..{self.max_cluster})"
            )
        out = bytearray()
        visited: set[int] = set()
        cluster = first_cluster
        while 2 <= cluster <= self.max_cluster:
            if cluster in visited:
                raise FlexOsImdError(f"Cyclic FAT12 cluster chain detected at cluster {cluster}")
            visited.add(cluster)
            lba = self.data_start_lba + ((cluster - 2) * self.spc)
            chunk = self._read_lba_span(lba, self.spc)
            remaining = max_bytes - len(out)
            if remaining <= 0:
                break
            out.extend(chunk[:remaining])
            nxt = self._next_cluster(cluster)
            if nxt >= 0xFF8:
                break
            if nxt == 0xFF7:
                raise FlexOsImdError(f"Bad FAT12 cluster marker 0xFF7 reached from cluster {cluster}")
            if nxt < 2 or nxt > self.max_cluster:
                break
            cluster = nxt
        return bytes(out)

    def _walk_directory_bytes(
        self,
        dir_bytes: bytes,
        prefix: str,
        depth: int,
        visited_dir_clusters: set[int],
        entries_out: list[Fat12Entry],
        *,
        include_dirs: bool,
    ) -> None:
        if depth > MAX_FAT12_DIR_DEPTH:
            raise FlexOsImdError(f"FAT12 directory recursion exceeds depth {MAX_FAT12_DIR_DEPTH}")

        for off in range(0, len(dir_bytes) - 31, 32):
            rec = dir_bytes[off : off + 32]
            first_byte = rec[0]
            if first_byte == 0x00:
                break
            if first_byte == 0xE5:
                continue
            attr = rec[11]
            if attr == _ATTR_LFN:
                continue
            if attr & _ATTR_VOLUME_ID:
                continue

            name = _decode_83_name(rec[0:11])
            if not name or name in (".", ".."):
                continue

            time_w, date_w, first_cluster, file_size = struct.unpack_from("<HHHI", rec, 22)
            is_dir = bool(attr & _ATTR_DIRECTORY)
            rel_path = f"{prefix}/{name}" if prefix else name

            if len(entries_out) >= MAX_FAT12_ENTRIES:
                raise FlexOsImdError(f"FAT12 entry count exceeds limit {MAX_FAT12_ENTRIES}")

            entry = Fat12Entry(
                path=rel_path,
                name=name,
                is_dir=is_dir,
                size_bytes=0 if is_dir else file_size,
                first_cluster=first_cluster,
                attributes=attr,
                attribute_flags=_format_attr_flags(attr),
                timestamp=_decode_dos_datetime(time_w, date_w),
            )

            if is_dir:
                if include_dirs:
                    entries_out.append(entry)
                if first_cluster >= 2 and first_cluster not in visited_dir_clusters:
                    visited_dir_clusters.add(first_cluster)
                    sub_bytes = self.read_cluster_chain(
                        first_cluster, max_bytes=MAX_RAW_IMAGE_BYTES
                    )
                    self._walk_directory_bytes(
                        sub_bytes,
                        rel_path,
                        depth + 1,
                        visited_dir_clusters,
                        entries_out,
                        include_dirs=include_dirs,
                    )
            else:
                entries_out.append(entry)

    def list_entries(self, *, include_dirs: bool = False) -> tuple[Fat12Entry, ...]:
        root_bytes = self._read_lba_span(self.root_start_lba, self.root_sectors)
        entries_out: list[Fat12Entry] = []
        self._walk_directory_bytes(
            root_bytes,
            "",
            0,
            set(),
            entries_out,
            include_dirs=include_dirs,
        )
        return tuple(entries_out)

    def read_entry_bytes(self, entry: Fat12Entry) -> bytes:
        if entry.is_dir:
            raise FlexOsImdError(f"Cannot read directory {entry.path!r} as file")
        if entry.size_bytes == 0:
            return b""
        if entry.size_bytes > MAX_RAW_IMAGE_BYTES:
            raise FlexOsImdError(
                f"FAT12 file {entry.path!r} size {entry.size_bytes} exceeds limit {MAX_RAW_IMAGE_BYTES}"
            )
        return self.read_cluster_chain(entry.first_cluster, max_bytes=entry.size_bytes)


def list_fat12_entries(image: ImdImage, *, include_dirs: bool = False) -> tuple[Fat12Entry, ...]:
    """List all FAT12 filesystem entries inside a parsed ImageDisk .IMD image without mounting."""
    return _Fat12Reader(image).list_entries(include_dirs=include_dirs)


def read_fat12_file(image: ImdImage, member_path: str) -> bytes:
    """Read a single FAT12 file from a parsed ImageDisk .IMD image (case-insensitive path)."""
    norm = member_path.replace("\\", "/").lstrip("/")
    reader = _Fat12Reader(image)
    entries = reader.list_entries(include_dirs=False)
    for entry in entries:
        if entry.path == norm:
            return reader.read_entry_bytes(entry)
    low = norm.lower()
    for entry in entries:
        if entry.path.lower() == low:
            return reader.read_entry_bytes(entry)
    raise FileNotFoundError(f"FAT12 member {member_path!r} not found in {image.source}")


def _validate_safe_relpath(rel_path: str) -> Path:
    if not rel_path or "\x00" in rel_path:
        raise FlexOsImdError(f"Unsafe FAT12 path: {rel_path!r}")
    if any(ord(ch) < 0x20 for ch in rel_path):
        raise FlexOsImdError(f"Control character forbidden in FAT12 path: {rel_path!r}")
    if rel_path.startswith(("/", "\\")) or (len(rel_path) >= 2 and rel_path[1] == ":"):
        raise FlexOsImdError(f"Absolute FAT12 path forbidden: {rel_path!r}")
    norm = rel_path.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise FlexOsImdError(f"Path traversal forbidden in FAT12 path: {rel_path!r}")
    return Path(*parts)


def _ensure_safe_output_dir(output_dir: Path) -> Path:
    probe = Path(output_dir.anchor) if output_dir.is_absolute() else Path(".")
    for part in output_dir.parts:
        if part in (output_dir.anchor, ".", ""):
            continue
        probe = probe / part
        if probe.is_symlink():
            raise FlexOsImdError(f"Symlink component not allowed in output path: {probe}")
    output_dir.mkdir(parents=True, exist_ok=True)
    if output_dir.is_symlink():
        raise FlexOsImdError(f"Output directory cannot be a symlink: {output_dir}")
    return output_dir.resolve()


def extract_fat12_files(
    image: ImdImage,
    output_dir: str | Path,
    *,
    overwrite: bool = False,
    max_output: int = DEFAULT_MAX_OUTPUT,
    max_files: int = DEFAULT_MAX_FILES,
) -> list[dict[str, object]]:
    """Safely extract all FAT12 files from an ImageDisk .IMD image with traversal & quota guards."""
    if max_output < 0 or max_files < 0:
        raise FlexOsImdError("max_output and max_files must be non-negative")

    reader = _Fat12Reader(image)
    entries = reader.list_entries(include_dirs=False)
    if len(entries) > max_files:
        raise FlexOsImdError(
            f"FAT12 image contains {len(entries)} files, exceeding max_files={max_files}"
        )

    out_base = Path(output_dir)
    root = _ensure_safe_output_dir(out_base)

    planned: list[tuple[Fat12Entry, Path, Path]] = []
    planned_bytes = 0
    for entry in entries:
        rel = _validate_safe_relpath(entry.path)
        dest = (root / rel).resolve()
        try:
            dest.relative_to(root)
        except ValueError as err:
            raise FlexOsImdError(f"Resolved member escapes output directory: {entry.path!r}") from err
        if planned_bytes + entry.size_bytes > max_output:
            raise FlexOsImdError(
                f"FAT12 extraction exceeds max_output={max_output} bytes at {entry.path!r}"
            )
        planned_bytes += entry.size_bytes
        planned.append((entry, rel, dest))

    extracted: list[dict[str, object]] = []
    for entry, rel, dest in planned:
        cur = root
        for part in rel.parts[:-1]:
            cur = cur / part
            if cur.is_symlink():
                raise FlexOsImdError(f"Symlink parent directory not allowed: {cur}")
            cur.mkdir(exist_ok=True)

        if dest.is_symlink():
            raise FlexOsImdError(f"Refusing to overwrite symlink destination: {dest}")
        if dest.exists() and not overwrite:
            raise FlexOsImdError(f"Destination already exists (use overwrite=True): {dest}")

        tmp_dest = dest.with_name(dest.name + ".tmp")
        if tmp_dest.is_symlink():
            raise FlexOsImdError(f"Refusing to use symlink temp path: {tmp_dest}")

        blob = reader.read_entry_bytes(entry)
        tmp_dest.write_bytes(blob)
        os.replace(tmp_dest, dest)
        extracted.append(
            {
                "path": entry.path,
                "rel_path": rel.as_posix(),
                "output_path": str(out_base / rel),
                "bytes_written": len(blob),
                "declared_size": entry.size_bytes,
                "timestamp": entry.timestamp,
            }
        )

    return extracted
