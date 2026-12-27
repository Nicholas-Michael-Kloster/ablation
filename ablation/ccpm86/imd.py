"""Pure-stdlib Dave Dunfield ImageDisk (.IMD) floppy archive parser and raw decoder."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
from typing import Any

IMD_MAGIC_PREFIX = b"IMD "
MAX_IMD_BYTES = 8 * 1024 * 1024  # 8 MiB safety ceiling for floppy images

IMD_MODE_NAMES: dict[int, str] = {
    0: "500kbps_FM",
    1: "300kbps_FM",
    2: "250kbps_FM",
    3: "500kbps_MFM",
    4: "300kbps_MFM",
    5: "250kbps_MFM",
}

PC_FLOPPY_PROFILES: dict[int, str] = {
    163840: "160KB_5.25_SS_8SEC",
    184320: "180KB_5.25_SS_9SEC",
    256256: "250KB_8IN_SSSD_26SEC",
    327680: "320KB_5.25_DS_8SEC",
    368640: "360KB_5.25_DS_9SEC",
    737280: "720KB_3.5_DD_9SEC",
    1228800: "1.2MB_5.25_HD_15SEC",
    1474560: "1.44MB_3.5_HD_18SEC",
}


class ImdFormatError(ValueError):
    """Raised when an input buffer is not a valid ImageDisk (.IMD) file."""


@dataclass(frozen=True)
class ImdTrack:
    mode: int
    mode_name: str
    cylinder: int
    head: int
    sector_count: int
    sector_size: int
    sector_map: tuple[int, ...]
    cylinder_map: tuple[int, ...]
    head_map: tuple[int, ...]
    sector_types: dict[int, int]
    sectors: dict[int, bytes]
    unavailable_sectors: tuple[int, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "mode_name": self.mode_name,
            "cylinder": self.cylinder,
            "head": self.head,
            "sector_count": self.sector_count,
            "sector_size": self.sector_size,
            "sector_map": list(self.sector_map),
            "unavailable_sectors": list(self.unavailable_sectors),
        }


@dataclass(frozen=True)
class ImdImage:
    source: str
    source_sha256: str
    comment: str
    tracks: tuple[ImdTrack, ...]
    cylinders: int
    heads: int
    sectors_per_track: int
    sector_size: int
    raw_bytes: bytes
    raw_sha256: str
    pc_profile: str
    pc_bios_bootable: bool
    boot_signature_hex: str

    def to_dict(self, *, include_tracks: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "source": self.source,
            "source_sha256": self.source_sha256,
            "comment": self.comment,
            "track_count": len(self.tracks),
            "cylinders": self.cylinders,
            "heads": self.heads,
            "sectors_per_track": self.sectors_per_track,
            "sector_size": self.sector_size,
            "raw_size": len(self.raw_bytes),
            "raw_sha256": self.raw_sha256,
            "pc_profile": self.pc_profile,
            "pc_bios_bootable": self.pc_bios_bootable,
            "boot_signature_hex": self.boot_signature_hex,
            "modes": sorted({t.mode_name for t in self.tracks}),
        }
        if include_tracks:
            payload["tracks"] = [t.to_dict() for t in self.tracks]
        return payload


def is_imd_bytes(data: bytes) -> bool:
    """Fast check for Dave Dunfield ImageDisk header signature and 0x1A terminator."""
    if len(data) < 10 or not data.startswith(IMD_MAGIC_PREFIX):
        return False
    eof_idx = data.find(b"\x1a", 0, min(len(data), 4096))
    return eof_idx > 4


def assert_not_inside_git_repo(path: Path) -> None:
    """Refuse to write extracted proprietary disk binaries inside any git repository."""
    resolved = path.resolve(strict=False)
    for parent in (resolved, *resolved.parents):
        if (parent / ".git").exists():
            raise PermissionError(
                f"Refusing to write extracted disk artifact inside git repository ({parent}): {path}"
            )


def parse_imd_bytes(data: bytes, *, source: str = "<memory>") -> ImdImage:
    """Decode an ImageDisk (.IMD) byte buffer into tracks and a linear raw sector image."""
    if not data:
        raise ImdFormatError("Empty IMD input")
    if len(data) > MAX_IMD_BYTES:
        raise ImdFormatError(f"IMD input exceeds safety limit ({len(data)} > {MAX_IMD_BYTES})")
    if not data.startswith(IMD_MAGIC_PREFIX):
        raise ImdFormatError("Missing 'IMD ' magic prefix")

    eof_idx = data.find(b"\x1a")
    if eof_idx < 0:
        raise ImdFormatError("Missing 0x1A ASCII header terminator")

    comment = data[:eof_idx].decode("ascii", errors="replace").strip()
    pos = eof_idx + 1
    tracks: list[ImdTrack] = []
    track_lookup: dict[tuple[int, int], ImdTrack] = {}

    while pos < len(data):
        if pos + 5 > len(data):
            raise ImdFormatError(f"Truncated track header at byte offset {pos}")
        mode, cyl, head_raw, nsec, scode = data[pos : pos + 5]
        pos += 5

        if mode not in IMD_MODE_NAMES:
            raise ImdFormatError(f"Invalid IMD transfer mode {mode} at offset {pos - 5}")
        if scode > 6:
            raise ImdFormatError(f"Invalid IMD sector size code {scode} at offset {pos - 1}")

        head = head_raw & 0x3F
        has_cyl_map = bool(head_raw & 0x80)
        has_head_map = bool(head_raw & 0x40)
        ssize = 128 << scode

        map_need = nsec * (1 + int(has_cyl_map) + int(has_head_map))
        if pos + map_need > len(data):
            raise ImdFormatError(f"Truncated sector/cylinder/head map at cyl={cyl} head={head}")

        sec_map = tuple(data[pos : pos + nsec])
        pos += nsec
        if has_cyl_map:
            cyl_map = tuple(data[pos : pos + nsec])
            pos += nsec
        else:
            cyl_map = (cyl,) * nsec
        if has_head_map:
            head_map = tuple(data[pos : pos + nsec])
            pos += nsec
        else:
            head_map = (head,) * nsec

        sectors: dict[int, bytes] = {}
        sec_types: dict[int, int] = {}
        unavailable: list[int] = []

        for sec_id in sec_map:
            if pos >= len(data):
                raise ImdFormatError(f"Truncated sector type byte at cyl={cyl} head={head} sec={sec_id}")
            stype = data[pos]
            pos += 1
            sec_types[sec_id] = stype
            if stype == 0:
                unavailable.append(sec_id)
                sectors[sec_id] = bytes([0xE5]) * ssize
            elif stype in (1, 3, 5, 7):
                if pos + ssize > len(data):
                    raise ImdFormatError(f"Truncated raw sector payload at cyl={cyl} head={head} sec={sec_id}")
                sectors[sec_id] = data[pos : pos + ssize]
                pos += ssize
            elif stype in (2, 4, 6, 8):
                if pos >= len(data):
                    raise ImdFormatError(f"Truncated RLE fill byte at cyl={cyl} head={head} sec={sec_id}")
                fill_val = data[pos]
                pos += 1
                sectors[sec_id] = bytes([fill_val]) * ssize
            else:
                raise ImdFormatError(f"Unknown IMD sector record type {stype} at offset {pos - 1}")

        trk = ImdTrack(
            mode=mode,
            mode_name=IMD_MODE_NAMES[mode],
            cylinder=cyl,
            head=head,
            sector_count=nsec,
            sector_size=ssize,
            sector_map=sec_map,
            cylinder_map=cyl_map,
            head_map=head_map,
            sector_types=sec_types,
            sectors=sectors,
            unavailable_sectors=tuple(unavailable),
        )
        tracks.append(trk)
        track_lookup[(cyl, head)] = trk

    if not tracks:
        raise ImdFormatError("IMD file contains zero tracks")

    max_cyl = max(t.cylinder for t in tracks)
    max_head = max(t.head for t in tracks)
    max_nsec = max(t.sector_count for t in tracks)
    primary_ssize = max(t.sector_size for t in tracks)

    raw = bytearray()
    for c in range(max_cyl + 1):
        for h in range(max_head + 1):
            trk = track_lookup.get((c, h))
            if trk is None:
                raw.extend(bytes([0xE5]) * (max_nsec * primary_ssize))
                continue
            if all(sid in trk.sectors for sid in range(1, trk.sector_count + 1)):
                order = range(1, trk.sector_count + 1)
            else:
                order = sorted(trk.sectors.keys())
            for sid in order:
                raw.extend(trk.sectors[sid])

    raw_bytes = bytes(raw)
    pc_profile = PC_FLOPPY_PROFILES.get(len(raw_bytes), "CUSTOM_GEOMETRY")
    pc_bootable = bool(primary_ssize == 512 and len(raw_bytes) in PC_FLOPPY_PROFILES)
    boot_sig = raw_bytes[510:512].hex() if len(raw_bytes) >= 512 else ""

    return ImdImage(
        source=source,
        source_sha256=hashlib.sha256(data).hexdigest(),
        comment=comment,
        tracks=tuple(tracks),
        cylinders=max_cyl + 1,
        heads=max_head + 1,
        sectors_per_track=max_nsec,
        sector_size=primary_ssize,
        raw_bytes=raw_bytes,
        raw_sha256=hashlib.sha256(raw_bytes).hexdigest(),
        pc_profile=pc_profile,
        pc_bios_bootable=pc_bootable,
        boot_signature_hex=boot_sig,
    )


def read_imd(path: str | Path) -> ImdImage:
    """Read and parse an ImageDisk (.IMD) file from disk strictly read-only."""
    p = Path(path)
    return parse_imd_bytes(p.read_bytes(), source=str(p))


def imd_to_raw_disk(
    imd: ImdImage,
    dst_path: str | Path,
    *,
    stamp_seabios_boot_sig: bool = False,
    apply_seabios_stack_shim: bool = False,
) -> dict[str, Any]:
    """Write a decoded linear floppy image outside any git repository.

    When `stamp_seabios_boot_sig=True` and sector 0 ends with authentic 1982
    IBM PC `0x00 0x00` padding at offsets 510..511, stamps `0x55 0xAA` strictly
    on the output copy so QEMU SeaBIOS boots it.

    When `apply_seabios_stack_shim=True` and sector 0 starts with the authentic
    1982 Track-0 prologue `ljmp 07C0:0005` (`ea 05 00 c0 07`) with unused zero
    slack at `0x1E8..0x1FD`, installs a 15-byte ephemeral stack-relocation shim
    (`SS:SP = 1B00:0FF0`) to prevent SeaBIOS's `0000:7C00` stack from colliding
    with `CCPM.SYS` at `0x06F00` (1981 IBM PC 5150 BIOS used `0030:0100`).
    """
    dst = Path(dst_path)
    assert_not_inside_git_repo(dst)
    buf = bytearray(imd.raw_bytes)
    stamped = False
    shimmed = False
    if stamp_seabios_boot_sig and imd.pc_bios_bootable and len(buf) >= 512 and buf[510:512] == b"\x00\x00":
        buf[510] = 0x55
        buf[511] = 0xAA
        stamped = True
    if (
        apply_seabios_stack_shim
        and imd.pc_bios_bootable
        and len(buf) >= 512
        and bytes(buf[0:5]) == b"\xea\x05\x00\xc0\x07"
        and all(b == 0 for b in buf[0x1E8:0x1FE])
    ):
        shim = bytes(
            [
                0xFA,  # cli
                0xB8,
                0x00,
                0x1B,  # mov ax, 0x1b00
                0x8E,
                0xD0,  # mov ss, ax
                0xBC,
                0xF0,
                0x0F,  # mov sp, 0x0ff0
                0xFB,  # sti
                0xEA,
                0x05,
                0x00,
                0xC0,
                0x07,  # ljmp 07c0:0005
            ]
        )
        buf[0:5] = b"\xea\xe8\x01\xc0\x07"
        buf[0x1E8 : 0x1E8 + len(shim)] = shim
        shimmed = True
    out = bytes(buf)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(out)
    return {
        "source": imd.source,
        "output_path": str(dst),
        "raw_size": len(out),
        "source_sha256": imd.source_sha256,
        "raw_sha256": imd.raw_sha256,
        "output_sha256": hashlib.sha256(out).hexdigest(),
        "seabios_boot_sig_stamped": stamped,
        "seabios_stack_shim_applied": shimmed,
    }
