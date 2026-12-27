"""Pure-stdlib parser and relocation-bitmap verifier for CP/M .PRL / .SPR / .RSP binaries.

Digital Research Page-Relocatable format (MP/M, CP/NET, CP/M Plus):
  0x0000: 0x00 (reserved)
  0x0001..0x0002: code_size (uint16 LE)
  0x0003: 0x00 (reserved)
  0x0004..0x0005: bss_size (uint16 LE, additional RAM bytes)
  0x0006..0x00FF: reserved (0x00 in standard DRI .PRL/.SPR)
  0x0100..0x0100+code_size-1: 8080/Z80 code+data payload (assembled at 0x0100)
  0x0100+code_size..: MSB-first relocation bitmap, ceil(code_size / 8) bytes
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct

HEADER_SIZE = 256
MAX_CODE_SIZE = 65536


class CpmPrlError(ValueError):
    """Raised when a buffer is not a valid Digital Research .PRL / .SPR / .RSP file."""


@dataclass(frozen=True)
class CpmPrlImage:
    source: str
    sha256: str
    sha384: str
    file_size: int
    code_size: int
    bss_size: int
    bitmap_bytes: int
    reloc_offsets: tuple[int, ...]
    trailing_pad_bytes: int
    code: bytes

    def to_dict(self, *, include_offsets: bool = False) -> dict[str, object]:
        out: dict[str, object] = {
            "format": "cpm_prl_spr",
            "source": self.source,
            "sha256": self.sha256,
            "sha384": self.sha384,
            "file_size": self.file_size,
            "code_size": self.code_size,
            "code_size_hex": f"0x{self.code_size:04x}",
            "bss_size": self.bss_size,
            "bitmap_bytes": self.bitmap_bytes,
            "reloc_fixup_count": len(self.reloc_offsets),
            "trailing_pad_bytes": self.trailing_pad_bytes,
            "record_aligned_128": (self.file_size % 128 == 0),
        }
        if include_offsets:
            out["reloc_offsets"] = [f"0x{off:04x}" for off in self.reloc_offsets]
        return out


def is_cpm_prl(data: bytes) -> bool:
    if len(data) < HEADER_SIZE + 2:
        return False
    if data[0] != 0 or data[3] != 0:
        return False
    code_size = struct.unpack_from("<H", data, 1)[0]
    if code_size == 0 or code_size > MAX_CODE_SIZE:
        return False
    bitmap_bytes = (code_size + 7) // 8
    min_len = HEADER_SIZE + code_size + bitmap_bytes
    if len(data) < min_len:
        return False
    # Standard DRI .PRL/.SPR files are padded to a 128-byte CP/M record boundary (<= 255 B slack)
    return (len(data) - min_len) <= 256


def parse_cpm_prl(data: bytes, source: str = "<bytes>") -> CpmPrlImage:
    """Parse and verify a Digital Research .PRL, .SPR, or .RSP page-relocatable binary."""
    if len(data) < HEADER_SIZE:
        raise CpmPrlError(f"buffer too short ({len(data)} B < {HEADER_SIZE} B header)")
    if data[0] != 0 or data[3] != 0:
        raise CpmPrlError(f"unexpected non-zero reserved header bytes: byte0=0x{data[0]:02x}, byte3=0x{data[3]:02x}")

    code_size = struct.unpack_from("<H", data, 1)[0]
    bss_size = struct.unpack_from("<H", data, 4)[0]
    if code_size == 0:
        raise CpmPrlError("PRL/SPR header specifies code_size == 0")

    bitmap_bytes = (code_size + 7) // 8
    bitmap_off = HEADER_SIZE + code_size
    min_total = bitmap_off + bitmap_bytes
    if len(data) < min_total:
        raise CpmPrlError(
            f"truncated PRL/SPR image: need {min_total} B (256 + {code_size} + {bitmap_bytes}), got {len(data)} B"
        )

    code = data[HEADER_SIZE:bitmap_off]
    bitmap = data[bitmap_off:min_total]
    offsets: list[int] = []
    for byte_idx in range(code_size):
        b = bitmap[byte_idx >> 3]
        bit_mask = 0x80 >> (byte_idx & 7)
        if b & bit_mask:
            offsets.append(byte_idx)

    return CpmPrlImage(
        source=source,
        sha256=hashlib.sha256(data).hexdigest(),
        sha384=hashlib.sha384(data).hexdigest(),
        file_size=len(data),
        code_size=code_size,
        bss_size=bss_size,
        bitmap_bytes=bitmap_bytes,
        reloc_offsets=tuple(offsets),
        trailing_pad_bytes=len(data) - min_total,
        code=code,
    )
