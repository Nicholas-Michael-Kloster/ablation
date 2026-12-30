"""Pure-stdlib MetaWare High C .TAC container forensic classifier and POSTLINK .286 detector."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
from pathlib import Path
import struct

from .cmd286 import FlexOs286Error, HEADER_SIZE, parse_flexos_286

# Empirical 16-byte and 48-byte common compressed tar-header preamble shared across
# all 8 MetaWare High C v1.3 FlexOS .TAC archives (1.TAC, SMALL..OVERLAYS.TAC, UTILS.TAC).
TAC_MAGIC_16 = bytes.fromhex("40050448539001020206410000020428")
TAC_COMMON_PREFIX_48 = bytes.fromhex(
    "40050448539001020206410000020428"
    "4960e004024420904005054113211004"
    "04502150100203201ec1e10300200ad0"
)

KNOWN_HIC_TAC_ROLES: dict[str, str] = {
    "1.tac": "compiler_core_includes_and_support",
    "small.tac": "small_memory_model_runtime_libs",
    "medium.tac": "medium_memory_model_runtime_libs",
    "compact.tac": "compact_memory_model_runtime_libs",
    "big.tac": "big_memory_model_runtime_libs",
    "large.tac": "large_memory_model_runtime_libs",
    "overlays.tac": "overlay_linker_and_runtime_support",
    "utils.tac": "metaware_high_c_utilities",
}

MAX_TAC_BYTES = 64 * 1024 * 1024


class FlexOsTacError(ValueError):
    """Raised when an input is not a valid MetaWare High C .TAC container."""


@dataclass(frozen=True)
class MetaWareTacInfo:
    source: str
    sha256: str
    size_bytes: int
    magic_hex: str
    common_prefix_match_bytes: int
    is_canonical_metaware_tac: bool
    compression_pipeline: str
    package_role: str
    shannon_entropy_bits: float
    unique_byte_values: int
    first_divergence_offset: int
    divergence_preview_hex: str
    opaque_compression: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "format": "METAWARE_HIGH_C_TAC",
            "magic_hex": self.magic_hex,
            "common_prefix_match_bytes": self.common_prefix_match_bytes,
            "is_canonical_metaware_tac": self.is_canonical_metaware_tac,
            "compression_pipeline": self.compression_pipeline,
            "package_role": self.package_role,
            "shannon_entropy_bits": round(self.shannon_entropy_bits, 6),
            "unique_byte_values": self.unique_byte_values,
            "first_divergence_offset": self.first_divergence_offset,
            "divergence_preview_hex": self.divergence_preview_hex,
            "opaque_compression": self.opaque_compression,
        }


@dataclass(frozen=True)
class Postlink286Report:
    """POSTLINK enhanced .286 fast-load classification report (Nov 8, 1985 CDOS/FlexOS spec)."""

    source: str
    sha256: str
    size_bytes: int
    variant: str
    is_postlink_enhanced: bool
    classification: str
    fastload_marker: str | None
    fastload_table_paragraphs: int
    fastload_table_bytes: int
    fastload_aux_paragraphs: int
    fastload_nonzero_bytes: int
    fastload_header_words: tuple[int, ...]
    header_flags: int
    fixups_eliminated: bool
    fixup_count: int
    code_size: int
    data_size: int
    group_count: int

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "format": "FLEXOS_286_POSTLINK_REPORT",
            "variant": self.variant,
            "is_postlink_enhanced": self.is_postlink_enhanced,
            "classification": self.classification,
            "fastload_marker": self.fastload_marker,
            "fastload_table_paragraphs": self.fastload_table_paragraphs,
            "fastload_table_bytes": self.fastload_table_bytes,
            "fastload_aux_paragraphs": self.fastload_aux_paragraphs,
            "fastload_nonzero_bytes": self.fastload_nonzero_bytes,
            "fastload_header_words": [f"0x{w:04x}" for w in self.fastload_header_words],
            "header_flags": f"0x{self.header_flags:02x}",
            "fixups_eliminated": self.fixups_eliminated,
            "fixup_count": self.fixup_count,
            "code_size": self.code_size,
            "data_size": self.data_size,
            "group_count": self.group_count,
        }


def _shannon_entropy(data: bytes) -> tuple[float, int]:
    total = len(data)
    if total == 0:
        return 0.0, 0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    entropy = 0.0
    unique = 0
    for cnt in counts:
        if cnt:
            unique += 1
            p = cnt / total
            entropy -= p * math.log2(p)
    return entropy, unique


def _infer_tac_role(source: str) -> str:
    leaf = source.rsplit("::", 1)[-1].replace("\\", "/").rsplit("/", 1)[-1].lower()
    return KNOWN_HIC_TAC_ROLES.get(leaf, "generic_metaware_tac_archive")


def is_metaware_tac(data: bytes) -> bool:
    """Return True if *data* matches the MetaWare High C .TAC compressed archive preamble."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return False
    if len(data) < len(TAC_MAGIC_16):
        return False
    return bytes(data[: len(TAC_MAGIC_16)]) == TAC_MAGIC_16


def parse_metaware_tac(data: bytes, source: str = "<bytes>") -> MetaWareTacInfo:
    """Inspect and classify a MetaWare High C .TAC container (strictly read-only, fail-closed)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise FlexOsTacError("Input must be bytes-like")
    buf = bytes(data)
    size_bytes = len(buf)
    if size_bytes < len(TAC_MAGIC_16):
        raise FlexOsTacError(
            f"Truncated .TAC container ({size_bytes} < {len(TAC_MAGIC_16)} bytes) in {source}"
        )
    if size_bytes > MAX_TAC_BYTES:
        raise FlexOsTacError(
            f".TAC container size {size_bytes} exceeds limit {MAX_TAC_BYTES} in {source}"
        )
    if not is_metaware_tac(buf):
        raise FlexOsTacError(
            f"Unrecognized .TAC preamble {buf[:16].hex()} in {source} "
            f"(expected {TAC_MAGIC_16.hex()})"
        )

    prefix_match = 0
    for i in range(min(size_bytes, len(TAC_COMMON_PREFIX_48))):
        if buf[i] == TAC_COMMON_PREFIX_48[i]:
            prefix_match = i + 1
        else:
            break

    entropy, unique = _shannon_entropy(buf)
    div_slice = buf[prefix_match : min(size_bytes, prefix_match + 16)]

    return MetaWareTacInfo(
        source=source,
        sha256=hashlib.sha256(buf).hexdigest(),
        size_bytes=size_bytes,
        magic_hex=buf[:16].hex(),
        common_prefix_match_bytes=prefix_match,
        is_canonical_metaware_tac=(prefix_match >= len(TAC_COMMON_PREFIX_48)),
        compression_pipeline="metaware_cx_compressed_tar",
        package_role=_infer_tac_role(source),
        shannon_entropy_bits=entropy,
        unique_byte_values=unique,
        first_divergence_offset=prefix_match,
        divergence_preview_hex=div_slice.hex(),
        opaque_compression=True,
    )


def read_metaware_tac(path: str | Path) -> MetaWareTacInfo:
    """Read and inspect a MetaWare High C .TAC file from disk."""
    p = Path(path)
    return parse_metaware_tac(p.read_bytes(), source=str(p))


def detect_postlink_286(data: bytes, source: str = "<bytes>") -> Postlink286Report:
    """Detect and classify whether a FlexOS .286 binary has been enhanced by POSTLINK fast-load."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise FlexOs286Error("Input must be bytes-like")
    buf = bytes(data)
    img = parse_flexos_286(buf, source=source)

    fastload_para = 0
    fastload_aux_para = 0
    fastload_nonzero = 0
    header_words: tuple[int, ...] = ()
    if img.fastload_marker is not None and len(buf) >= HEADER_SIZE:
        fastload_para = struct.unpack_from("<H", buf, 0x52)[0]
        fastload_aux_para = struct.unpack_from("<H", buf, 0x56)[0]
        fl_end = min(len(buf), HEADER_SIZE + img.fastload_bytes)
        fl_region = buf[HEADER_SIZE:fl_end]
        fastload_nonzero = sum(1 for b in fl_region if b != 0)
        word_count = min(4, len(fl_region) // 2)
        if word_count > 0:
            header_words = struct.unpack_from(f"<{word_count}H", fl_region, 0)

    fixups_eliminated = (img.header_flags == 0x00) and (len(img.fixups) == 0)
    is_postlink = (
        img.variant == "fastload"
        and img.fastload_marker is not None
        and img.fastload_bytes > 0
        and fixups_eliminated
    )

    if is_postlink:
        classification = "postlink_fastload_286"
    elif img.variant == "relocatable":
        classification = "relocatable_286_with_fixups"
    elif img.variant == "flat32":
        classification = "flat32_286"
    else:
        classification = "standard_286"

    return Postlink286Report(
        source=img.source,
        sha256=img.sha256,
        size_bytes=len(buf),
        variant=img.variant,
        is_postlink_enhanced=is_postlink,
        classification=classification,
        fastload_marker=img.fastload_marker,
        fastload_table_paragraphs=fastload_para,
        fastload_table_bytes=img.fastload_bytes,
        fastload_aux_paragraphs=fastload_aux_para,
        fastload_nonzero_bytes=fastload_nonzero,
        fastload_header_words=header_words,
        header_flags=img.header_flags,
        fixups_eliminated=fixups_eliminated,
        fixup_count=len(img.fixups),
        code_size=len(img.code_bytes),
        data_size=len(img.data_bytes),
        group_count=len(img.groups),
    )


def read_postlink_286(path: str | Path) -> Postlink286Report:
    """Read a FlexOS .286 binary from disk and run POSTLINK fast-load detection."""
    p = Path(path)
    return detect_postlink_286(p.read_bytes(), source=str(p))
