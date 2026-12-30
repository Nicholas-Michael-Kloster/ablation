"""Static Bitstream Fontware 0x7e63 ('~c') 12-bit LE LZW decoder and Stage-2 detector.

Format specification (16-bit Digital Research GEM / Bitstream Fontware):
  Offset 0..1 : u16 signature = 0x637e (bytes 7e 63, ASCII '~c')
  Offset 2..5 : u32 uncompressed_length (little-endian)
  Offset 6..  : 12-bit little-endian packed LZW code stream
                Every 3 bytes hold two 12-bit codes:
                  code0 = b0 | ((b1 & 0x0F) << 8)
                  code1 = (b1 >> 4) | (b2 << 4)
                Dictionary initializes 0..255 = single bytes,
                clear_code = 256, first new code = 257, max = 4095.

Optionally chains Stage-2 inspection or Unicorn real-mode unpacking via
``ablation.gem.memory_unpack`` when the decompressed payload is itself a
MEMORY$-packed real-mode executable (raw ``9c55568ccd83c510`` or MZ with
``CS:IP=0xFFF0:0x0100`` and ``relocs=0``). Never executes binaries natively.
"""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from typing import Any

SIGNATURE = b"\x7e\x63"
CLEAR_CODE = 256
FIRST_CODE = 257
MAX_CODES = 4096
MEMORY_STUB = b"\x9c\x55\x56\x8c\xcd\x83\xc5\x10"
DEFAULT_MAX_OUTPUT_SIZE = 16 * 1024 * 1024  # 16 MiB fail-closed bomb guard
_SINGLE_BYTES: tuple[bytes, ...] = tuple(bytes((k,)) for k in range(256))
_BASE_ENCODE_TABLE: dict[bytes, int] = {_SINGLE_BYTES[k]: k for k in range(256)}


class FontwareLzwError(ValueError):
    """Raised when a Bitstream 0x7e63 LZW stream is malformed or exceeds bounds."""


def is_7e63(data: bytes) -> bool:
    """Return True if *data* begins with the 6-byte Bitstream 0x7e63 header."""
    return len(data) >= 6 and data[:2] == SIGNATURE


def _pack_12bit_le(codes: list[int]) -> bytes:
    """Pack a sequence of 12-bit integers into the little-endian 3-bytes-per-2-codes layout."""
    out = bytearray()
    i = 0
    n = len(codes)
    while i < n:
        c0 = codes[i] & 0x0FFF
        if i + 1 < n:
            c1 = codes[i + 1] & 0x0FFF
            out.append(c0 & 0xFF)
            out.append(((c0 >> 8) & 0x0F) | ((c1 & 0x0F) << 4))
            out.append((c1 >> 4) & 0xFF)
            i += 2
        else:
            out.append(c0 & 0xFF)
            out.append((c0 >> 8) & 0x0F)
            i += 1
    return bytes(out)


def compress_7e63(payload: bytes, *, clear_interval: int | None = None) -> bytes:
    """Encode *payload* into a clean-room Bitstream 0x7e63 12-bit LE LZW stream."""
    header = SIGNATURE + struct.pack("<I", len(payload))
    if not payload:
        return header

    table: dict[bytes, int] = _BASE_ENCODE_TABLE.copy()
    next_code = FIRST_CODE
    codes: list[int] = []
    since_clear = 0
    sb = _SINGLE_BYTES

    w = sb[payload[0]]
    for b in payload[1:]:
        ch = sb[b]
        wc = w + ch
        if wc in table:
            w = wc
        else:
            codes.append(table[w])
            since_clear += 1
            if next_code < MAX_CODES:
                table[wc] = next_code
                next_code += 1
            if next_code >= MAX_CODES or (clear_interval and since_clear >= clear_interval):
                codes.append(CLEAR_CODE)
                table = _BASE_ENCODE_TABLE.copy()
                next_code = FIRST_CODE
                since_clear = 0
            w = ch
    codes.append(table[w])
    return header + _pack_12bit_le(codes)


def decompress_7e63(
    data: bytes,
    *,
    max_output_size: int = DEFAULT_MAX_OUTPUT_SIZE,
) -> tuple[bytes, dict[str, Any]]:
    """Decode a Bitstream Fontware 0x7e63 12-bit little-endian LZW stream."""
    if len(data) < 6 or data[:2] != SIGNATURE:
        raise FontwareLzwError("not a Bitstream 0x7e63 stream")

    expected_len = struct.unpack_from("<I", data, 2)[0]
    if expected_len > max_output_size:
        raise FontwareLzwError(
            f"declared uncompressed size {expected_len} exceeds safety limit {max_output_size}"
        )

    stream = data[6:]
    if expected_len == 0:
        return b"", {
            "compressed_size": len(data),
            "declared_uncompressed_size": 0,
            "decoded_size": 0,
            "codes_total": 0,
            "codes_used": 0,
            "clear_resets": 0,
            "sha256": hashlib.sha256(b"").hexdigest(),
        }

    codes: list[int] = []
    i = 0
    n = len(stream)
    while i + 1 < n:
        b0 = stream[i]
        b1 = stream[i + 1]
        codes.append(b0 | ((b1 & 0x0F) << 8))
        if i + 2 < n:
            b2 = stream[i + 2]
            codes.append((b1 >> 4) | (b2 << 4))
            i += 3
        else:
            break

    table: list[bytes] = list(_SINGLE_BYTES) + [b""] * (MAX_CODES - 256)
    next_code = FIRST_CODE
    out = bytearray()
    prev: bytes | None = None
    clear_hits = 0
    used_codes = 0

    for idx, code in enumerate(codes):
        used_codes = idx + 1
        if code == CLEAR_CODE:
            next_code = FIRST_CODE
            prev = None
            clear_hits += 1
            continue
        if code < next_code and code != CLEAR_CODE:
            entry = table[code]
        elif code == next_code and prev is not None:
            entry = prev + prev[:1]
        else:
            raise FontwareLzwError(
                f"invalid LZW code {code:#x} at code index {idx} "
                f"(next_code={next_code:#x}, out_len={len(out)}/{expected_len})"
            )
        out.extend(entry)
        if prev is not None and next_code < MAX_CODES:
            table[next_code] = prev + entry[:1]
            next_code += 1
        prev = entry
        if len(out) >= expected_len:
            break

    if len(out) != expected_len:
        raise FontwareLzwError(
            f"length mismatch: decoded {len(out)} != header {expected_len}"
        )

    decoded = bytes(out)
    meta: dict[str, Any] = {
        "compressed_size": len(data),
        "declared_uncompressed_size": expected_len,
        "decoded_size": len(decoded),
        "codes_total": len(codes),
        "codes_used": used_codes,
        "clear_resets": clear_hits,
        "sha256": hashlib.sha256(decoded).hexdigest(),
    }
    return decoded, meta


def is_stage2_packed(payload: bytes) -> tuple[bool, str]:
    """Detect whether a Stage-1 decompressed payload is a MEMORY$-packed executable."""
    if len(payload) >= 16 and payload[:8] == MEMORY_STUB:
        return True, "raw_memory_stub"
    if len(payload) >= 0x40 and payload[:2] == b"MZ":
        (
            _cblp,
            _cp,
            crlc,
            cparhdr,
            _,
            _,
            _,
            _,
            _,
            ip,
            cs_reg,
            _,
            _,
        ) = struct.unpack_from("<13H", payload, 2)
        hdr = cparhdr * 16
        if (
            crlc == 0
            and cs_reg == 0xFFF0
            and ip == 0x0100
            and hdr + 8 <= len(payload)
            and payload[hdr : hdr + 8] == MEMORY_STUB
        ):
            return True, "mz_fff0_memory_stub"
    return False, "unpacked_mz" if payload[:2] == b"MZ" else "other"


def inspect_7e63(
    data: bytes,
    *,
    source: str = "<bytes>",
    decode: bool = True,
    max_output_size: int = DEFAULT_MAX_OUTPUT_SIZE,
) -> dict[str, Any]:
    """Inspect a Bitstream 0x7e63 stream in memory (pure stdlib, zero disk writes)."""
    if not is_7e63(data):
        raise FontwareLzwError(f"{source}: not a Bitstream 0x7e63 stream")

    declared_len = struct.unpack_from("<I", data, 2)[0]
    report: dict[str, Any] = {
        "source": source,
        "format": "bitstream_fontware_7e63",
        "signature_hex": data[:2].hex(),
        "input_size": len(data),
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "declared_uncompressed_size": declared_len,
    }
    if not decode:
        return report

    stage1_bytes, lzw_meta = decompress_7e63(data, max_output_size=max_output_size)
    s2_needed, s2_kind = is_stage2_packed(stage1_bytes)
    report.update(
        {
            "lzw12": lzw_meta,
            "stage1_sha256": hashlib.sha256(stage1_bytes).hexdigest(),
            "stage1_header_hex": stage1_bytes[:16].hex(),
            "stage2_packed": s2_needed,
            "stage2_kind": s2_kind,
            "has_memory_marker": b"MEMORY$" in stage1_bytes,
        }
    )
    return report


def unpack_fontware_file(
    src: Path,
    outdir: Path,
    *,
    chain_stage2: bool = True,
    allow_emulation: bool = True,
    max_insns: int = 50_000_000,
) -> dict[str, Any]:
    """Decompress a Bitstream 0x7e63 file and optionally chain Stage-2 MEMORY$ unpacking."""
    from . import memory_unpack

    outdir.mkdir(parents=True, exist_ok=True)
    raw = src.read_bytes()
    stage1_bytes, lzw_meta = decompress_7e63(raw)
    stage1_path = outdir / src.name
    stage1_path.write_bytes(stage1_bytes)

    s2_needed, s2_kind = is_stage2_packed(stage1_bytes)
    report: dict[str, Any] = {
        "input": str(src),
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "lzw12": lzw_meta,
        "stage1_file": str(stage1_path),
        "stage1_sha256": hashlib.sha256(stage1_bytes).hexdigest(),
        "stage1_header_hex": stage1_bytes[:16].hex(),
        "stage2_packed": s2_needed,
        "stage2_kind": s2_kind,
        "has_memory_marker": b"MEMORY$" in stage1_bytes,
        "stage2": None,
    }

    if chain_stage2 and s2_needed:
        s2_dir = outdir / f"{src.stem}_stage2"
        s2_res = memory_unpack.unpack_memory_file(
            stage1_path,
            s2_dir,
            allow_emulation=allow_emulation,
            max_insns=max_insns,
        )
        report["stage2"] = {
            "hit": bool(s2_res["final_far_jmp"]["hit"]),
            "emulation_performed": bool(s2_res["emulation_performed"]),
            "degraded_to_static": bool(s2_res["degraded_to_static"]),
            "degrade_reason": s2_res.get("degrade_reason"),
            "unpacked": s2_res.get("unpacked"),
        }

    return report
