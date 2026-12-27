"""Pure-stdlib Digital Research CB-80 / CB-86 8-byte BCD and bit-15 string codecs & scanners.

Matches Digital Research CBASIC Compiler (CB86) Programmer's Guide (May 1983, Sec. 5.3):
  - Figure 5-3: 8-byte packed BCD floating-point (byte 0: bit 7 sign, bits 6..0 0x40-biased
    decimal exponent; bytes 1..7: 14 packed BCD digits, MSD in high nibble of byte 7).
  - Figure 5-5: 2-byte big-endian length header (bit 15 ownership flag, bits 14..0 length <= 32762)
    followed by ASCII bytes, contrasted with CBASIC v2 1-byte length-prefixed strings.
"""
from __future__ import annotations

from decimal import Context, Decimal, InvalidOperation, ROUND_HALF_UP
import struct
from typing import Any

CB80_EXP_BIAS = 0x40
CB80_BIT15_OWNED = 0x8000
CB80_STRING_MAX_LEN = 32762
_DEC14 = Context(prec=14, rounding=ROUND_HALF_UP)


class CB80BcdError(ValueError):
    """Raised on malformed CB-80/CB-86 8-byte packed BCD data."""


def encode_cb80_bcd(value: Decimal | str | int | float) -> bytes:
    """Encode decimal value into canonical 8-byte Digital Research Figure 5-3 packed BCD."""
    try:
        dec = _DEC14.plus(Decimal(str(value)))
    except InvalidOperation as exc:
        raise CB80BcdError(f"Invalid decimal value: {value!r}") from exc
    if not dec.is_finite():
        raise CB80BcdError(f"Non-finite BCD value: {value!r}")
    if dec == 0:
        return b"\x00" * 8
    tup = dec.as_tuple()
    sign_bit = 0x80 if tup.sign else 0x00
    digits = list(tup.digits)
    while len(digits) > 1 and digits[0] == 0:
        digits.pop(0)
    exp10 = int(tup.exponent) + len(digits)
    if exp10 < -63:
        return b"\x00" * 8
    if exp10 > 63:
        raise CB80BcdError(f"BCD exponent overflow: 10^{exp10}")
    if len(digits) < 14:
        digits.extend([0] * (14 - len(digits)))
    else:
        digits = digits[:14]
    out = bytearray(8)
    out[0] = sign_bit | ((exp10 + CB80_EXP_BIAS) & 0x7F)
    for pair_idx in range(7):
        out[7 - pair_idx] = ((digits[pair_idx * 2] & 0x0F) << 4) | (digits[pair_idx * 2 + 1] & 0x0F)
    return bytes(out)


def decode_cb80_bcd(raw: bytes, *, strict_normalized: bool = False) -> Decimal:
    """Decode 8-byte Figure 5-3 packed BCD to exact Decimal."""
    if len(raw) != 8:
        raise CB80BcdError(f"Expected 8 bytes, got {len(raw)}")
    b0 = raw[0]
    exp_biased = b0 & 0x7F
    if exp_biased == 0:
        if strict_normalized and raw != b"\x00" * 8:
            raise CB80BcdError("Non-canonical zero BCD payload")
        return Decimal("0")
    sign = "-" if (b0 & 0x80) else ""
    exp10 = exp_biased - CB80_EXP_BIAS
    digits: list[str] = []
    for pair_idx in range(7):
        byte_val = raw[7 - pair_idx]
        hi = (byte_val >> 4) & 0x0F
        lo = byte_val & 0x0F
        if hi > 9 or lo > 9:
            raise CB80BcdError(f"Invalid BCD nibble in byte {7 - pair_idx}: 0x{byte_val:02X}")
        digits.append(str(hi))
        digits.append(str(lo))
    if strict_normalized and digits[0] == "0":
        raise CB80BcdError("Unnormalized BCD mantissa (MSD == 0)")
    if all(ch == "0" for ch in digits):
        return Decimal("0")
    return _DEC14.plus(Decimal(f"{sign}0.{''.join(digits)}E{exp10:+d}"))


def _is_printable_ascii_run(buf: bytes) -> bool:
    return all(0x20 <= b <= 0x7E for b in buf)


def scan_bcd_constants(
    data: bytes,
    *,
    limit: int = 64,
    min_exp: int = -12,
    max_exp: int = 12,
) -> list[dict[str, Any]]:
    """Statically scan binary bytes for normalized Figure 5-3 8-byte CB-80/CB-86 BCD literals."""
    hits: list[dict[str, Any]] = []
    n = len(data)
    off = 0
    while off + 8 <= n and len(hits) < limit:
        chunk = data[off : off + 8]
        b0 = chunk[0]
        exp_biased = b0 & 0x7F
        exp10 = exp_biased - CB80_EXP_BIAS
        # Reject zero blocks, extreme exponents, plain ASCII runs, and trailing ASCII-string bytes
        preceded_by_ascii = off >= 2 and all(0x20 <= b <= 0x7E for b in data[off - 2 : off]) and (0x20 <= b0 <= 0x7E)
        if exp_biased != 0 and min_exp <= exp10 <= max_exp and not _is_printable_ascii_run(chunk) and not preceded_by_ascii:
            # Byte 7 high nibble must be 1..9 (normalized MSD) and all 7 mantissa bytes valid BCD
            msd = (chunk[7] >> 4) & 0x0F
            if 1 <= msd <= 9:
                # Require trailing-zero mantissa bytes (compact decimal literal) without internal zero gap
                try:
                    val = decode_cb80_bcd(chunk, strict_normalized=True)
                    zero_low = sum(1 for b in chunk[1:5] if b == 0)
                    if zero_low >= 2 and not (chunk[1] == 0 and chunk[2] != 0 and chunk[3] == 0 and chunk[4] == 0 and chunk[5] == 0 and chunk[6] == 0):
                        norm = val.normalize()
                        dec_s = format(norm, "f") if -6 <= norm.adjusted() < 14 else format(norm, "E")
                        if "." in dec_s and "E" not in dec_s:
                            dec_s = dec_s.rstrip("0").rstrip(".")
                        hits.append(
                            {
                                "offset": off,
                                "hex": chunk.hex().upper(),
                                "decimal": dec_s,
                                "exponent": exp10,
                                "negative": bool(b0 & 0x80),
                            }
                        )
                        off += 8
                        continue
                except CB80BcdError:
                    pass
        off += 1
    return hits


def scan_cb80_strings(
    data: bytes,
    *,
    min_len: int = 4,
    max_len: int = 256,
    limit: int = 64,
) -> list[dict[str, Any]]:
    """Scan for CB-80 / CB-86 2-byte big-endian bit-15 string descriptors (Figure 5-5)."""
    hits: list[dict[str, Any]] = []
    n = len(data)
    off = 0
    while off + 2 + min_len <= n and len(hits) < limit:
        hdr = struct.unpack_from(">H", data, off)[0]
        owned = bool(hdr & CB80_BIT15_OWNED)
        length = hdr & 0x7FFF
        if min_len <= length <= min(max_len, CB80_STRING_MAX_LEN) and off + 2 + length <= n:
            payload = data[off + 2 : off + 2 + length]
            if _is_printable_ascii_run(payload) and any(chr(b).isalpha() for b in payload):
                hits.append(
                    {
                        "offset": off,
                        "length": length,
                        "owned_bit15": owned,
                        "header_hex": data[off : off + 2].hex().upper(),
                        "text": payload.decode("ascii"),
                    }
                )
                off += 2 + length
                continue
        off += 1
    return hits


def scan_cbasic_v2_strings(
    data: bytes,
    *,
    min_len: int = 4,
    limit: int = 64,
) -> list[dict[str, Any]]:
    """Scan for CBASIC v2 1-byte length-prefixed ASCII strings (0..255 bytes)."""
    hits: list[dict[str, Any]] = []
    n = len(data)
    off = 0
    while off + 1 + min_len <= n and len(hits) < limit:
        length = data[off]
        if min_len <= length <= 128 and off + 1 + length <= n:
            payload = data[off + 1 : off + 1 + length]
            if _is_printable_ascii_run(payload) and any(chr(b).isalpha() for b in payload):
                hits.append(
                    {
                        "offset": off,
                        "length": length,
                        "text": payload.decode("ascii"),
                    }
                )
                off += 1 + length
                continue
        off += 1
    return hits
