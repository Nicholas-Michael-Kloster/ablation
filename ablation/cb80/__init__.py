"""Pure-stdlib static analyzer for Digital Research CB-80 / CB-86 / CBASIC binaries."""
from __future__ import annotations

from .bcd import (
    CB80BcdError,
    decode_cb80_bcd,
    encode_cb80_bcd,
    scan_bcd_constants,
    scan_cb80_strings,
    scan_cbasic_v2_strings,
)
from .formats import (
    CB80FormatError,
    CBasicIntImage,
    DriRelModule,
    disassemble_prologue,
    inspect_cb80_binary,
    is_cbasic_int,
    is_dri_rel,
    parse_cbasic_int,
    parse_dri_rel,
)
from .signatures import (
    CB80Classification,
    classify_cb80_artifact,
)

__all__ = [
    "CB80BcdError",
    "CB80Classification",
    "CB80FormatError",
    "CBasicIntImage",
    "DriRelModule",
    "classify_cb80_artifact",
    "decode_cb80_bcd",
    "disassemble_prologue",
    "encode_cb80_bcd",
    "inspect_cb80_binary",
    "is_cbasic_int",
    "is_dri_rel",
    "parse_cbasic_int",
    "parse_dri_rel",
    "scan_bcd_constants",
    "scan_cb80_strings",
    "scan_cbasic_v2_strings",
]
