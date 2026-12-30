"""Clean-room 16-bit Digital Research GEM Static RE & Unpacker toolkit.

Pure-stdlib static analysis (with optional 16-bit Unicorn real-mode emulation
for Stage-2 MEMORY$ packed modules and optional Capstone 16-bit disassembly
for trap lifting). Never executes untrusted binaries natively on the host CPU.

Constitutional invariants preserved across all modules:
- advisory_only=True
- clinical_action_authorized=False
- cure_claim=False
- wet_lab_validation_required=True
- sentience_claimed=False
- zoe_clone_claimed=False
- l5_agi_qualified=False
"""
from __future__ import annotations

from typing import Any

CONSTITUTIONAL_INVARIANTS: dict[str, Any] = {
    "axiom": "measurement != evidence != belief update != action",
    "advisory_only": True,
    "clinical_action_authorized": False,
    "cure_claim": False,
    "wet_lab_validation_required": True,
    "sentience_claimed": False,
    "zoe_clone_claimed": False,
    "l5_agi_qualified": False,
    "external_actions": 0,
}

from .lzw_7e63 import (  # noqa: E402
    CLEAR_CODE,
    FIRST_CODE,
    MAX_CODES,
    MEMORY_STUB,
    SIGNATURE as FONTWARE_7E63_SIGNATURE,
    FontwareLzwError,
    compress_7e63,
    decompress_7e63,
    inspect_7e63,
    is_7e63,
    is_stage2_packed,
    unpack_fontware_file,
)
from .memory_unpack import (  # noqa: E402
    EXECUTION_POLICY,
    IMG_SEG,
    MEMORY_MARKER,
    PSP_SEG,
    RAM_SIZE,
    MemoryUnpackError,
    inspect_memory_packer,
    parse_mz_header,
    parse_vdi_driver_header,
    unicorn_available,
    unpack_memory_bytes,
    unpack_memory_file,
)
from .overlays import (  # noqa: E402
    CODEVIEW_SIGNATURES,
    PLINK_PROLOGUE,
    GemOverlayError,
    inspect_overlays,
    is_codeview_overlay,
    is_plink86,
    parse_codeview_overlay,
    parse_plink86,
    split_overlays,
)
from .trap_lifter import (  # noqa: E402
    AES_OPCODES,
    AES_TRAP_CX,
    DOS_INT21_SERVICES,
    DOS_INT_VECTOR,
    GEM_INT_VECTOR,
    PTK_1_1_AES,
    PTK_1_1_VDI_BINDINGS,
    PTK_3_1_AES,
    PTK_3_1_VDI_BINDINGS,
    VDI_OPCODES,
    VDI_TRAP_CX,
    GemTrapError,
    capstone_available,
    compute_abi_diff,
    get_abi_report,
    lift_disasm_listing,
    lift_named_calls,
    lift_raw_16bit_code,
    resolve_aes,
    resolve_dos_int21,
    resolve_vdi,
)

__all__ = [
    "AES_OPCODES",
    "AES_TRAP_CX",
    "CLEAR_CODE",
    "CODEVIEW_SIGNATURES",
    "CONSTITUTIONAL_INVARIANTS",
    "DOS_INT21_SERVICES",
    "DOS_INT_VECTOR",
    "EXECUTION_POLICY",
    "FIRST_CODE",
    "FONTWARE_7E63_SIGNATURE",
    "FontwareLzwError",
    "GEM_INT_VECTOR",
    "GemOverlayError",
    "GemTrapError",
    "IMG_SEG",
    "MAX_CODES",
    "MEMORY_MARKER",
    "MEMORY_STUB",
    "MemoryUnpackError",
    "PLINK_PROLOGUE",
    "PSP_SEG",
    "PTK_1_1_AES",
    "PTK_1_1_VDI_BINDINGS",
    "PTK_3_1_AES",
    "PTK_3_1_VDI_BINDINGS",
    "RAM_SIZE",
    "VDI_OPCODES",
    "VDI_TRAP_CX",
    "capstone_available",
    "compress_7e63",
    "compute_abi_diff",
    "decompress_7e63",
    "get_abi_report",
    "inspect_7e63",
    "inspect_memory_packer",
    "inspect_overlays",
    "is_7e63",
    "is_codeview_overlay",
    "is_plink86",
    "is_stage2_packed",
    "lift_disasm_listing",
    "lift_named_calls",
    "lift_raw_16bit_code",
    "parse_codeview_overlay",
    "parse_mz_header",
    "parse_plink86",
    "parse_vdi_driver_header",
    "resolve_aes",
    "resolve_dos_int21",
    "resolve_vdi",
    "split_overlays",
    "unicorn_available",
    "unpack_fontware_file",
    "unpack_memory_bytes",
    "unpack_memory_file",
]
