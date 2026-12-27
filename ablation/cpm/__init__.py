"""Pure-stdlib Digital Research CP/M binary and disk-image analyzer package.

Supports:
- CP/M-68K .68K / .O command & object files (0x601A contiguous, 0x601B non-contiguous)
- CP/M-86 .CMD 128-byte segmented executables (8086)
- CP/M / MP/M / CP/NET .PRL / .SPR / .RSP page-relocatable 8080/Z80 binaries
- Dave Dunfield ImageDisk (.IMD) containers with CP/M 8-inch SSSD filesystem extraction
"""

from __future__ import annotations

from .cpm68k import (
    CPM68K_BDOS_NAMES,
    CPM68K_BIOS_NAMES,
    MAGIC_CONTIGUOUS,
    MAGIC_NONCONTIGUOUS,
    Cpm68kError,
    Cpm68kImage,
    Cpm68kReloc,
    Cpm68kSymbol,
    disassemble_cpm68k,
    is_cpm68k,
    parse_cpm68k,
)
from .cpm86 import (
    Cpm86CmdError,
    Cpm86CmdImage,
    Cpm86Group,
    disassemble_cpm86_cmd,
    is_cpm86_cmd,
    parse_cpm86_cmd,
)
from .imd import (
    CpmDiskFile,
    ImageDiskError,
    ImdImage,
    ImdTrack,
    extract_all_cpm_files,
    is_imd,
    list_cpm_files,
    parse_imd,
)
from .prl import (
    CpmPrlError,
    CpmPrlImage,
    is_cpm_prl,
    parse_cpm_prl,
)

__all__ = [
    "CPM68K_BDOS_NAMES",
    "CPM68K_BIOS_NAMES",
    "MAGIC_CONTIGUOUS",
    "MAGIC_NONCONTIGUOUS",
    "Cpm68kError",
    "Cpm68kImage",
    "Cpm68kReloc",
    "Cpm68kSymbol",
    "disassemble_cpm68k",
    "is_cpm68k",
    "parse_cpm68k",
    "Cpm86CmdError",
    "Cpm86CmdImage",
    "Cpm86Group",
    "disassemble_cpm86_cmd",
    "is_cpm86_cmd",
    "parse_cpm86_cmd",
    "CpmPrlError",
    "CpmPrlImage",
    "is_cpm_prl",
    "parse_cpm_prl",
    "CpmDiskFile",
    "ImageDiskError",
    "ImdImage",
    "ImdTrack",
    "extract_all_cpm_files",
    "is_imd",
    "list_cpm_files",
    "parse_imd",
]
