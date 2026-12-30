"""Official DRI GEM PTK 1.1 & GEM/3 PTK 3.1 ABI tables and 16-bit trap lifter.

Conventions (PC GEM 1.1 / GEM/3 PTK 3.1):
  - AES: ``int 0xef``, ``CX = 0x00C8``, ``ES:BX -> AESPB {CONTROL, GLOBAL, INT_IN,
         INT_OUT, ADDR_IN, ADDR_OUT}``; ``CONTROL[0]`` = AES function opcode.
  - VDI: ``int 0xef``, ``CX = 0x0473``, ``DS:DX -> VDIPB {CONTRL, INTIN, PTSIN,
         INTOUT, PTSOUT}``; ``CONTRL[0]`` = VDI opcode, ``CONTRL[5]`` = subopcode.
  - DOS: ``int 0x21``, ``AH`` = DOS service number.

Ground-truth opcode counts verified against official Digital Research bindings:
  - PTK 1.1 (1985): 66 AES opcodes / 117 VDI binding functions
  - GEM/3 PTK 3.1 (1989): 75 AES opcodes / 139 VDI binding functions
  - Combined table: 77 AES opcodes / 73 top-level VDI opcodes
"""
from __future__ import annotations

import collections
import re
import struct
from typing import Any

AES_TRAP_CX = 0x00C8
VDI_TRAP_CX = 0x0473
GEM_INT_VECTOR = 0xEF
DOS_INT_VECTOR = 0x21


class GemTrapError(ValueError):
    """Raised on malformed trap lifting inputs or invalid ABI queries."""


# Official Digital Research GEM PTK 1.1 (1985): exact 66 AES opcodes.
PTK_1_1_AES: dict[int, str] = {
    10: "appl_init",
    11: "appl_read",
    12: "appl_write",
    13: "appl_find",
    14: "appl_tplay",
    15: "appl_trecord",
    19: "appl_exit",
    20: "evnt_keybd",
    21: "evnt_button",
    22: "evnt_mouse",
    23: "evnt_mesag",
    24: "evnt_timer",
    25: "evnt_multi",
    26: "evnt_dclick",
    30: "menu_bar",
    31: "menu_icheck",
    32: "menu_ienable",
    33: "menu_tnormal",
    34: "menu_text",
    35: "menu_register",
    40: "objc_add",
    41: "objc_delete",
    42: "objc_draw",
    43: "objc_find",
    44: "objc_offset",
    45: "objc_order",
    46: "objc_edit",
    47: "objc_change",
    50: "form_do",
    51: "form_dial",
    52: "form_alert",
    53: "form_error",
    54: "form_center",
    70: "graf_rubbox",
    71: "graf_dragbox",
    72: "graf_mbox",
    73: "graf_growbox",
    74: "graf_shrinkbox",
    75: "graf_watchbox",
    76: "graf_slidebox",
    77: "graf_handle",
    78: "graf_mouse",
    79: "graf_mkstate",
    80: "scrp_read",
    81: "scrp_write",
    90: "fsel_input",
    100: "wind_create",
    101: "wind_open",
    102: "wind_close",
    103: "wind_delete",
    104: "wind_get",
    105: "wind_set",
    106: "wind_find",
    107: "wind_update",
    108: "wind_calc",
    110: "rsrc_load",
    111: "rsrc_free",
    112: "rsrc_gaddr",
    113: "rsrc_saddr",
    114: "rsrc_obfix",
    120: "shel_read",
    121: "shel_write",
    122: "shel_get",
    123: "shel_put",
    124: "shel_find",
    125: "shel_envrn",
}

# Official Digital Research GEM/3 PTK 3.1 (1989): exact 75 AES opcodes.
PTK_3_1_AES: dict[int, str] = {
    10: "appl_init",
    11: "appl_read",
    12: "appl_write",
    13: "appl_find",
    14: "appl_tplay",
    15: "appl_trecord",
    16: "appl_bvset",
    17: "appl_yield",
    19: "appl_exit",
    20: "evnt_keybd",
    21: "evnt_button",
    22: "evnt_mouse",
    23: "evnt_mesag",
    24: "evnt_timer",
    25: "evnt_multi",
    26: "evnt_dclick",
    30: "menu_bar",
    31: "menu_icheck",
    32: "menu_ienable",
    33: "menu_tnormal",
    34: "menu_text",
    35: "menu_register",
    36: "menu_unregister",
    37: "menu_click",
    40: "objc_add",
    41: "objc_delete",
    42: "objc_draw",
    43: "objc_find",
    44: "objc_offset",
    45: "objc_order",
    46: "objc_edit",
    47: "objc_change",
    50: "form_do",
    51: "form_dial",
    52: "form_alert",
    53: "form_error",
    54: "form_center",
    55: "form_keybd",
    56: "form_button",
    70: "graf_rubbox",
    71: "graf_dragbox",
    72: "graf_mbox",
    75: "graf_watchbox",
    76: "graf_slidebox",
    77: "graf_handle",
    78: "graf_mouse",
    79: "graf_mkstate",
    80: "scrp_read",
    81: "scrp_write",
    82: "scrp_clear",
    90: "fsel_input",
    100: "wind_create",
    101: "wind_open",
    102: "wind_close",
    103: "wind_delete",
    104: "wind_get",
    105: "wind_set",
    106: "wind_find",
    107: "wind_update",
    108: "wind_calc",
    110: "rsrc_load",
    111: "rsrc_free",
    112: "rsrc_gaddr",
    113: "rsrc_saddr",
    114: "rsrc_obfix",
    120: "shel_read",
    121: "shel_write",
    122: "shel_get",
    123: "shel_put",
    124: "shel_find",
    125: "shel_envrn",
    126: "shel_rdef",
    127: "shel_wdef",
    130: "xgrf_stepcalc",
    131: "xgrf_2box",
}

# Combined PC GEM 1.1 / 3.1 AES opcode table (77 opcodes).
AES_OPCODES: dict[int, str] = dict(sorted({**PTK_1_1_AES, **PTK_3_1_AES}.items()))

# Official Digital Research GEM PTK 1.1 (1985): exact 117 VDI bindings -> (contrl[0], contrl[5]).
PTK_1_1_VDI_BINDINGS: dict[str, tuple[int, int | None]] = {
    "v_opnwk": (1, None),
    "v_clswk": (2, None),
    "v_clrwk": (3, None),
    "v_updwk": (4, None),
    "vq_chcells": (5, 1),
    "v_exit_cur": (5, 2),
    "v_enter_cur": (5, 3),
    "v_curup": (5, 4),
    "v_curdown": (5, 5),
    "v_curright": (5, 6),
    "v_curleft": (5, 7),
    "v_curhome": (5, 8),
    "v_eeos": (5, 9),
    "v_eeol": (5, 10),
    "vs_curaddress": (5, 11),
    "v_curtext": (5, 12),
    "v_rvon": (5, 13),
    "v_rvoff": (5, 14),
    "vq_curaddress": (5, 15),
    "vq_tabstatus": (5, 16),
    "v_hardcopy": (5, 17),
    "v_dspcur": (5, 18),
    "v_rmcur": (5, 19),
    "v_form_adv": (5, 20),
    "v_output_window": (5, 21),
    "v_clear_disp_list": (5, 22),
    "v_bit_image": (5, 23),
    "vq_scan": (5, 24),
    "v_alpha_text": (5, 25),
    "vs_palette": (5, 60),
    "vqp_films": (5, 91),
    "vqp_state": (5, 92),
    "vsp_state": (5, 93),
    "vsp_save": (5, 94),
    "vsp_message": (5, 95),
    "vqp_error": (5, 96),
    "v_meta_extents": (5, 98),
    "v_write_meta": (5, 99),
    "vm_filename": (5, 100),
    "v_pline": (6, None),
    "v_pmarker": (7, None),
    "v_gtext": (8, None),
    "v_fillarea": (9, None),
    "v_cellarray": (10, None),
    "v_bar": (11, 1),
    "v_arc": (11, 2),
    "v_pieslice": (11, 3),
    "v_circle": (11, 4),
    "v_ellipse": (11, 5),
    "v_ellarc": (11, 6),
    "v_ellpie": (11, 7),
    "v_rbox": (11, 8),
    "v_rfbox": (11, 9),
    "v_justified": (11, 10),
    "vst_height": (12, None),
    "vst_rotation": (13, None),
    "vs_color": (14, None),
    "vsl_type": (15, None),
    "vsl_width": (16, None),
    "vsl_color": (17, None),
    "vsm_type": (18, None),
    "vsm_height": (19, None),
    "vsm_color": (20, None),
    "vst_font": (21, None),
    "vst_color": (22, None),
    "vsf_interior": (23, None),
    "vsf_style": (24, None),
    "vsf_color": (25, None),
    "vq_color": (26, None),
    "vq_cellarray": (27, None),
    "vrq_locator": (28, None),
    "vsm_locator": (28, None),
    "vrq_valuator": (29, None),
    "vsm_valuator": (29, None),
    "vrq_choice": (30, None),
    "vsm_choice": (30, None),
    "vrq_string": (31, None),
    "vsm_string": (31, None),
    "vswr_mode": (32, None),
    "vsin_mode": (33, None),
    "vql_attributes": (35, None),
    "vqm_attributes": (36, None),
    "vqf_attributes": (37, None),
    "vqt_attributes": (38, None),
    "vst_alignment": (39, None),
    "v_opnvwk": (100, None),
    "v_clsvwk": (101, None),
    "vq_extnd": (102, None),
    "v_contourfill": (103, None),
    "vsf_perimeter": (104, None),
    "v_get_pixel": (105, None),
    "vst_effects": (106, None),
    "vst_point": (107, None),
    "vsl_ends": (108, None),
    "vro_cpyfm": (109, None),
    "vr_trnfm": (110, None),
    "vsc_form": (111, None),
    "vsf_udpat": (112, None),
    "vsl_udsty": (113, None),
    "vr_recfl": (114, None),
    "vqin_mode": (115, None),
    "vqt_extent": (116, None),
    "vqt_width": (117, None),
    "vex_timv": (118, None),
    "vst_load_fonts": (119, None),
    "vst_unload_fonts": (120, None),
    "vrt_cpyfm": (121, None),
    "v_show_c": (122, None),
    "v_hide_c": (123, None),
    "vq_mouse": (124, None),
    "vex_butv": (125, None),
    "vex_motv": (126, None),
    "vex_curv": (127, None),
    "vq_key_s": (128, None),
    "vs_clip": (129, None),
    "vqt_name": (130, None),
    "vqt_font_info": (131, None),
}

# Official Digital Research GEM/3 PTK 3.1 (1989): exact 139 VDI bindings -> (contrl[0], contrl[5]).
PTK_3_1_VDI_BINDINGS: dict[str, tuple[int, int | None]] = {
    "v_opnwk": (1, None),
    "v_clswk": (2, None),
    "v_clrwk": (3, None),
    "v_updwk": (4, None),
    "v_setrgbi": (5, 0),
    "v_topbot": (5, 0),
    "vq_chcells": (5, 1),
    "v_exit_cur": (5, 2),
    "v_enter_cur": (5, 3),
    "v_curup": (5, 4),
    "v_curdown": (5, 5),
    "v_curright": (5, 6),
    "v_curleft": (5, 7),
    "v_curhome": (5, 8),
    "v_eeos": (5, 9),
    "v_eeol": (5, 10),
    "vs_curaddress": (5, 11),
    "v_curtext": (5, 12),
    "v_rvon": (5, 13),
    "v_rvoff": (5, 14),
    "vq_curaddress": (5, 15),
    "vq_tabstatus": (5, 16),
    "v_hardcopy": (5, 17),
    "v_dspcur": (5, 18),
    "v_rmcur": (5, 19),
    "v_form_adv": (5, 20),
    "v_output_window": (5, 21),
    "v_clear_disp_list": (5, 22),
    "v_bit_image": (5, 23),
    "vq_scan": (5, 24),
    "v_alpha_text": (5, 25),
    "v_orient": (5, 27),
    "v_copies": (5, 28),
    "v_tray": (5, 29),
    "v_ps_halftone": (5, 32),
    "vs_palette": (5, 60),
    "v_sound": (5, 61),
    "vs_mute": (5, 62),
    "vt_resolution": (5, 81),
    "vt_axis": (5, 82),
    "vt_origin": (5, 83),
    "vq_tdimensions": (5, 84),
    "vt_alignment": (5, 85),
    "vsp_film": (5, 92),
    "vsc_expose": (5, 93),
    "v_meta_extents": (5, 98),
    "v_bez_qual": (5, 99),
    "v_write_meta": (5, 99),
    "vm_coords": (5, 99),
    "vm_pagesize": (5, 99),
    "vm_filename": (5, 100),
    "v_xbit_image": (5, 101),
    "vs_bkcolor": (5, 102),
    "v_pline": (6, None),
    "v_pmarker": (7, None),
    "v_gtext": (8, None),
    "v_fillarea": (9, None),
    "v_cellarray": (10, None),
    "v_bar": (11, 1),
    "v_arc": (11, 2),
    "v_pieslice": (11, 3),
    "v_circle": (11, 4),
    "v_ellipse": (11, 5),
    "v_ellarc": (11, 6),
    "v_ellpie": (11, 7),
    "v_rbox": (11, 8),
    "v_rfbox": (11, 9),
    "v_justified": (11, 10),
    "v_etext": (11, 11),
    "v_bez_off": (11, 13),
    "v_bez_on": (11, 13),
    "vst_height": (12, None),
    "vst_rotation": (13, None),
    "vs_color": (14, None),
    "vsl_type": (15, None),
    "vsl_width": (16, None),
    "vsl_color": (17, None),
    "vsm_type": (18, None),
    "vsm_height": (19, None),
    "vsm_color": (20, None),
    "vst_font": (21, None),
    "vst_color": (22, None),
    "vsf_interior": (23, None),
    "vsf_style": (24, None),
    "vsf_color": (25, None),
    "vq_color": (26, None),
    "vq_cellarray": (27, None),
    "vrq_locator": (28, None),
    "vsm_locator": (28, None),
    "vrq_valuator": (29, None),
    "vsm_valuator": (29, None),
    "vrq_choice": (30, None),
    "vsm_choice": (30, None),
    "vrq_string": (31, None),
    "vsm_string": (31, None),
    "vswr_mode": (32, None),
    "vsin_mode": (33, None),
    "vql_attributes": (35, None),
    "vqm_attributes": (36, None),
    "vqf_attributes": (37, None),
    "vqt_attributes": (38, None),
    "vst_alignment": (39, None),
    "v_opnvwk": (100, None),
    "v_clsvwk": (101, None),
    "vq_extnd": (102, None),
    "v_contourfill": (103, None),
    "vsf_perimeter": (104, None),
    "vsf_xperimeter": (104, None),
    "v_get_pixel": (105, None),
    "vst_effects": (106, None),
    "vst_point": (107, None),
    "vsl_ends": (108, None),
    "vro_cpyfm": (109, None),
    "vr_trnfm": (110, None),
    "vsc_form": (111, None),
    "vsf_udpat": (112, None),
    "vsl_udsty": (113, None),
    "vr_recfl": (114, None),
    "vqin_mode": (115, None),
    "vqt_extent": (116, None),
    "vqt_width": (117, None),
    "vex_timv": (118, None),
    "vst_ex_load_fonts": (119, None),
    "vst_load_fonts": (119, None),
    "vst_unload_fonts": (120, None),
    "vrt_cpyfm": (121, None),
    "v_show_c": (122, None),
    "v_hide_c": (123, None),
    "vq_mouse": (124, None),
    "vex_butv": (125, None),
    "vex_motv": (126, None),
    "vex_curv": (127, None),
    "vq_key_s": (128, None),
    "vs_clip": (129, None),
    "vqt_name": (130, None),
    "vqt_font_info": (131, None),
    "vqt_justified": (132, None),
    "vs_grayoverride": (133, None),
    "v_pat_rotate": (134, None),
}

# Combined top-level VDI contrl[0] opcode table (73 opcodes).
VDI_OPCODES: dict[int, str] = {
    1: "v_opnwk",
    2: "v_clswk",
    3: "v_clrwk",
    4: "v_updwk",
    5: "v_escape",
    6: "v_pline",
    7: "v_pmarker",
    8: "v_gtext",
    9: "v_fillarea",
    10: "v_cellarray",
    11: "v_gdp",
    12: "vst_height",
    13: "vst_rotation",
    14: "vs_color",
    15: "vsl_type",
    16: "vsl_width",
    17: "vsl_color",
    18: "vsm_type",
    19: "vsm_height",
    20: "vsm_color",
    21: "vst_font",
    22: "vst_color",
    23: "vsf_interior",
    24: "vsf_style",
    25: "vsf_color",
    26: "vq_color",
    27: "vq_cellarray",
    28: "vrq_locator",
    29: "vrq_valuator",
    30: "vrq_choice",
    31: "vrq_string",
    32: "vswr_mode",
    33: "vsin_mode",
    35: "vql_attributes",
    36: "vqm_attributes",
    37: "vqf_attributes",
    38: "vqt_attributes",
    39: "vst_alignment",
    100: "v_opnvwk",
    101: "v_clsvwk",
    102: "vq_extnd",
    103: "v_contourfill",
    104: "vsf_perimeter",
    105: "v_get_pixel",
    106: "vst_effects",
    107: "vst_point",
    108: "vsl_ends",
    109: "vro_cpyfm",
    110: "vr_trnfm",
    111: "vsc_form",
    112: "vsf_udpat",
    113: "vsl_udsty",
    114: "vr_recfl",
    115: "vqin_mode",
    116: "vqt_extent",
    117: "vqt_width",
    118: "vex_timv",
    119: "vst_load_fonts",
    120: "vst_unload_fonts",
    121: "vrt_cpyfm",
    122: "v_show_c",
    123: "v_hide_c",
    124: "vq_mouse",
    125: "vex_butv",
    126: "vex_motv",
    127: "vex_curv",
    128: "vq_key_s",
    129: "vs_clip",
    130: "vqt_name",
    131: "vqt_font_info",
    132: "vqt_justified",
    133: "vs_grayoverride",
    134: "v_pat_rotate",
}

DOS_INT21_SERVICES: dict[int, str] = {
    0x09: "print_string",
    0x19: "get_default_drive",
    0x1A: "set_dta",
    0x25: "set_vector",
    0x2A: "get_date",
    0x2C: "get_time",
    0x30: "get_dos_version",
    0x35: "get_vector",
    0x39: "mkdir",
    0x3A: "rmdir",
    0x3B: "chdir",
    0x3C: "creat",
    0x3D: "open",
    0x3E: "close",
    0x3F: "read",
    0x40: "write",
    0x41: "unlink",
    0x42: "lseek",
    0x43: "chmod",
    0x44: "ioctl",
    0x47: "getcwd",
    0x48: "alloc",
    0x49: "free",
    0x4A: "resize",
    0x4B: "exec",
    0x4C: "exit",
    0x4E: "find_first",
    0x4F: "find_next",
    0x56: "rename",
    0x57: "get_set_datetime",
    0x5A: "creat_temp",
    0x5B: "creat_new",
    0x67: "set_handle_count",
}

_LISTING_GEMDIS_RE = re.compile(r"^\s*([0-9a-fA-F]{4,8})\s+([0-9a-fA-F]+)\s+(.*)$")
_LISTING_COLON_RE = re.compile(r"^\s*(?:0x)?([0-9a-fA-F]{4,8}):\s+(.*)$")
_MOV_REG_IMM_RE = re.compile(r"^mov\s+(\w+),\s*(0x[0-9a-fA-F]+|\d+)$")
_PUSH_IMM_RE = re.compile(r"^push\s+(0x[0-9a-fA-F]+|\d+)$")


def _load_capstone() -> Any | None:
    try:
        import capstone  # type: ignore[import-not-found]
    except ImportError:
        return None
    return capstone


def capstone_available() -> bool:
    """Return True if the optional Capstone 16-bit disassembler is installed."""
    return _load_capstone() is not None


def resolve_aes(opcode: int, *, version: str = "combined") -> str | None:
    """Resolve an AES ``control[0]`` opcode under PTK 1.1, PTK 3.1, or combined tables."""
    if version == "ptk11":
        return PTK_1_1_AES.get(opcode)
    if version == "ptk31":
        return PTK_3_1_AES.get(opcode)
    if version in ("combined", "all"):
        return AES_OPCODES.get(opcode)
    raise GemTrapError(f"unsupported ABI version: {version}")


def resolve_vdi(
    opcode: int,
    *,
    subopcode: int | None = None,
    version: str = "combined",
) -> list[str]:
    """Resolve VDI binding name(s) for ``contrl[0]=opcode`` and optional ``contrl[5]=subopcode``."""
    if version == "ptk11":
        bindings = PTK_1_1_VDI_BINDINGS
    elif version == "ptk31":
        bindings = PTK_3_1_VDI_BINDINGS
    elif version in ("combined", "all"):
        bindings = {**PTK_1_1_VDI_BINDINGS, **PTK_3_1_VDI_BINDINGS}
    else:
        raise GemTrapError(f"unsupported ABI version: {version}")

    if subopcode is not None:
        return sorted(
            name
            for name, (op, sub) in bindings.items()
            if op == opcode and sub == subopcode
        )
    matches = sorted(
        name for name, (op, sub) in bindings.items() if op == opcode and sub is None
    )
    if matches:
        return matches
    top = VDI_OPCODES.get(opcode)
    return [top] if top else []


def resolve_dos_int21(ah: int) -> str | None:
    """Resolve a DOS ``INT 21h`` service name from register ``AH``."""
    return DOS_INT21_SERVICES.get(ah)


def compute_abi_diff() -> dict[str, Any]:
    """Compute exact 1985 PTK 1.1 vs 1989 GEM/3 PTK 3.1 AES and VDI ABI diffs."""
    aes_85 = set(PTK_1_1_AES)
    aes_89 = set(PTK_3_1_AES)
    vdi_85 = set(PTK_1_1_VDI_BINDINGS)
    vdi_89 = set(PTK_3_1_VDI_BINDINGS)
    return {
        "aes_added_in_1989": {
            op: PTK_3_1_AES[op] for op in sorted(aes_89 - aes_85)
        },
        "aes_only_in_1985": {
            op: PTK_1_1_AES[op] for op in sorted(aes_85 - aes_89)
        },
        "vdi_added_in_1989": {
            fn: {
                "opcode": PTK_3_1_VDI_BINDINGS[fn][0],
                "subopcode": PTK_3_1_VDI_BINDINGS[fn][1],
            }
            for fn in sorted(vdi_89 - vdi_85)
        },
        "vdi_only_in_1985": {
            fn: {
                "opcode": PTK_1_1_VDI_BINDINGS[fn][0],
                "subopcode": PTK_1_1_VDI_BINDINGS[fn][1],
            }
            for fn in sorted(vdi_85 - vdi_89)
        },
    }


def get_abi_report(*, version: str = "all", include_diff: bool = True) -> dict[str, Any]:
    """Return a structured report of the official DRI PTK 1.1 and PTK 3.1 ABI tables."""
    if version not in ("all", "ptk11", "ptk31", "combined"):
        raise GemTrapError(f"unsupported ABI version: {version}")

    payload: dict[str, Any] = {
        "version_filter": version,
        "trap_vectors": {
            "gem_int": hex(GEM_INT_VECTOR),
            "aes_cx": hex(AES_TRAP_CX),
            "vdi_cx": hex(VDI_TRAP_CX),
            "dos_int": hex(DOS_INT_VECTOR),
        },
        "counts": {
            "ptk_1_1_aes": len(PTK_1_1_AES),
            "ptk_1_1_vdi_bindings": len(PTK_1_1_VDI_BINDINGS),
            "ptk_3_1_aes": len(PTK_3_1_AES),
            "ptk_3_1_vdi_bindings": len(PTK_3_1_VDI_BINDINGS),
            "combined_aes": len(AES_OPCODES),
            "combined_vdi_top_level": len(VDI_OPCODES),
            "dos_int21_services": len(DOS_INT21_SERVICES),
        },
    }

    if version in ("all", "ptk11"):
        payload["ptk_1_1_1985"] = {
            "aes_opcode_count": len(PTK_1_1_AES),
            "vdi_function_count": len(PTK_1_1_VDI_BINDINGS),
            "aes": dict(PTK_1_1_AES),
            "vdi_bindings": {
                k: {"opcode": v[0], "subopcode": v[1]}
                for k, v in PTK_1_1_VDI_BINDINGS.items()
            },
        }
    if version in ("all", "ptk31"):
        payload["ptk_3_1_1989"] = {
            "aes_opcode_count": len(PTK_3_1_AES),
            "vdi_function_count": len(PTK_3_1_VDI_BINDINGS),
            "aes": dict(PTK_3_1_AES),
            "vdi_bindings": {
                k: {"opcode": v[0], "subopcode": v[1]}
                for k, v in PTK_3_1_VDI_BINDINGS.items()
            },
        }
    if version in ("all", "combined"):
        payload["combined_aes"] = dict(AES_OPCODES)
        payload["combined_vdi"] = dict(VDI_OPCODES)
        payload["dos_int21"] = {hex(k): v for k, v in DOS_INT21_SERVICES.items()}
    if include_diff:
        payload["abi_diff"] = compute_abi_diff()
    return payload


def _parse_listing_rows(listing_text: str) -> list[tuple[int, str]]:
    rows: list[tuple[int, str]] = []
    for ln in listing_text.splitlines():
        m = _LISTING_GEMDIS_RE.match(ln)
        if m:
            rows.append((int(m.group(1), 16), m.group(3).strip()))
            continue
        m2 = _LISTING_COLON_RE.match(ln)
        if m2:
            rows.append((int(m2.group(1), 16), m2.group(2).strip()))
    return rows


def _parse_int_operand(tok: str) -> int | None:
    tok = tok.strip().rstrip(",")
    if not tok:
        return None
    try:
        if tok.lower().endswith("h"):
            return int(tok[:-1], 16)
        return int(tok, 0)
    except ValueError:
        return None


def _lift_instruction_rows(
    rows: list[tuple[int, str]],
    *,
    back_window: int = 40,
) -> dict[str, Any]:
    sites: list[dict[str, Any]] = []
    out_lines: list[str] = []
    aes_count = 0
    vdi_count = 0
    int_ef_other = 0
    dos_counter: collections.Counter[str] = collections.Counter()

    for i, (addr, text) in enumerate(rows):
        ann = ""
        parts = text.split()
        mnem = parts[0].lower() if parts else ""
        if mnem == "int" and len(parts) > 1:
            svc = _parse_int_operand(parts[1])
            if svc == GEM_INT_VECTOR:
                cx: int | None = None
                dx: int | None = None
                bx: int | None = None
                for j in range(i - 1, max(-1, i - back_window), -1):
                    m2 = _MOV_REG_IMM_RE.match(rows[j][1].lower())
                    if m2:
                        reg, val = m2.group(1), int(m2.group(2), 0)
                        if reg == "cx" and cx is None:
                            cx = val
                        elif reg == "dx" and dx is None:
                            dx = val
                        elif reg == "bx" and bx is None:
                            bx = val
                if cx == AES_TRAP_CX:
                    aes_count += 1
                    ann = "AES trap (AESPB via ES:BX)"
                    if bx is not None:
                        ann += f" pb=0x{bx:x}"
                    kind = "AES"
                elif cx == VDI_TRAP_CX:
                    vdi_count += 1
                    ann = "VDI trap (VDIPB via DS:DX)"
                    if dx is not None:
                        ann += f" pb=0x{dx:x}"
                    kind = "VDI"
                else:
                    int_ef_other += 1
                    ann = f"int EF cx={hex(cx) if cx is not None else 'None'}"
                    kind = "INT_EF_OTHER"
                sites.append(
                    {
                        "addr": addr,
                        "addr_hex": f"0x{addr:06x}",
                        "kind": kind,
                        "cx": cx,
                        "dx": dx,
                        "bx": bx,
                        "text": text,
                        "lift": ann,
                    }
                )
            elif svc == DOS_INT_VECTOR:
                ah: int | None = None
                for j in range(i - 1, max(-1, i - back_window), -1):
                    m2 = _MOV_REG_IMM_RE.match(rows[j][1].lower())
                    if m2:
                        reg, val = m2.group(1), int(m2.group(2), 0)
                        if reg == "ah":
                            ah = val & 0xFF
                            break
                        if reg == "ax":
                            ah = (val >> 8) & 0xFF
                            break
                name = DOS_INT21_SERVICES.get(ah, "") if ah is not None else ""
                ann = f"DOS {hex(ah) if ah is not None else '?'} {name}".strip()
                dos_counter[ann] += 1
                sites.append(
                    {
                        "addr": addr,
                        "addr_hex": f"0x{addr:06x}",
                        "kind": "DOS_INT21",
                        "ah": ah,
                        "service": name or None,
                        "text": text,
                        "lift": ann,
                    }
                )
        out_lines.append(f"{addr:06x}  {text}" + (f"    ; == {ann}" if ann else ""))

    int_ef_total = aes_count + vdi_count + int_ef_other
    int_21_total = sum(dos_counter.values())
    return {
        "instruction_count": len(rows),
        "int_ef_count": int_ef_total,
        "aes_trap_count": aes_count,
        "vdi_trap_count": vdi_count,
        "int_ef_other_count": int_ef_other,
        "int_21_count": int_21_total,
        "dos_services": dict(dos_counter.most_common()),
        "sites": sites,
        "annotated_listing": "\n".join(out_lines) + ("\n" if out_lines else ""),
    }


def lift_disasm_listing(
    listing_text: str,
    *,
    back_window: int = 40,
) -> dict[str, Any]:
    """Lift GEM INT EFh (AES/VDI) and DOS INT 21h traps from a 16-bit disassembly listing."""
    rows = _parse_listing_rows(listing_text)
    result = _lift_instruction_rows(rows, back_window=back_window)
    result["backend"] = "listing"
    return result


def _lift_raw_fallback(
    code: bytes,
    *,
    base_addr: int = 0,
    back_bytes: int = 32,
) -> dict[str, Any]:
    """Pure-stdlib opcode byte scanner fallback when Capstone is unavailable."""
    sites: list[dict[str, Any]] = []
    aes_count = 0
    vdi_count = 0
    int_ef_other = 0
    dos_counter: collections.Counter[str] = collections.Counter()

    # Scan for CD EF (int 0xef) and CD 21 (int 0x21) using C-level bytes.find
    n = len(code)
    i = code.find(b"\xcd", 0, max(0, n - 1))
    while i != -1:
        vec = code[i + 1]
        if vec in (GEM_INT_VECTOR, DOS_INT_VECTOR):
            addr = base_addr + i
            win = code[max(0, i - back_bytes) : i]
            if vec == GEM_INT_VECTOR:
                cx: int | None = None
                dx: int | None = None
                bx: int | None = None
                # Look for last B9 xx xx (mov cx, imm16), BA xx xx (dx), BB xx xx (bx)
                for off in range(len(win) - 3, -1, -1):
                    op = win[off]
                    if op == 0xB9 and cx is None:
                        cx = struct.unpack_from("<H", win, off + 1)[0]
                    elif op == 0xBA and dx is None:
                        dx = struct.unpack_from("<H", win, off + 1)[0]
                    elif op == 0xBB and bx is None:
                        bx = struct.unpack_from("<H", win, off + 1)[0]
                if cx == AES_TRAP_CX:
                    aes_count += 1
                    ann = "AES trap (AESPB via ES:BX)"
                    if bx is not None:
                        ann += f" pb=0x{bx:x}"
                    kind = "AES"
                elif cx == VDI_TRAP_CX:
                    vdi_count += 1
                    ann = "VDI trap (VDIPB via DS:DX)"
                    if dx is not None:
                        ann += f" pb=0x{dx:x}"
                    kind = "VDI"
                else:
                    int_ef_other += 1
                    ann = f"int EF cx={hex(cx) if cx is not None else 'None'}"
                    kind = "INT_EF_OTHER"
                sites.append(
                    {
                        "addr": addr,
                        "addr_hex": f"0x{addr:06x}",
                        "kind": kind,
                        "cx": cx,
                        "dx": dx,
                        "bx": bx,
                        "text": "int 0xef",
                        "lift": ann,
                    }
                )
            else:
                ah: int | None = None
                for off in range(len(win) - 2, -1, -1):
                    if win[off] == 0xB4:
                        ah = win[off + 1]
                        break
                    if off <= len(win) - 3 and win[off] == 0xB8:
                        ah = win[off + 2]
                        break
                name = DOS_INT21_SERVICES.get(ah, "") if ah is not None else ""
                ann = f"DOS {hex(ah) if ah is not None else '?'} {name}".strip()
                dos_counter[ann] += 1
                sites.append(
                    {
                        "addr": addr,
                        "addr_hex": f"0x{addr:06x}",
                        "kind": "DOS_INT21",
                        "ah": ah,
                        "service": name or None,
                        "text": "int 0x21",
                        "lift": ann,
                    }
                )
            i = code.find(b"\xcd", i + 2, n - 1)
        else:
            i = code.find(b"\xcd", i + 1, n - 1)

    annotated = "\n".join(
        f"{s['addr']:06x}  {s['text']}    ; == {s['lift']}" for s in sites
    )
    if annotated:
        annotated += "\n"
    return {
        "backend": "byte_pattern_fallback",
        "instruction_count": 0,
        "int_ef_count": aes_count + vdi_count + int_ef_other,
        "aes_trap_count": aes_count,
        "vdi_trap_count": vdi_count,
        "int_ef_other_count": int_ef_other,
        "int_21_count": sum(dos_counter.values()),
        "dos_services": dict(dos_counter.most_common()),
        "sites": sites,
        "annotated_listing": annotated,
    }


def lift_raw_16bit_code(
    code: bytes,
    *,
    base_addr: int = 0,
    back_window: int = 40,
    force_fallback: bool = False,
) -> dict[str, Any]:
    """Disassemble 16-bit x86 machine code and lift GEM INT EFh and DOS INT 21h traps."""
    cs_mod = None if force_fallback else _load_capstone()
    if cs_mod is None:
        return _lift_raw_fallback(code, base_addr=base_addr)

    md = cs_mod.Cs(cs_mod.CS_ARCH_X86, cs_mod.CS_MODE_16)
    rows: list[tuple[int, str]] = []
    # Linear sweep with zero-copy memoryview slicing on invalid opcode resync.
    mv = memoryview(code)
    pos = 0
    n = len(code)
    while pos < n:
        decoded_any = False
        for ins in md.disasm(mv[pos:], base_addr + pos):
            decoded_any = True
            text = f"{ins.mnemonic} {ins.op_str}".strip()
            rows.append((ins.address, text))
            pos = (ins.address - base_addr) + ins.size
        if not decoded_any:
            pos += 1
        elif pos < n:
            # Capstone stopped early at an invalid opcode byte; advance past it.
            pos += 1

    result = _lift_instruction_rows(rows, back_window=back_window)
    result["backend"] = "capstone_x86_16"
    return result


def lift_named_calls(
    img: bytes,
    listing_text: str,
    edges: list[dict[str, Any]],
    *,
    dgroup_delta: int,
    aes_stub: int,
    vdi_stub: int,
    vdipb: int,
) -> dict[str, Any]:
    """Resolve callers of AES/VDI trap stubs into concrete GEM function names.

    - AES callers push a far pointer ``(seg, off)`` to a static ``AESPB`` whose
      ``CONTROL[0]`` word at ``off + dgroup_delta`` gives the AES opcode.
    - VDI callers store ``CONTRL[0]`` into a fixed global ``vdipb`` word via
      ``mov word ptr [vdipb], imm`` before calling ``vdi_stub``.
    """
    rows = _parse_listing_rows(listing_text)
    idx = {a: i for i, (a, _) in enumerate(rows)}

    def callers_of(target_off: int) -> list[int]:
        pat = f":{target_off:#x}"
        return [
            int(str(e["src"]), 16)
            for e in edges
            if e.get("kind") == "call" and str(e.get("dst", "")).lower().endswith(pat)
        ]

    named: list[dict[str, Any]] = []
    for site in callers_of(aes_stub):
        i = idx.get(site)
        if i is None:
            continue
        pushes: list[int] = []
        for j in range(i, max(-1, i - 12), -1):
            m = _PUSH_IMM_RE.match(rows[j][1].lower())
            if m:
                pushes.append(int(m.group(1), 0))
            if len(pushes) == 2:
                break
        if len(pushes) < 2:
            named.append({"site": hex(site), "api": "AES", "name": "?pb"})
            continue
        off = pushes[0]  # last push = offset (pushed after segment)
        foff = off + dgroup_delta
        fn = (
            struct.unpack_from("<H", img, foff)[0]
            if 0 <= foff <= len(img) - 2
            else None
        )
        named.append(
            {
                "site": hex(site),
                "api": "AES",
                "pb_off": hex(off),
                "func": fn,
                "name": AES_OPCODES.get(fn, "?") if fn is not None else "?",
            }
        )

    vdi_re = re.compile(
        rf"^mov\s+word(?:\s+ptr)?\s+\[(?:0x)?{vdipb:x}\],\s*(0x[0-9a-fA-F]+|\d+)$"
    )
    for site in callers_of(vdi_stub):
        i = idx.get(site)
        if i is None:
            continue
        fn = None
        for j in range(i, max(-1, i - 20), -1):
            m = vdi_re.match(rows[j][1].lower())
            if m:
                fn = int(m.group(1), 0)
                break
        named.append(
            {
                "site": hex(site),
                "api": "VDI",
                "func": fn,
                "name": VDI_OPCODES.get(fn, "?") if fn is not None else "?",
            }
        )

    counts = collections.Counter(entry["name"] for entry in named)
    return {
        "total": len(named),
        "by_name": dict(counts),
        "calls": named,
    }
