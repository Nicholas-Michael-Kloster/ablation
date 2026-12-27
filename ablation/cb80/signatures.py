"""Weighted static artifact classifier for Digital Research CB-80, CB-86, and CBASIC binaries."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any

from .formats import (
    CB80FormatError,
    inspect_cb80_binary,
    parse_cbasic_int,
    parse_dri_rel,
)


@dataclass(frozen=True)
class CB80Classification:
    source: str
    verdict: str
    confidence: float
    sha256: str
    sha384: str
    evidence: tuple[str, ...]
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "verdict": self.verdict,
            "confidence": round(self.confidence, 4),
            "sha256": self.sha256,
            "sha384": self.sha384,
            "evidence": list(self.evidence),
            "details": self.details,
            "constitutional": {
                "advisory_only": True,
                "clinical_action_authorized": False,
                "cure_claim": False,
                "wet_lab_validation_required": True,
                "sentience_claimed": False,
                "zoe_clone_claimed": False,
                "l5_agi_qualified": False,
                "tokens_used": 0,
            },
        }


def classify_cb80_artifact(data: bytes, *, source: str = "<bytes>") -> CB80Classification:
    """Deterministically classify a binary buffer across CB-80/CB-86/CBASIC formats."""
    sha256 = hashlib.sha256(data).hexdigest()
    sha384 = hashlib.sha384(data).hexdigest()

    if not data:
        return CB80Classification(source, "unknown", 0.0, sha256, sha384, ("empty_buffer",), {})

    # 1. Exact CBASIC v2 .INT container
    try:
        int_img = parse_cbasic_int(data, source=source)
        ev = [
            f"cbasic_int_magic=CB2I(ver={int_img.version_hex})",
            f"pcode_bytes={int_img.pcode_bytes}",
            f"bcd_constants={len(int_img.bcd_constants)}",
            f"v2_1byte_strings={len(int_img.strings_v2)}",
        ]
        return CB80Classification(source, "cbasic_v2_int", 0.99, sha256, sha384, tuple(ev), int_img.to_dict())
    except CB80FormatError:
        pass

    # 2. Exact Microsoft / Digital Research .REL bitstream
    try:
        rel_mod = parse_dri_rel(data, source=source)
        ev = [
            f"rel_program_name={rel_mod.program_name}",
            f"libraries={list(rel_mod.libraries)}",
            f"externals={len(rel_mod.external_chains)}",
            f"bcd_constants={len(rel_mod.bcd_constants)}",
        ]
        conf = 0.99 if "CB80" in rel_mod.libraries or any(e["symbol"].startswith("?") for e in rel_mod.external_chains) else 0.90
        return CB80Classification(source, "dri_rel_object", conf, sha256, sha384, tuple(ev), rel_mod.to_dict())
    except CB80FormatError:
        pass

    # 3. CB-80 (.COM/.OVL + GENGRAF) and CB-86 (MZ .EXE/.OVR) static inspection
    try:
        info = inspect_cb80_binary(data, source=source)
    except CB80FormatError as exc:
        return CB80Classification(source, "unknown", 0.0, sha256, sha384, (str(exc),), {})

    score = 0.0
    ev: list[str] = []
    if info["known_rt_matches"]:
        score += 0.35
        ev.append(f"rt_symbols={info['known_rt_matches']}")
    if info["bcd_constants"]:
        score += 0.20
        ev.append(f"fig53_bcd_count={len(info['bcd_constants'])}")
    if info["cb80_strings"]:
        score += 0.15
        ev.append(f"fig55_bit15_strings={len(info['cb80_strings'])}")
    if info["has_cberr_table"]:
        score += 0.15
        ev.append("table_d1_error_codes")

    if info["is_mz_exe"] and (info["has_cb86_lib"] or info["has_gsx86_int_ef"] or score >= 0.35):
        if info["has_cb86_lib"]:
            score += 0.25
            ev.append("cb86_lib_marker")
        if info["has_gsx86_int_ef"]:
            score += 0.15
            ev.append("gsx86_int_ef")
        if info["mz_small_model"] and info["mz_small_model"]["small_model_valid"]:
            score += 0.10
            ev.append("intel_small_model_<=64k")
        return CB80Classification(source, "cb86_exe_or_ovr", min(0.99, score), sha256, sha384, tuple(ev), info)

    if info["is_link86_ovr"]:
        score += 0.35
        ev.append("link86_ovr_header")
        return CB80Classification(source, "cb86_exe_or_ovr", min(0.99, score), sha256, sha384, tuple(ev), info)

    if info["has_gengraf_gsx"] and (info["has_lk80_root"] or score >= 0.35):
        score += 0.30
        ev.append("gengraf_bdos_73h_gsx")
        return CB80Classification(source, "cb80_gengraf_gsx", min(0.99, score), sha256, sha384, tuple(ev), info)

    if info["is_lk80_ovl"] or info["has_lk80_root"] or score >= 0.45:
        if info["is_lk80_ovl"]:
            score += 0.35
            ev.append("lk80_ovl_header")
        if info["has_lk80_root"]:
            score += 0.25
            ev.append("lk80_root_marker")
        return CB80Classification(source, "cb80_com_or_ovl", min(0.99, score), sha256, sha384, tuple(ev), info)

    return CB80Classification(source, "unknown", min(0.35, score), sha256, sha384, tuple(ev or ["no_cb80_signatures"]), info)
