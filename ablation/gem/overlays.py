"""Static Phoenix Plink86 / Plink86-Plus overlay splitter and CodeView NB0x extractor.

Pure-stdlib parser for:
  1. Phoenix Plink86 (4-byte header) and Plink86-Plus (6-byte header) overlay
     control blocks referenced by the 8-byte entry prologue
     ``cli; mov di,es; mov si,ss; mov cx,sp; mov dx,<ctl_seg>``
     (``fa 8c c7 8c d6 8b cc ba``), splitting out the root image, every
     individual overlay code/data segment, and per-overlay relocation tables.
  2. Trailing Microsoft CodeView ``NB00`` / ``NB02`` / ``NB04`` / ``NB05``
     debug symbol overlays appended after the DOS MZ image boundary.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
from pathlib import Path
from typing import Any

PLINK_PROLOGUE = b"\xfa\x8c\xc7\x8c\xd6\x8b\xcc\xba"
CODEVIEW_SIGNATURES = (b"NB00", b"NB02", b"NB04", b"NB05")
_C_PROLOGUE = b"\x55\x8b\xec"  # push bp; mov bp, sp
_MOD_RE = re.compile(rb"[A-Za-z0-9_]{2,20}\.(?:OBJ|C|ASM|LIB|obj|c|asm|lib)")


class GemOverlayError(ValueError):
    """Raised when an MZ binary does not contain a valid Plink86 or CodeView overlay."""


def _cstr(buf: bytes, off: int, maxlen: int = 64) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off, min(len(buf), off + maxlen))
    if end == -1:
        end = min(len(buf), off + maxlen)
    return buf[off:end].decode("ascii", "replace")


def _mz_bounds(data: bytes) -> tuple[int, int, int, int] | None:
    """Return ``(hdr_bytes, img_end, cs_reg, ip)`` for an MZ image, else None."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    (
        cblp,
        cp,
        _crlc,
        cparhdr,
        _minalloc,
        _maxalloc,
        _ss,
        _sp,
        _csum,
        ip,
        cs_reg,
        _lfarlc,
        _ovno,
    ) = struct.unpack_from("<13H", data, 2)
    hdr = cparhdr * 16
    img_end = cp * 512 - (512 - cblp if cblp else 0)
    if hdr < 0x20 or img_end <= hdr:
        return None
    return hdr, img_end, cs_reg, ip


def is_plink86(data: bytes) -> bool:
    """Return True if *data* is an MZ executable carrying a Phoenix Plink86 prologue."""
    bounds = _mz_bounds(data)
    if bounds is None:
        return False
    hdr, img_end, cs_reg, ip = bounds
    if len(data) <= img_end:
        return False
    ep = hdr + (cs_reg << 4) + ip
    return 0 <= ep and ep + 10 <= len(data) and data[ep : ep + 8] == PLINK_PROLOGUE


def is_codeview_overlay(data: bytes) -> bool:
    """Return True if *data* is an MZ executable with a trailing NB00/02/04/05 overlay."""
    bounds = _mz_bounds(data)
    if bounds is None:
        return False
    _hdr, img_end, _cs_reg, _ip = bounds
    if len(data) < img_end + 8:
        return False
    return data[img_end : img_end + 4] in CODEVIEW_SIGNATURES


def parse_plink86(data: bytes) -> dict[str, Any] | None:
    """Parse a Phoenix Plink86 / Plink86-Plus overlay control block from MZ bytes."""
    bounds = _mz_bounds(data)
    if bounds is None:
        return None
    hdr, img_end, cs_reg, ip = bounds
    if len(data) <= img_end:
        return None
    ep = hdr + (cs_reg << 4) + ip
    if ep < 0 or ep + 10 > len(data) or data[ep : ep + 8] != PLINK_PROLOGUE:
        return None

    ctl_seg = struct.unpack_from("<H", data, ep + 8)[0]
    ctl_off = hdr + (ctl_seg << 4)
    if ctl_off + 24 > len(data):
        return None

    w0, w1, w2 = struct.unpack_from("<3H", data, ctl_off)
    # Plink86 v1 header = 4 bytes: (ovl_mgr_seg, max_end_seg)
    # Plink86-Plus header = 6 bytes: (ovl_mgr_seg, 0x0000, max_end_seg)
    if w1 == 0x0000 and w2 > w0:
        variant = "Plink86-Plus"
        hdr_len = 6
        max_end_seg = w2
    else:
        variant = "Plink86"
        hdr_len = 4
        max_end_seg = w1

    entries: list[dict[str, Any]] = []
    pos = ctl_off + hdr_len
    idx = 0
    while pos + 2 <= len(data):
        first_word = struct.unpack_from("<H", data, pos)[0]
        if first_word == 0xFFFF:
            break
        if pos + 16 > len(data):
            break
        (
            flags_parent,
            reloc_count,
            load_start,
            load_end,
            fname_off,
            file_para_lo,
            file_para_hi,
            para_len,
        ) = struct.unpack_from("<8H", data, pos)
        file_para = file_para_lo | (file_para_hi << 16)
        file_off = file_para << 4
        byte_len = para_len << 4
        reloc_bytes = reloc_count * 4
        expected_paras = (load_end - load_start) & 0xFFFF
        fname = _cstr(data, ctl_off + fname_off)

        reloc_off = file_off
        payload_off = file_off
        relocations: list[dict[str, int]] = []
        if reloc_count > 0 and file_off + byte_len <= len(data):
            reloc_padded = ((reloc_bytes + 15) // 16) * 16
            if file_off + reloc_padded + byte_len <= len(data):
                payload_off = file_off + reloc_padded
                for r_idx in range(min(reloc_count, 512)):
                    r_off, r_seg = struct.unpack_from("<HH", data, reloc_off + r_idx * 4)
                    relocations.append({"offset": r_off, "segment": r_seg})

        seg_start = min(len(data), payload_off)
        seg_end = min(len(data), payload_off + byte_len)
        seg_bytes = data[seg_start:seg_end]

        entries.append(
            {
                "index": idx,
                "flags_parent": flags_parent,
                "resident_flag": bool(flags_parent & 0x4000),
                "parent_area": flags_parent & 0x3FFF,
                "reloc_count": reloc_count,
                "load_start_seg": load_start,
                "load_end_seg": load_end,
                "para_len": para_len,
                "para_len_matches_span": expected_paras == para_len,
                "byte_len": byte_len,
                "actual_bytes": len(seg_bytes),
                "sha256": hashlib.sha256(seg_bytes).hexdigest(),
                "c_prologue_count": seg_bytes.count(_C_PROLOGUE),
                "fname_off": fname_off,
                "overlay_file": fname,
                "file_para": file_para,
                "file_off": file_off,
                "reloc_off": reloc_off if reloc_count > 0 else None,
                "payload_off": payload_off,
                "relocations": relocations,
            }
        )
        pos += 16
        idx += 1

    mgr_lo = w0 & 0xFF
    mgr_hi = (w0 >> 8) & 0xFF
    thunk_count = 0
    scan = data[pos:img_end]
    scan_limit = len(scan) - 4
    idx_9a = scan.find(b"\x9a", 0, max(0, scan_limit))
    while idx_9a != -1:
        if scan[idx_9a + 3] == mgr_lo and scan[idx_9a + 4] == mgr_hi:
            thunk_count += 1
        idx_9a = scan.find(b"\x9a", idx_9a + 1, scan_limit)

    root_bytes = data[hdr:img_end]
    return {
        "kind": variant,
        "file_size": len(data),
        "mz_hdr_bytes": hdr,
        "root_img_end": img_end,
        "root_size": len(root_bytes),
        "root_sha256": hashlib.sha256(root_bytes).hexdigest(),
        "overlay_region_bytes": len(data) - img_end,
        "entry_cs": cs_reg,
        "entry_ip": ip,
        "ctl_seg": ctl_seg,
        "ctl_file_off": ctl_off,
        "ovl_mgr_seg": w0,
        "max_end_seg": max_end_seg,
        "overlay_count": len(entries),
        "thunk_call_sites_in_ctl": thunk_count,
        "overlays": entries,
    }


def _extract_codeview_symbols(ovl: bytes, sig: bytes) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Best-effort parser for CodeView NB00/02/04/05 subsection directory and public symbols."""
    subsections: list[dict[str, Any]] = []
    symbols: list[dict[str, Any]] = []
    if len(ovl) < 8:
        return subsections, symbols

    lfo_dir = struct.unpack_from("<I", ovl, 4)[0]
    if lfo_dir < 8 or lfo_dir >= len(ovl) - 2:
        return subsections, symbols

    entries_raw: list[tuple[int, int, int, int]] = []
    if sig in (b"NB00", b"NB02"):
        c_dir = struct.unpack_from("<H", ovl, lfo_dir)[0]
        entry_size = 10 if sig == b"NB00" else 12
        pos = lfo_dir + 2
        for _ in range(min(c_dir, 4096)):
            if pos + entry_size > len(ovl):
                break
            if entry_size == 10:
                sst, i_mod, lfo, cb = struct.unpack_from("<HHIH", ovl, pos)
            else:
                sst, i_mod, lfo, cb = struct.unpack_from("<HHII", ovl, pos)
            entries_raw.append((sst, i_mod, lfo, cb))
            pos += entry_size
    elif sig in (b"NB04", b"NB05") and lfo_dir + 16 <= len(ovl):
        cb_hdr, cb_ent, c_dir, _lfo_next, _flags = struct.unpack_from("<HHIII", ovl, lfo_dir)
        if cb_hdr >= 16 and cb_ent >= 12:
            pos = lfo_dir + cb_hdr
            for _ in range(min(c_dir, 4096)):
                if pos + cb_ent > len(ovl):
                    break
                sst, i_mod, lfo, cb = struct.unpack_from("<HHII", ovl, pos)
                entries_raw.append((sst, i_mod, lfo, cb))
                pos += cb_ent

    for sst, i_mod, lfo, cb in entries_raw:
        subsections.append(
            {
                "subsection_type": hex(sst),
                "module_index": i_mod,
                "offset": lfo,
                "size": cb,
            }
        )
        # Parse CodeView 16-bit sstPublics (0x0102) records: <HHH B name_bytes (off, seg, type, len, name)
        if sst == 0x0102 and lfo + cb <= len(ovl):
            sec = ovl[lfo : lfo + cb]
            cur = 0
            while cur + 7 <= len(sec) and len(symbols) < 1024:
                sym_off, sym_seg, sym_type, name_len = struct.unpack_from("<HHHB", sec, cur)
                cur += 7
                if name_len == 0 or cur + name_len > len(sec):
                    break
                raw_name = sec[cur : cur + name_len]
                cur += name_len
                if all(0x20 <= b <= 0x7E for b in raw_name):
                    symbols.append(
                        {
                            "name": raw_name.decode("ascii"),
                            "segment": sym_seg,
                            "offset": sym_off,
                            "type_index": sym_type,
                            "module_index": i_mod,
                        }
                    )
        # Parse CodeView 32-bit/NB04-05 sstGlobalPub / S_PUB16 (0x0125 / 0x0129)
        elif sst in (0x0125, 0x0129) and lfo + cb <= len(ovl):
            sec = ovl[lfo : lfo + cb]
            cur = 0
            while cur + 4 <= len(sec) and len(symbols) < 1024:
                rec_len, rec_typ = struct.unpack_from("<HH", sec, cur)
                if rec_len < 2 or cur + 2 + rec_len > len(sec):
                    break
                rec_body = sec[cur + 4 : cur + 2 + rec_len]
                cur += 2 + rec_len
                # S_PUB16 = 0x0103: <HHH B name
                if rec_typ == 0x0103 and len(rec_body) >= 7:
                    sym_off, sym_seg, sym_type, name_len = struct.unpack_from("<HHHB", rec_body, 0)
                    if 0 < name_len <= len(rec_body) - 7:
                        raw_name = rec_body[7 : 7 + name_len]
                        if all(0x20 <= b <= 0x7E for b in raw_name):
                            symbols.append(
                                {
                                    "name": raw_name.decode("ascii"),
                                    "segment": sym_seg,
                                    "offset": sym_off,
                                    "type_index": sym_type,
                                    "module_index": i_mod,
                                }
                            )

    return subsections, symbols


def parse_codeview_overlay(data: bytes) -> dict[str, Any] | None:
    """Parse a trailing Microsoft CodeView NB00/NB02/NB04/NB05 overlay from MZ bytes."""
    bounds = _mz_bounds(data)
    if bounds is None:
        return None
    hdr, img_end, _cs_reg, _ip = bounds
    if len(data) < img_end + 8:
        return None
    ovl = data[img_end:]
    sig = ovl[:4]
    if sig not in CODEVIEW_SIGNATURES:
        return None

    mods = sorted(
        {m.group().decode("ascii", "ignore") for m in _MOD_RE.finditer(ovl)}
    )
    subsections, symbols = _extract_codeview_symbols(ovl, sig)
    return {
        "kind": f"CodeView_{sig.decode('ascii')}",
        "file_size": len(data),
        "mz_hdr_bytes": hdr,
        "root_img_end": img_end,
        "overlay_region_bytes": len(ovl),
        "overlay_sha256": hashlib.sha256(ovl).hexdigest(),
        "signature": sig.decode("ascii"),
        "modules_referenced": mods,
        "subsection_count": len(subsections),
        "subsections": subsections,
        "symbol_count": len(symbols),
        "symbols": symbols,
    }


def inspect_overlays(data: bytes, *, source: str = "<bytes>") -> dict[str, Any]:
    """Inspect a Plink86/Plink86-Plus or CodeView NB0x overlay in memory."""
    sha = hashlib.sha256(data).hexdigest()
    plink = parse_plink86(data)
    if plink is not None:
        plink["input"] = source
        plink["input_sha256"] = sha
        return plink

    cv = parse_codeview_overlay(data)
    if cv is not None:
        cv["input"] = source
        cv["input_sha256"] = sha
        return cv

    raise GemOverlayError(f"{source}: neither Plink86 nor CodeView overlay detected")


def split_overlays(src: Path, outdir: Path) -> dict[str, Any]:
    """Split Plink86/Plink86-Plus overlays or extract a CodeView blob into *outdir*."""
    outdir.mkdir(parents=True, exist_ok=True)
    data = src.read_bytes()
    sha = hashlib.sha256(data).hexdigest()

    plink = parse_plink86(data)
    if plink is not None:
        root_bytes = data[plink["mz_hdr_bytes"] : plink["root_img_end"]]
        root_path = outdir / f"{src.stem}.root.bin"
        root_path.write_bytes(root_bytes)
        plink["input"] = str(src)
        plink["input_sha256"] = sha
        plink["root_file"] = str(root_path)
        plink["root_sha256"] = hashlib.sha256(root_bytes).hexdigest()

        for ov in plink["overlays"]:
            start = ov["payload_off"]
            end = min(len(data), start + ov["byte_len"])
            seg_bytes = data[start:end]
            ov_path = outdir / f"{src.stem}.ovl_{ov['index']:02d}.bin"
            ov_path.write_bytes(seg_bytes)
            ov["out_file"] = str(ov_path)
            ov["actual_bytes"] = len(seg_bytes)
            ov["sha256"] = hashlib.sha256(seg_bytes).hexdigest()
            ov["c_prologue_count"] = seg_bytes.count(_C_PROLOGUE)

        (outdir / "overlay-map.json").write_text(
            json.dumps(plink, indent=2), encoding="utf-8"
        )
        return plink

    cv = parse_codeview_overlay(data)
    if cv is not None:
        cv["input"] = str(src)
        cv["input_sha256"] = sha
        ovl_path = outdir / f"{src.stem}.codeview.bin"
        ovl_path.write_bytes(data[cv["root_img_end"] :])
        cv["codeview_file"] = str(ovl_path)
        (outdir / "overlay-map.json").write_text(
            json.dumps(cv, indent=2), encoding="utf-8"
        )
        return cv

    raise GemOverlayError(f"{src}: neither Plink86 nor CodeView overlay detected")
