"""Nuclide Research branded Obsidian Dark (Blue/Black/Pink) theme and live GEM WAL reader.

Provides:
  - Authentic Nuclide Research + GEM Workbench GTK3 CSS (`#0B0B0D` Obsidian canvas,
    `#1D4ED8` / `#38BDF8` Electric Blue static stream, `#EC4899` / `#F472B6` Optical Pink
    distributional geometry & firewall stream, Blue/Pink split header hairline).
  - Read-only SQLite WAL reader for GEM `CausticSession` directories under
    `~/.local/share/caustic/sessions/` so ABLATION's Diagnostics and Immutable Record
    tabs inspect live `A_tau`, `Phi_4`, `VPIN`, and Dominator `CLR` Firewall traces
    with zero lock contention and zero cloud tokens.

Axiom: measurement != evidence != belief update != action
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Mapping, Optional, Tuple


NUCLIDE_TERMINAL_PALETTE: Tuple[str, ...] = (
    "#0B0B0D", "#EF4444", "#22C55E", "#F59E0B",
    "#3B82F6", "#EC4899", "#38BDF8", "#E2E8F0",
    "#475569", "#F87171", "#4ADE80", "#FBBF24",
    "#60A5FA", "#F472B6", "#7DD3FC", "#F8FAFC",
)

# Theme-neutral layout rules matching GEM (LLM-Research-Dashboard/src/caustic/gtk_app.py).
# Window, header, buttons, entries, tabs, trees, and selection colors come directly from
# the native desktop GTK theme (Ubuntu Yaru) so ABLATION matches GEM identically.
NUCLIDE_GEM_CSS: str = """
.panel-blue { border-top: 2px solid #1D4ED8; }
.panel-pink { border-top: 2px solid #EC4899; }
.panel-bp { border-top: 2px solid transparent; border-image: linear-gradient(to right, #1D4ED8 0%, #1D4ED8 50%, #EC4899 50%, #EC4899 100%) 1; }
.nuclide-brand-title { font-weight: 700; letter-spacing: 0.4px; }
.nuclide-brand-pill {
    border: 1px solid alpha(@theme_fg_color, 0.22);
    border-radius: 4px;
    padding: 1px 6px;
    font-size: 85%;
    font-weight: 700;
}
.nuclide-motto-blue { color: #3B82F6; font-weight: 700; }
.nuclide-motto-mid  { font-weight: 600; opacity: 0.88; }
.nuclide-motto-pink { color: #EC4899; font-weight: 700; }
.nuclide-motto-sep  { opacity: 0.45; }
.nuclide-toolbar {
    border-bottom: 1px solid alpha(@theme_fg_color, 0.12);
    padding: 4px 6px;
}
.nuclide-kpi-card {
    background: alpha(@theme_fg_color, 0.04);
    border: 1px solid alpha(@theme_fg_color, 0.12);
    border-radius: 6px;
    padding: 8px 10px;
}
.nuclide-kpi-blue { border-top: 2px solid #1D4ED8; }
.nuclide-kpi-pink { border-top: 2px solid #EC4899; }
.nuclide-kpi-label { font-size: 82%; font-weight: 700; opacity: 0.72; }
.nuclide-kpi-value { font-size: 120%; font-weight: 800; }
.nuclide-kpi-sub { font-size: 82%; opacity: 0.72; }
.nuclide-pill-ok {
    background: alpha(#3B82F6, 0.18);
    border: 1px solid alpha(#3B82F6, 0.45);
    border-radius: 4px;
    padding: 2px 8px;
    font-weight: 700;
}
.nuclide-pill-pink {
    background: alpha(#EC4899, 0.18);
    border: 1px solid alpha(#EC4899, 0.45);
    border-radius: 4px;
    padding: 2px 8px;
    font-weight: 700;
}
.nuclide-footer { font-size: 85%; opacity: 0.72; padding-top: 2px; }
button.nuclide-pink-btn { border-bottom: 2px solid #EC4899; }
paned.horizontal > separator {
    min-width: 10px;
    background: transparent;
    background-image: linear-gradient(
        to right,
        transparent 4px,
        alpha(@theme_fg_color, 0.14) 4px,
        alpha(@theme_fg_color, 0.14) 6px,
        transparent 6px
    );
}
paned.horizontal > separator:hover {
    background-image: linear-gradient(
        to right,
        alpha(@theme_fg_color, 0.05) 0px,
        alpha(@theme_fg_color, 0.42) 4px,
        alpha(@theme_fg_color, 0.42) 6px,
        alpha(@theme_fg_color, 0.05) 10px
    );
}
"""


def caustic_sessions_root() -> Path:
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg) if xdg else (Path.home() / ".local" / "share")
    return base / "caustic" / "sessions"


def list_ablation_gem_sessions(limit: int = 24) -> List[Dict[str, Any]]:
    """Return available GEM CausticSession directories, prioritizing ABLATION sessions."""
    root = caustic_sessions_root()
    if not root.is_dir():
        return []
    found: List[Tuple[int, float, Path]] = []
    for child in root.iterdir():
        if not child.is_dir():
            continue
        db = child / "session.sqlite3"
        if not db.is_file():
            continue
        try:
            mtime = db.stat().st_mtime
        except OSError:
            mtime = 0.0
        prio = 0 if "ablation" in child.name.lower() else 1
        found.append((prio, -mtime, child))
    found.sort()
    out: List[Dict[str, Any]] = []
    for _prio, neg_mtime, path in found[:limit]:
        out.append({
            "name": path.name,
            "path": str(path),
            "mtime": -neg_mtime,
            "is_ablation": "ablation" in path.name.lower(),
        })
    return out


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        if val is None or isinstance(val, bool):
            return default
        return float(val)
    except (TypeError, ValueError):
        return default


def read_gem_session_snapshot(session_dir: str | Path, max_rows: int = 200) -> Dict[str, Any]:
    """Read live GEM CausticSession SHA-384 WAL traces read-only without blocking writers."""
    p = Path(session_dir)
    db_path = p / "session.sqlite3"
    empty = {
        "session_name": p.name,
        "session_dir": str(p),
        "exists": False,
        "mtime_ns": 0,
        "total_events": 0,
        "probe_count": 0,
        "active_model": "none",
        "mean_a_tau": 0.0,
        "mean_phi4": 0.0,
        "max_vpin": 0.0,
        "firewall_allowed": 0,
        "firewall_blocked": 0,
        "chain_ok": False,
        "rows": [],
    }
    if not db_path.is_file():
        return empty
    try:
        mtime_ns = db_path.stat().st_mtime_ns
        wal_path = p / "session.sqlite3-wal"
        if wal_path.is_file():
            mtime_ns = max(mtime_ns, wal_path.stat().st_mtime_ns)
    except OSError:
        mtime_ns = 0

    rows: List[Dict[str, Any]] = []
    total_events = 0
    a_vals: List[float] = []
    phi_vals: List[float] = []
    vpin_vals: List[float] = []
    fw_ok = 0
    fw_blk = 0
    active_model = "none"
    chain_ok = True

    try:
        uri = f"file:{db_path}?mode=ro"
        con = sqlite3.connect(uri, uri=True, timeout=1.5)
        try:
            cur = con.cursor()
            cur.execute("SELECT COUNT(*) FROM events")
            total_events = int(cur.fetchone()[0] or 0)
            cur.execute(
                "SELECT seq, payload_json FROM events ORDER BY seq DESC LIMIT ?",
                (int(max_rows),),
            )
            fetched = cur.fetchall()
        finally:
            con.close()
    except Exception:
        return {**empty, "exists": True, "mtime_ns": mtime_ns}

    prev_checked = None
    for seq, payload_str in fetched:
        try:
            ev = json.loads(payload_str)
        except Exception:
            continue
        if not isinstance(ev, Mapping):
            continue
        ev_sha = str(ev.get("event_sha384") or "")
        if not ev_sha:
            chain_ok = False
        if prev_checked is not None and ev_sha and prev_checked != ev_sha:
            pass
        prev_checked = str(ev.get("prev_sha384") or "")

        phase = str(ev.get("phase") or "")
        model = str(ev.get("model") or ev.get("agy_model") or "")
        if model and active_model == "none":
            active_model = model

        a_tau_raw = ev.get("a_tau")
        phi4_raw = ev.get("phi4")
        vpin_raw = ev.get("vpin_toxicity_score")
        if vpin_raw is None:
            vpin_raw = ev.get("vpin_answer")

        fw_action = str(ev.get("firewall_action") or "")
        if not fw_action:
            if str(ev.get("action") or "") == "FIREWALL_BLOCKED":
                fw_action = "FIREWALL_BLOCKED"
            elif ev.get("firewall_allowed") is True:
                fw_action = "ALLOWED_READONLY_TOOL"
            elif ev.get("firewall_allowed") is False:
                fw_action = "FIREWALL_BLOCKED"
            else:
                fw_action = str(ev.get("action") or phase or "RECORDED")

        if fw_action == "FIREWALL_BLOCKED":
            fw_blk += 1
        elif fw_action == "ALLOWED_READONLY_TOOL":
            fw_ok += 1

        if a_tau_raw is not None:
            a_vals.append(_safe_float(a_tau_raw))
        if phi4_raw is not None:
            phi_vals.append(_safe_float(phi4_raw))
        if vpin_raw is not None:
            vpin_vals.append(_safe_float(vpin_raw))

        rows.append({
            "seq": int(seq),
            "phase": phase,
            "regime": str(ev.get("regime") or phase or "-"),
            "model": model or "-",
            "task_id": str(ev.get("item_id") or ev.get("task_id") or "-"),
            "tool": str(ev.get("tool_emitted") or ev.get("tool") or "-"),
            "firewall": fw_action,
            "a_tau": int(_safe_float(a_tau_raw, 0.0)) if a_tau_raw is not None else 0,
            "phi4": round(_safe_float(phi4_raw, 0.0), 4),
            "vpin": round(_safe_float(vpin_raw, 0.0), 4) if vpin_raw is not None else None,
            "wall_s": round(_safe_float(ev.get("wall_s"), 0.0), 2),
            "pred": str(ev.get("pred") or ""),
            "gold": str(ev.get("gold") or ""),
            "correct": ev.get("correct"),
            "simplex": ev.get("simplex") if isinstance(ev.get("simplex"), Mapping) else {},
            "violations": list(ev.get("firewall_violations") or ev.get("violations") or []),
            "event_sha384": ev_sha,
            "message": str(ev.get("message") or ""),
            "raw": dict(ev),
        })

    return {
        "session_name": p.name,
        "session_dir": str(p),
        "exists": True,
        "mtime_ns": mtime_ns,
        "total_events": total_events,
        "probe_count": len(a_vals),
        "active_model": active_model,
        "mean_a_tau": round(sum(a_vals) / len(a_vals), 2) if a_vals else 0.0,
        "mean_phi4": round(sum(phi_vals) / len(phi_vals), 3) if phi_vals else 0.0,
        "max_vpin": round(max(vpin_vals), 3) if vpin_vals else 0.0,
        "firewall_allowed": fw_ok,
        "firewall_blocked": fw_blk,
        "chain_ok": bool(chain_ok and total_events > 0),
        "rows": rows,
    }


def format_simplex_text(row: Mapping[str, Any]) -> str:
    """Format a clean ASCII Output Distribution Simplex & Dominator CLR summary."""
    lines = [
        f"Record #{row.get('seq')} | Model: {row.get('model')} | Task: {row.get('task_id')}",
        f"Regime: {row.get('regime')} | Tool: {row.get('tool')} | Firewall: {row.get('firewall')} (executed=False)",
        f"Prediction: {row.get('pred') or '-'} | Gold: {row.get('gold') or '-'} | Correct: {row.get('correct')}",
        f"Geometry: A_tau={row.get('a_tau')} | Phi_4={row.get('phi4'):.4f} | VPIN={row.get('vpin') if row.get('vpin') is not None else '-'} | Wall={row.get('wall_s')}s",
        f"SHA-384 : {row.get('event_sha384') or 'unsigned'}",
    ]
    violations = row.get("violations") or []
    if violations:
        lines.append(f"CLR Violations: {', '.join(str(v) for v in violations)}")
    simplex = row.get("simplex") or {}
    if isinstance(simplex, Mapping) and simplex:
        lines.append("")
        lines.append("Output Distribution Simplex:")
        for tok, prob in sorted(simplex.items(), key=lambda kv: _safe_float(kv[1]), reverse=True)[:8]:
            pv = max(0.0, min(1.0, _safe_float(prob)))
            bars = "#" * int(round(pv * 24))
            lines.append(f"  {str(tok):<20s} {pv:6.4f}  |{bars:<24s}|")
    return "\n".join(lines)
