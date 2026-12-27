"""Native ABLATION · GEM Desktop Workbench powered by the exact GEM CausticWindow UI.

Uses the exact same GTK3 code, theme-neutral Ubuntu Yaru styling (Blue | Black | Pink),
slim 28px header with clickable 3-bar layout logo, FlatTabStrip, Desire-Path chips,
Baobab pill-bars, AccordionInspector, ComparerDiffTable, Optics/Halbwachs canvases,
and multi-tab TerminalPane from GEM (`LLM-Research-Dashboard/src/caustic/gtk_app.py`),
pre-wired to ABLATION's standalone local-model REPL and live GEM SHA-384 session.

Zero Zoe App tab, zero Security OS tab, zero WebKit2GTK bloat, zero external `agy` required.
Axiom: measurement != evidence != belief update != action
"""
from __future__ import annotations

import os
from pathlib import Path
import shlex
import subprocess
import sys
from typing import Optional, Sequence

from .local_gem_bridge import _find_gem_src

ABLATION_GEM_APP_ID = "com.nuclide.ablation.gem"


def _resolve_caustic_import() -> bool:
    gem_src = _find_gem_src()
    if gem_src and str(gem_src) not in sys.path:
        sys.path.insert(0, str(gem_src))
    try:
        import caustic.gtk_app  # noqa: F401
        return True
    except Exception:
        return False


def _pick_ablation_session(session_arg: Optional[str]) -> Path:
    from caustic.events import get_caustic_data_dir

    sessions_root = get_caustic_data_dir() / "sessions"
    if session_arg:
        raw = str(session_arg).strip()
        p = Path(raw).expanduser()
        if p.is_absolute() or "/" in raw:
            return p
        return sessions_root / raw

    # Prefer the newest populated ABLATION session so live traces load immediately.
    if sessions_root.is_dir():
        cands = []
        for child in sessions_root.iterdir():
            if not child.is_dir() or "ablation" not in child.name.lower():
                continue
            db = child / "session.sqlite3"
            if db.is_file():
                try:
                    cands.append((db.stat().st_mtime, child))
                except OSError:
                    pass
        if cands:
            cands.sort(reverse=True)
            return cands[0][1]
    return sessions_root / "ablation-desktop-live"


def _build_repl_command(
    *,
    mode: str = "local-gem",
    model: Optional[str] = None,
    escalate_to: Optional[str] = None,
    no_agent: bool = False,
    agent: Optional[str] = None,
) -> tuple[str, Optional[str]]:
    """Return (agent_name, command_str) for GEM's TerminalPane."""
    if no_agent:
        return "shell", None
    if agent:
        return str(agent), None
    argv = [sys.executable, "-m", "ablation.cli", "zoe", "--mode", str(mode or "local-gem")]
    if mode == "zoe-partition" and escalate_to:
        argv.extend(["--escalate-to", str(escalate_to)])
    if model:
        argv.extend(["--model", str(model)])
    argv.append("--repl")
    cmd_str = subprocess.list2cmdline(argv) if os.name == "nt" else shlex.join(argv)
    return "shell", cmd_str


def launch_ablation_gem_ui(
    *,
    target: Optional[str] = None,
    session_arg: Optional[str] = None,
    mode: str = "local-gem",
    model: Optional[str] = None,
    escalate_to: Optional[str] = None,
    no_agent: bool = False,
    agent: Optional[str] = None,
) -> int:
    """Launch ABLATION using the exact GEM CausticWindow UI, style, and code."""
    if not _resolve_caustic_import():
        raise ImportError("GEM caustic.gtk_app is not importable in this environment")

    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gio, GLib, Gtk

    import caustic.gtk_app as c_gtk
    from caustic.events import CausticSession

    os.environ["CAUSTIC_DISABLE_AGY_TAP"] = "1"

    target_path = Path(target or Path.cwd()).expanduser().resolve()
    cwd_path = target_path if target_path.is_dir() else target_path.parent
    session_dir = _pick_ablation_session(session_arg)
    session = CausticSession(session_dir=session_dir)
    os.environ["ABLATION_GEM_SESSION"] = str(session.session_dir)
    os.environ["GEM_SESSION"] = str(session.session_dir)

    agent_name, repl_cmd = _build_repl_command(
        mode=mode,
        model=model,
        escalate_to=escalate_to,
        no_agent=no_agent,
        agent=agent,
    )

    # Keep GEM Workbench's live_window.json untouched while ABLATION · GEM runs side-by-side.
    orig_register = c_gtk.register_live_window
    orig_unregister = c_gtk.unregister_live_window
    c_gtk.register_live_window = lambda *_a, **_kw: None  # type: ignore[assignment]
    c_gtk.unregister_live_window = lambda *_a, **_kw: None  # type: ignore[assignment]

    title_label = f"ABL∀TION · GEM · {target_path.name or target_path}"

    class AblationGemWindow(c_gtk.CausticWindow):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self.set_title(title_label)
            if hasattr(self, "header") and self.header is not None:
                self.header.set_title(title_label)
            if hasattr(self, "logo_shuffle_btn") and self.logo_shuffle_btn is not None:
                self.logo_shuffle_btn.set_tooltip_text(
                    "ABL∀TION · GEM - Cycle layout: CLI | BP  ->  BP | CLI  ->  3-Column"
                )

        def _agent_env(self):
            env = [
                item
                for item in list(super()._agent_env())
                if not str(item).startswith(("ABLATION_GEM_SESSION=", "GEM_SESSION=", "ABLATION_TARGET="))
            ]
            env.append(f"ABLATION_GEM_SESSION={self.session.session_dir}")
            env.append(f"GEM_SESSION={self.session.session_dir}")
            env.append(f"ABLATION_TARGET={target_path}")
            return env

    class AblationGemApplication(Gtk.Application):
        def __init__(self) -> None:
            super().__init__(
                application_id=ABLATION_GEM_APP_ID,
                flags=Gio.ApplicationFlags.NON_UNIQUE,
            )
            self.window: Optional[AblationGemWindow] = None

        def do_activate(self) -> None:
            if self.window is None:
                self.window = AblationGemWindow(
                    session=session,
                    agent=agent_name,
                    command=repl_cmd,
                    cwd=str(cwd_path),
                    application=self,
                    embed_terminal=not no_agent,
                )
                self.window.show_all()
            self.window.present()

        def do_shutdown(self) -> None:
            if self.window is not None:
                self.window.destroy()
                self.window = None
            Gtk.Application.do_shutdown(self)

    try:
        GLib.set_prgname(ABLATION_GEM_APP_ID)
        GLib.set_application_name("ABL∀TION · GEM")
        app = AblationGemApplication()
        return int(app.run([]))
    finally:
        c_gtk.register_live_window = orig_register
        c_gtk.unregister_live_window = orig_unregister
