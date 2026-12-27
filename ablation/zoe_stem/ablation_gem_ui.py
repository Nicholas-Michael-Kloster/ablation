"""Stripped, Reverse-Engineering-Focused ABLATION · GEM Desktop Workbench (GTK3).

Built directly on GEM's exact native Ubuntu Yaru theme, layout CSS, and GTK3 primitives
(`LLM-Research-Dashboard/src/caustic/gtk_app.py`, `burp_inspector.py`, `terminal_pane.py`):
  - Exact same slim 28px Ubuntu Yaru HeaderBar with clickable 3-bar GEM logo layout switcher
  - Exact same theme-neutral `CSS + BURP_CSS` (zero hardcoded dark overrides)
  - Left Pane: Built-In ABLATION Local Model CLI (`TerminalPane` pre-wired to
    `ablation.zoe_stem.builtin_re_repl` -- zero `agy`, zero `Merge /btw`, zero cloud CLI clutter)
  - Right Pane (`.panel-bp`, Rule-of-3 `FlatTabStrip`):
      1. Analysis : Master RE Trace Table (Baobab pills) + 50/50 Diagnostic Summary & SHA-384 Record
      2. Target   : Deterministic Static Binary Inspector (sinks, archives, CFG slices + one-click analyze)
      3. Models   : Built-In Local Models & F16 LoRA Expert Adapter Switcher

Focused strictly on binary reverse engineering with zero embedded browser or cloud-eval clutter.
Axiom: measurement != evidence != belief update != action
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import threading
from typing import Any, Dict, List, Mapping, Optional, Sequence

from .builtin_re_repl import (
    BUILTIN_EXPERT_ID,
    discover_builtin_lora_adapters,
)
from .local_gem_bridge import (
    _find_gem_src,
    discover_local_model_roster,
    extract_standalone_binary_slice,
)

ABLATION_GEM_APP_ID = "com.nuclide.ablation.gem"
MAX_TRACE_ROWS = 2000


def _resolve_caustic_import() -> bool:
    gem_src = _find_gem_src()
    if gem_src and str(gem_src) not in sys.path:
        sys.path.insert(0, str(gem_src))
    try:
        import caustic.gtk_app  # noqa: F401
        import caustic.burp_inspector  # noqa: F401
        import caustic.terminal_pane  # noqa: F401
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


def _build_builtin_cli_argv(
    *,
    target: Path,
    session_dir: Path,
    mode: str = "local-gem",
    model: Optional[str] = None,
) -> List[str]:
    clean_mode = "gem-cascade" if str(mode or "").strip().lower() == "gem-cascade" else "local-gem"
    argv = [
        sys.executable,
        "-m",
        "ablation.zoe_stem.builtin_re_repl",
        "--target",
        str(target),
        "--mode",
        clean_mode,
        "--session",
        str(session_dir),
    ]
    if model:
        argv.extend(["--model", str(model)])
    return argv


def _build_repl_command(
    *,
    mode: str = "local-gem",
    model: Optional[str] = None,
    escalate_to: Optional[str] = None,
    no_agent: bool = False,
    agent: Optional[str] = None,
    target: Optional[Path] = None,
    session_dir: Optional[Path] = None,
) -> tuple[str, Optional[str]]:
    """Return (agent_key, command_str) for TerminalPane."""
    if no_agent:
        return "shell", None
    if agent:
        return str(agent), None
    argv = _build_builtin_cli_argv(
        target=(target or Path.cwd()).expanduser().resolve(),
        session_dir=(session_dir or _pick_ablation_session(None)),
        mode=mode,
        model=model,
    )
    cmd_str = subprocess.list2cmdline(argv) if os.name == "nt" else shlex.join(argv)
    return "local-model", cmd_str


def _scan_target_entries(target: Path) -> List[Dict[str, Any]]:
    """Fast 0-token static scan of binary files in target for the Target tab."""
    if not target.exists():
        return []
    paths: List[Path] = []
    if target.is_file():
        paths = [target]
    elif target.is_dir():
        exts = {".o", ".a", ".so", ".elf", ".bin", ".exe", ".dll", ".sys", ".ko", ".out"}
        for p in sorted(target.iterdir()):
            if p.name.startswith(".") or not p.is_file():
                continue
            if p.suffix.lower() in exts:
                paths.append(p)
                continue
            try:
                head = p.read_bytes()[:8]
                if head.startswith((b"\x7fELF", b"!<arch>\n", b"MZ")):
                    paths.append(p)
            except OSError:
                pass

    rows: List[Dict[str, Any]] = []
    for p in paths[:200]:
        kind = "Binary"
        try:
            head = p.read_bytes()[:16]
            if head.startswith(b"!<arch>\n") or p.suffix.lower() == ".a":
                kind = "AR Archive"
            elif head.startswith(b"\x7fELF"):
                kind = "ELF Relocatable" if p.suffix.lower() == ".o" else "ELF Binary"
            elif head.startswith(b"MZ"):
                kind = "PE/COFF"
        except OSError:
            pass
        size_b = 0
        try:
            size_b = p.stat().st_size
        except OSError:
            pass
        rows.append({
            "name": p.name,
            "path": str(p),
            "kind": kind,
            "size_bytes": size_b,
        })
    return rows


def _classify_event_category(ev: Mapping[str, Any]) -> str:
    fw = str(ev.get("firewall_action") or ev.get("action") or "").upper()
    ph = str(ev.get("phase") or "").upper()
    if "FIREWALL_BLOCKED" in fw or "TAINT" in ph or ev.get("firewall_allowed") is False:
        return "firewall"
    if "CASCADE" in str(ev.get("regime") or "").upper() or ph == "ROUTER_DECISION":
        return "cascade"
    tool = str(ev.get("tool_emitted") or ev.get("tool") or "").lower()
    if any(k in tool for k in ("sink", "archive", "cfg", "dominator")):
        return "sinks"
    return "other"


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
    """Launch the stripped, simplified ABLATION · GEM reverse-engineering workbench."""
    if not _resolve_caustic_import():
        raise ImportError("GEM caustic UI primitives are not importable in this environment")

    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    gi.require_version("Pango", "1.0")
    from gi.repository import Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

    import caustic.gtk_app as c_gtk
    from caustic.burp_inspector import (
        AccordionInspector,
        BaobabPillRenderer,
        BurpColumnSorter,
        FlatTabStrip,
        format_bytes_human,
        format_short_time,
    )
    from caustic.events import CausticSession
    from caustic.terminal_pane import TerminalPane

    os.environ["CAUSTIC_DISABLE_AGY_TAP"] = "1"

    target_path = Path(target or Path.cwd()).expanduser().resolve()
    cwd_path = target_path if target_path.is_dir() else target_path.parent
    session_dir = _pick_ablation_session(session_arg)
    session = CausticSession(session_dir=session_dir)
    os.environ["ABLATION_GEM_SESSION"] = str(session.session_dir)
    os.environ["GEM_SESSION"] = str(session.session_dir)
    os.environ["ABLATION_TARGET"] = str(target_path)

    prefs_path = Path.home() / ".config" / "ablation-gem" / "preferences.json"

    def _load_local_prefs() -> Dict[str, Any]:
        try:
            return json.loads(prefs_path.read_text(encoding="utf-8"))
        except Exception:
            return {"layout": "cli_left", "font_scale": 1.0, "terminal": {}}

    def _save_local_prefs(data: Mapping[str, Any]) -> None:
        try:
            prefs_path.parent.mkdir(parents=True, exist_ok=True)
            prefs_path.write_text(json.dumps(dict(data), indent=2), encoding="utf-8")
        except OSError:
            pass

    class AblationGemWindow(Gtk.ApplicationWindow):
        """Calm 2-pane Reverse Engineering workbench using GEM's exact Ubuntu Yaru UI primitives."""

        def __init__(self, application: Optional[Gtk.Application] = None) -> None:
            GLib.set_prgname(ABLATION_GEM_APP_ID)
            title = f"ABL∀TION · GEM · {target_path.name or target_path}"
            if application is not None:
                super().__init__(application=application, title=title)
            else:
                super().__init__(title=title)

            self.set_default_size(1440, 860)
            self.set_size_request(760, 480)
            self.session = session
            self.target_path = target_path
            self.cwd_path = cwd_path
            self.prefs = _load_local_prefs()
            self.layout_mode = str(self.prefs.get("layout", "cli_left"))
            if self.layout_mode not in ("cli_left", "cli_right"):
                self.layout_mode = "cli_left"
            self._font_scale = float(self.prefs.get("font_scale", 1.0))

            self._events_offset = 0
            self._seen_seqs: set[int] = set()
            self._events_by_seq: Dict[int, Dict[str, Any]] = {}
            self._active_chip = "all"
            self._follow_live = True
            self._search_text = ""
            self._target_entries: List[Dict[str, Any]] = []
            self._selected_target_file: Optional[Path] = None
            self._roster_cache: Optional[Dict[str, Any]] = None
            self._poll_id = 0
            self._gs_handlers: List[int] = []

            self._gsettings = c_gtk.gnome_interface_settings()
            self._mono_font, self._base_pt = c_gtk.configure_native_fonts(self._gsettings)

            # Exact GEM theme-neutral Ubuntu Yaru CSS (zero hardcoded dark overrides)
            prov = Gtk.CssProvider()
            prov.load_from_data(c_gtk.CSS.encode("utf-8"))
            Gtk.StyleContext.add_provider_for_screen(
                Gdk.Screen.get_default(),
                prov,
                Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
            )
            self._scale_provider = Gtk.CssProvider()
            Gtk.StyleContext.add_provider_for_screen(
                Gdk.Screen.get_default(),
                self._scale_provider,
                Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION + 1,
            )
            self.get_style_context().add_class("caustic-root")

            self._build_header()

            outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
            self.add(outer)

            self.main_paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL, wide_handle=True)
            outer.pack_start(self.main_paned, True, True, 0)

            self.cli_pane = self._build_left_cli()
            self.re_panel = self._build_right_re_panel()

            self._apply_layout(self.layout_mode, persist=False)
            self._apply_font_scale()

            self.connect("key-press-event", self._on_key)
            self.connect("destroy", self._on_destroy)
            if self._gsettings is not None:
                for key in c_gtk.THEME_KEYS:
                    self._gs_handlers.append(
                        self._gsettings.connect(f"changed::{key}", lambda *_a: self._sync_system_theme())
                    )

            if not no_agent:
                self._start_builtin_cli()
                GLib.idle_add(self._focus_cli)

            self._refresh_target_view()
            GLib.idle_add(self._refresh_models_async)
            self._poll_events()
            self._poll_id = GLib.timeout_add(250, self._poll_events)

        # ------------------------------------------------------------ HeaderBar
        def _build_header(self) -> None:
            hb = Gtk.HeaderBar(show_close_button=True)
            hb.get_style_context().add_class("gem-slim-header")
            hb.set_size_request(-1, 28)
            self.header = hb

            self._logo_size = 20
            self.logo_image = Gtk.Image()
            self._update_logo()

            self.logo_shuffle_btn = Gtk.Button()
            self.logo_shuffle_btn.set_relief(Gtk.ReliefStyle.NONE)
            self.logo_shuffle_btn.add(self.logo_image)
            self.logo_shuffle_btn.get_style_context().add_class("logo-shuffle-btn")
            self.logo_shuffle_btn.set_tooltip_text(
                "ABL∀TION · GEM - Click to flip layout (Built-In Model CLI Left <-> Right)"
            )
            self.logo_shuffle_btn.connect("clicked", lambda *_: self.toggle_layout(persist=True))
            hb.set_custom_title(self.logo_shuffle_btn)

            svg_icon = Path(__file__).resolve().parent / "icons" / f"{ABLATION_GEM_APP_ID}.svg"
            icons = []
            if svg_icon.is_file():
                for sz in (24, 32, 48, 64, 128):
                    try:
                        icons.append(c_gtk.GdkPixbuf.Pixbuf.new_from_file_at_scale(str(svg_icon), sz, sz, True))
                    except Exception:
                        pass
            if not icons:
                icons = [c_gtk.render_gem_logo_pixbuf(("blue", "black", "pink"), s) for s in (24, 32, 48, 64, 128)]
            Gtk.Window.set_default_icon_list(icons)
            self.set_icon_list(icons)
            self.set_icon_name(ABLATION_GEM_APP_ID)
            self.connect("notify::scale-factor", lambda *_: self._update_logo())
            self.set_titlebar(hb)

        def _logo_order(self) -> tuple[str, str, str]:
            return ("black", "blue", "pink") if self.layout_mode == "cli_left" else ("blue", "pink", "black")

        def _update_logo(self) -> None:
            self.logo_image.set_from_surface(
                c_gtk.render_gem_logo_surface(self._logo_order(), self._logo_size, max(1, self.get_scale_factor()))
            )

        # ----------------------------------------------------- Left: Built-In CLI
        def _cli_env(self) -> List[str]:
            env_map = dict(os.environ)
            env_map["ABLATION_GEM_SESSION"] = str(self.session.session_dir)
            env_map["GEM_SESSION"] = str(self.session.session_dir)
            env_map["ABLATION_TARGET"] = str(self.target_path)
            env_map["CAUSTIC_DISABLE_AGY_TAP"] = "1"
            gem_src = _find_gem_src()
            repo_root = Path(__file__).resolve().parents[2]
            py_parts = [str(repo_root)]
            if gem_src:
                py_parts.append(str(gem_src))
            if env_map.get("PYTHONPATH"):
                py_parts.append(env_map["PYTHONPATH"])
            env_map["PYTHONPATH"] = os.pathsep.join(py_parts)
            return [f"{k}={v}" for k, v in env_map.items()]

        def _builtin_agents(self) -> List[tuple[str, str, List[str]]]:
            shell = os.environ.get("SHELL") or "/bin/bash"
            local_argv = _build_builtin_cli_argv(
                target=self.target_path,
                session_dir=self.session.session_dir,
                mode="local-gem",
                model=model,
            )
            cascade_argv = _build_builtin_cli_argv(
                target=self.target_path,
                session_dir=self.session.session_dir,
                mode="gem-cascade",
                model=None,
            )
            return [
                ("local-model", "ABL∀TION Model", local_argv),
                ("gem-cascade", "GEM Cascade", cascade_argv),
                ("shell", "Shell", [shell]),
            ]

        def _build_left_cli(self) -> Gtk.Widget:
            pane = TerminalPane(
                env_provider=self._cli_env,
                agents_provider=self._builtin_agents,
                bridge_prompt="",
                cwd=str(self.cwd_path),
                mono_font=self._mono_font,
                prefs=dict(self.prefs.get("terminal") or {}),
                on_save_prefs=self._save_terminal_prefs,
                on_new_session=self._new_session,
                on_apply_layout=lambda k, p: self._apply_layout("cli_right" if k == "bp_left" else "cli_left", persist=p),
                on_reset_order=lambda: self._apply_layout("cli_left", persist=True),
                on_scale_delta=self._on_scale_delta,
                on_toggle_proprioception=lambda _on: None,
                on_merge_btw=None,  # Clean: zero Merge /btw toolbar clutter
                on_toggle_detach=None,
            )
            # Wire '+' button to open a fresh built-in local model tab rather than blank bash
            actions_box = pane.new_tab_btn.get_parent()
            if isinstance(actions_box, Gtk.Box):
                pane.new_tab_btn.set_no_show_all(True)
                pane.new_tab_btn.set_visible(False)
                ab_plus = Gtk.Button(label="+")
                ab_plus.set_relief(Gtk.ReliefStyle.NONE)
                ab_plus.get_style_context().add_class("term-tb-btn")
                ab_plus.set_tooltip_text("New ABL∀TION Built-In Model tab")
                ab_plus.connect(
                    "clicked",
                    lambda *_: self._open_named_cli_tab("local-model", "ABL∀TION Model"),
                )
                ab_plus.show()
                actions_box.pack_start(ab_plus, False, False, 0)
                actions_box.reorder_child(ab_plus, 0)

            pane.menu_btn.set_tooltip_text("ABL∀TION CLI & layout menu")
            pane.menu_btn.set_popup(self._build_cli_menu(pane))
            pane.set_size_request(360, -1)
            self.terminal_pane = pane
            return pane

        def _open_named_cli_tab(self, agent_key: str, title: str) -> None:
            tab = self.terminal_pane.new_tab(agent_key, title=title)
            if tab is not None:
                tab.title_label.set_max_width_chars(28)
                tab.title_label.set_width_chars(14)

        def _build_cli_menu(self, pane: TerminalPane) -> Gtk.Menu:
            menu = Gtk.Menu()

            new_item = Gtk.MenuItem(label="New Tab")
            sub = Gtk.Menu()
            for key, label, _argv in self._builtin_agents():
                mi = Gtk.MenuItem(label=label)
                mi.connect("activate", lambda _w, k=key, lbl=label: self._open_named_cli_tab(k, lbl))
                sub.append(mi)
            new_item.set_submenu(sub)
            menu.append(new_item)

            for lbl, cb in (
                ("Duplicate Tab", lambda: pane.duplicate_active_tab()),
                ("Rename Tab... (F2)", lambda: pane.rename_active_tab_dialog()),
                ("Find in Terminal (Ctrl+Shift+F)", lambda: pane.set_search_visible(True)),
                ("Reset & Clear Tab", lambda: pane.reset_active_terminal()),
                ("Terminal Settings... (Ctrl+,)", lambda: pane.open_preferences_dialog()),
            ):
                mi = Gtk.MenuItem(label=lbl)
                mi.connect("activate", lambda *_a, fn=cb: fn())
                menu.append(mi)

            menu.append(Gtk.SeparatorMenuItem())

            zoom_item = Gtk.MenuItem(label="Zoom")
            zsub = Gtk.Menu()
            for lbl, delta in (("Zoom In (Ctrl++)", 0.1), ("Zoom Out (Ctrl+-)", -0.1), ("Reset 100% (Ctrl+0)", None)):
                zi = Gtk.MenuItem(label=lbl)
                zi.connect("activate", lambda _w, d=delta: self._on_scale_delta(d))
                zsub.append(zi)
            zoom_item.set_submenu(zsub)
            menu.append(zoom_item)

            lay_item = Gtk.MenuItem(label="Layout")
            lsub = Gtk.Menu()
            for lbl, key in (
                ("Built-In CLI Left | RE Right", "cli_left"),
                ("RE Left | Built-In CLI Right", "cli_right"),
            ):
                li = Gtk.MenuItem(label=lbl)
                li.connect("activate", lambda _w, k=key: self._apply_layout(k, persist=True))
                lsub.append(li)
            lay_item.set_submenu(lsub)
            menu.append(lay_item)

            ns_item = Gtk.MenuItem(label="New ABL∀TION Session")
            ns_item.connect("activate", lambda *_: self._new_session())
            menu.append(ns_item)

            menu.append(Gtk.SeparatorMenuItem())
            q_item = Gtk.MenuItem(label="Quick RE Commands")
            qsub = Gtk.Menu()
            for lbl, cmd in (
                ("List Target Binaries", "files"),
                ("List Built-In Local Models", "models"),
                ("Switch to GEM Cascade", "model cascade"),
                ("Show Help", "help"),
            ):
                qi = Gtk.MenuItem(label=lbl)
                qi.connect("activate", lambda _w, c=cmd: self._send_to_cli(c))
                qsub.append(qi)
            q_item.set_submenu(qsub)
            menu.append(q_item)

            menu.show_all()
            return menu

        def _start_builtin_cli(self) -> None:
            if agent:
                tab = self.terminal_pane.new_tab("shell", command=str(agent), title=str(agent))
            else:
                init_key = "gem-cascade" if str(mode or "").strip().lower() == "gem-cascade" else "local-model"
                init_title = "GEM Cascade" if init_key == "gem-cascade" else "ABL∀TION Model"
                tab = self.terminal_pane.new_tab(init_key, title=init_title)
            if tab is not None:
                tab.title_label.set_max_width_chars(28)
                tab.title_label.set_width_chars(14)

        def _focus_cli(self) -> bool:
            if hasattr(self, "terminal_pane") and self.terminal_pane is not None:
                self.terminal_pane.focus_active()
            return False

        def _send_to_cli(self, cmd: str) -> None:
            if hasattr(self, "terminal_pane") and self.terminal_pane is not None:
                self.terminal_pane.run_in_active(cmd)
                self.terminal_pane.focus_active()

        # ---------------------------------------- Right: Simplified RE Panel
        def _build_right_re_panel(self) -> Gtk.Box:
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            box.get_style_context().add_class("panel-bp")
            box.set_border_width(6)

            self.re_stack = Gtk.Stack()
            self.re_stack.set_transition_type(Gtk.StackTransitionType.NONE)

            self.chain_badge = Gtk.Label(label="SHA-384: ready")
            self.chain_badge.get_style_context().add_class("quiet-footer")
            self.chain_badge.set_margin_end(6)

            self.re_tabs = FlatTabStrip(self.re_stack, accent="bp", trailing=(self.chain_badge,))

            page_analysis = self._build_analysis_tab()
            page_target = self._build_target_tab()
            page_models = self._build_models_tab()

            self.re_tabs.add_tab("analysis", "Analysis", page_analysis, accent="pink")
            self.re_tabs.add_tab("target", "Target", page_target, accent="blue")
            self.re_tabs.add_tab("models", "Models", page_models, accent="pink")

            box.pack_start(c_gtk.hscroll(self.re_tabs), False, False, 0)
            box.pack_start(self.re_stack, True, True, 0)
            return box

        # ---- Tab 1: Analysis (Burp/Baobab Master Table + 50/50 Inspector)
        def _build_analysis_tab(self) -> Gtk.Box:
            page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)

            chip_bar = Gtk.Box(spacing=4)
            self._chip_group: Optional[Gtk.RadioButton] = None

            def _chip(label: str, key: str, tip: str, *, pink: bool = False, alert: bool = False) -> Gtk.RadioButton:
                btn = Gtk.RadioButton.new_with_label_from_widget(self._chip_group, label)
                btn.set_mode(False)
                btn.set_can_focus(False)
                btn.set_tooltip_text(tip)
                sc = btn.get_style_context()
                sc.add_class("burp-desire-chip")
                if pink:
                    sc.add_class("burp-desire-chip-pink")
                if alert:
                    sc.add_class("burp-desire-chip-alert")
                if self._chip_group is None:
                    self._chip_group = btn
                    btn.set_active(True)
                btn.connect("toggled", lambda b, k=key: b.get_active() and self._set_chip(k))
                chip_bar.pack_start(btn, False, False, 0)
                return btn

            self.chip_all = _chip("All (0)", "all", "All reverse-engineering trace events in this session")
            self.chip_sinks = _chip("Sinks & CFG", "sinks", "Sink argument classification, archive co-ref, and CFG min-cut runs", pink=True)
            self.chip_cascade = _chip("Cascade", "cascade", "Cross-family Scout + Witness -> Smart escalation runs", pink=True)
            self.chip_fw = _chip("Firewall", "firewall", "Dominator CLR firewall interceptions", alert=True)
            self.chip_fw.set_no_show_all(True)
            self.chip_fw.set_visible(False)

            self.search_entry = Gtk.SearchEntry(placeholder_text="Filter traces...")
            self.search_entry.set_width_chars(16)
            self.search_entry.connect("search-changed", lambda e: self._on_search_changed(e.get_text()))
            chip_bar.pack_end(self.search_entry, False, False, 2)

            self.follow_btn = Gtk.ToggleButton(label="Follow")
            self.follow_btn.set_active(True)
            self.follow_btn.set_can_focus(False)
            self.follow_btn.get_style_context().add_class("burp-mini-btn")
            self.follow_btn.connect("toggled", lambda b: setattr(self, "_follow_live", bool(b.get_active())))
            chip_bar.pack_end(self.follow_btn, False, False, 0)

            page.pack_start(c_gtk.hscroll(chip_bar), False, False, 0)

            self.analysis_vpaned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL, wide_handle=True)
            page.pack_start(self.analysis_vpaned, True, True, 0)

            # Store: 0:seq, 1:task, 2:model, 3:tool, 4:firewall, 5:verdict,
            #        6:pill_pct, 7:pill_accent, 8:pill_label, 9:time, 10:category, 11:search_blob, 12:fg_hex
            self.trace_store = Gtk.ListStore(
                int, str, str, str, str, str, float, str, str, str, str, str, str
            )
            self.trace_filter = self.trace_store.filter_new()
            self.trace_filter.set_visible_func(self._trace_visible_func)

            self.trace_tree = Gtk.TreeView(model=self.trace_filter)
            self.trace_tree.get_style_context().add_class("baobab-tree")
            self.trace_tree.get_style_context().add_class("pink-tree")
            self.trace_tree.set_fixed_height_mode(True)
            self.trace_tree.set_grid_lines(Gtk.TreeViewGridLines.NONE)

            sort_specs: List[tuple[Gtk.TreeViewColumn, int, str]] = []

            def _add_text_col(title: str, idx: int, width: int, *, expand: bool = False, kind: str = "text", xalign: float = 0.0, fg_idx: int = -1) -> None:
                rend = Gtk.CellRendererText()
                rend.set_property("ellipsize", Pango.EllipsizeMode.END)
                rend.set_property("ypad", 5)
                rend.set_property("xalign", xalign)
                col = Gtk.TreeViewColumn(title, rend, text=idx)
                col.set_alignment(xalign)
                if fg_idx >= 0:
                    col.add_attribute(rend, "foreground", fg_idx)
                col.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
                col.set_fixed_width(width)
                col.set_expand(expand)
                col.set_resizable(True)
                self.trace_tree.append_column(col)
                sort_specs.append((col, idx, kind))

            _add_text_col("#", 0, 44, kind="int", xalign=1.0)
            _add_text_col("Target / Task", 1, 170, expand=True)
            _add_text_col("Model", 2, 145)
            _add_text_col("Tool", 3, 140)
            _add_text_col("Firewall", 4, 88, fg_idx=12)
            _add_text_col("Verdict", 5, 118)

            pill_rend = BaobabPillRenderer()
            pill_col = Gtk.TreeViewColumn("Sharpness", pill_rend, percent=6, accent=7, label=8)
            pill_col.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
            pill_col.set_fixed_width(104)
            pill_col.set_resizable(True)
            self.trace_tree.append_column(pill_col)
            sort_specs.append((pill_col, 6, "float"))

            _add_text_col("Time", 9, 64, xalign=1.0)

            self.trace_sorter = BurpColumnSorter(
                self.trace_tree,
                sort_specs,
                base_model_provider=lambda: self.trace_filter,
            )
            self.trace_tree.get_selection().connect("changed", self._on_trace_selected)

            top_sc = Gtk.ScrolledWindow()
            top_sc.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            top_sc.set_min_content_height(180)
            top_sc.add(self.trace_tree)
            self.analysis_vpaned.pack1(top_sc, True, True)

            # Bottom 50/50 Burp Split: Diagnostic Summary Left | Record & JSON Right
            bottom_hpaned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL, wide_handle=True)
            self.summary_inspector = AccordionInspector(side="pink", view_mode="summary")

            right_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            self.detail_stack = Gtk.Stack()
            self.detail_stack.set_transition_type(Gtk.StackTransitionType.NONE)
            self.detail_tabs = FlatTabStrip(self.detail_stack, accent="blue")

            self.record_inspector = AccordionInspector(side="blue", view_mode="record")
            self.json_view = Gtk.TextView()
            self.json_view.set_editable(False)
            self.json_view.set_monospace(True)
            self.json_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
            json_sc = Gtk.ScrolledWindow()
            json_sc.add(self.json_view)

            self.detail_tabs.add_tab("record", "Record (SHA-384)", self.record_inspector)
            self.detail_tabs.add_tab("json", "Raw JSON", json_sc)
            right_box.pack_start(c_gtk.hscroll(self.detail_tabs), False, False, 0)
            right_box.pack_start(self.detail_stack, True, True, 0)

            bottom_hpaned.pack1(self.summary_inspector, True, True)
            bottom_hpaned.pack2(right_box, True, True)
            self.analysis_vpaned.pack2(bottom_hpaned, True, True)
            self.analysis_vpaned.set_position(410)
            bottom_hpaned.set_position(360)
            return page

        # ---- Tab 2: Target (Deterministic Static Binary Inspector)
        def _build_target_tab(self) -> Gtk.Box:
            page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            page.set_margin_top(4)

            bar = Gtk.Box(spacing=6)
            self.target_lbl = Gtk.Label(label=f"Target: {self.target_path}", xalign=0)
            self.target_lbl.set_ellipsize(Pango.EllipsizeMode.START)
            bar.pack_start(self.target_lbl, True, True, 0)

            btn_open = Gtk.Button(label="Open...")
            btn_open.get_style_context().add_class("burp-mini-btn")
            btn_open.connect("clicked", lambda *_: self._choose_target_dialog())

            btn_analyze = Gtk.Button(label="Analyze Selected")
            btn_analyze.get_style_context().add_class("burp-auto-pill")
            btn_analyze.set_tooltip_text("Run deterministic slice + built-in local model on selected binary")
            btn_analyze.connect("clicked", lambda *_: self._trigger_selected_target(cascade=False))

            btn_cascade = Gtk.Button(label="GEM Cascade")
            btn_cascade.get_style_context().add_class("burp-mini-btn")
            btn_cascade.set_tooltip_text("Run 3-model GEM Cross-Family Cascade on selected binary")
            btn_cascade.connect("clicked", lambda *_: self._trigger_selected_target(cascade=True))

            bar.pack_end(btn_cascade, False, False, 0)
            bar.pack_end(btn_analyze, False, False, 0)
            bar.pack_end(btn_open, False, False, 0)
            page.pack_start(bar, False, False, 0)

            vpaned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL, wide_handle=True)
            page.pack_start(vpaned, True, True, 0)

            # 0:name, 1:kind, 2:size_str, 3:full_path
            self.target_store = Gtk.ListStore(str, str, str, str)
            self.target_tree = Gtk.TreeView(model=self.target_store)
            self.target_tree.get_style_context().add_class("baobab-tree")
            self.target_tree.get_style_context().add_class("blue-tree")
            self.target_tree.set_fixed_height_mode(True)
            for idx, (lbl, width, expand, xalign) in enumerate((
                ("Binary / Object", 220, True, 0.0),
                ("Format", 130, False, 0.0),
                ("Size", 90, False, 1.0),
            )):
                r = Gtk.CellRendererText()
                r.set_property("ellipsize", Pango.EllipsizeMode.END)
                r.set_property("ypad", 5)
                r.set_property("xalign", xalign)
                c = Gtk.TreeViewColumn(lbl, r, text=idx)
                c.set_alignment(xalign)
                c.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
                c.set_fixed_width(width)
                c.set_expand(expand)
                c.set_resizable(True)
                self.target_tree.append_column(c)
            self.target_tree.get_selection().connect("changed", self._on_target_row_selected)
            self.target_tree.connect("row-activated", lambda *_: self._trigger_selected_target(cascade=False))

            tsc = Gtk.ScrolledWindow()
            tsc.set_min_content_height(180)
            tsc.add(self.target_tree)
            vpaned.pack1(tsc, True, True)

            slice_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            self.slice_hdr = Gtk.Label(label="Deterministic Static Slice (0 tokens)", xalign=0)
            self.slice_hdr.get_style_context().add_class("ubuntu-pref-sub")
            self.slice_view = Gtk.TextView()
            self.slice_view.set_editable(False)
            self.slice_view.set_monospace(True)
            self.slice_view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
            ssc = Gtk.ScrolledWindow()
            ssc.add(self.slice_view)
            slice_box.pack_start(self.slice_hdr, False, False, 0)
            slice_box.pack_start(ssc, True, True, 0)
            vpaned.pack2(slice_box, True, True)
            vpaned.set_position(260)
            return page

        # ---- Tab 3: Models (Built-In Local Models & F16 LoRA Expert Switcher)
        def _build_models_tab(self) -> Gtk.Box:
            page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            page.set_margin_top(4)

            top = Gtk.Box(spacing=6)
            self.models_status_lbl = Gtk.Label(label="Discovering built-in local models...", xalign=0)
            self.models_status_lbl.get_style_context().add_class("ubuntu-pref-sub")
            top.pack_start(self.models_status_lbl, True, True, 0)

            btn_cascade = Gtk.Button(label="Switch CLI to GEM Cascade")
            btn_cascade.get_style_context().add_class("burp-auto-pill")
            btn_cascade.connect("clicked", lambda *_: self._send_to_cli("model cascade"))

            btn_refresh = Gtk.Button(label="Refresh")
            btn_refresh.get_style_context().add_class("burp-mini-btn")
            btn_refresh.connect("clicked", lambda *_: self._refresh_models_async())

            top.pack_end(btn_refresh, False, False, 0)
            top.pack_end(btn_cascade, False, False, 0)
            page.pack_start(top, False, False, 0)

            sc = Gtk.ScrolledWindow()
            sc.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
            self.models_list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            self.models_list_box.set_border_width(2)
            sc.add(self.models_list_box)
            page.pack_start(sc, True, True, 0)
            return page

        def _refresh_models_async(self) -> bool:
            def _worker() -> None:
                roster = discover_local_model_roster()
                adapters = discover_builtin_lora_adapters()
                GLib.idle_add(self._render_models_list, roster, adapters)

            threading.Thread(target=_worker, daemon=True).start()
            return False

        def _render_models_list(self, roster: Dict[str, Any], adapters: List[Dict[str, Any]]) -> bool:
            self._roster_cache = roster
            for ch in list(self.models_list_box.get_children()):
                self.models_list_box.remove(ch)

            self.models_status_lbl.set_text(
                f"{len(adapters)} F16 LoRA expert(s) · {roster['prebuilt_fast_count']} Fast Scouts · "
                f"{roster['smart_heavy_count']} Smart Local Models ($0.00 offline)"
            )

            def _add_section(title: str) -> None:
                lbl = Gtk.Label(label=title, xalign=0)
                lbl.get_style_context().add_class("ubuntu-pref-heading")
                lbl.set_margin_top(4)
                self.models_list_box.pack_start(lbl, False, False, 0)

            def _add_card(mid: str, subtitle: str, badge_txt: str, badge_cls: str) -> None:
                card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
                card.get_style_context().add_class("ubuntu-app-card")

                badge = Gtk.Label(label=badge_txt)
                badge.get_style_context().add_class("ubuntu-app-badge")
                badge.get_style_context().add_class(badge_cls)
                card.pack_start(badge, False, False, 0)

                info = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
                t_lbl = Gtk.Label(label=mid, xalign=0)
                t_lbl.set_ellipsize(Pango.EllipsizeMode.END)
                s_lbl = Gtk.Label(label=subtitle, xalign=0)
                s_lbl.get_style_context().add_class("ubuntu-pref-sub")
                s_lbl.set_ellipsize(Pango.EllipsizeMode.END)
                info.pack_start(t_lbl, False, False, 0)
                info.pack_start(s_lbl, False, False, 0)
                card.pack_start(info, True, True, 0)

                use_btn = Gtk.Button(label="Use in CLI")
                use_btn.get_style_context().add_class("burp-mini-btn")
                use_btn.connect("clicked", lambda *_a, m=mid: self._send_to_cli(f"model {m}"))
                card.pack_end(use_btn, False, False, 0)

                self.models_list_box.pack_start(card, False, False, 0)

            if adapters:
                _add_section("Built-In ABL∀TION F16 LoRA Expert")
                for a in adapters:
                    acc = a.get("heldout_accuracy")
                    p4 = a.get("heldout_mean_phi4")
                    acc_s = f"held-out {acc * 100:.1f}%" if isinstance(acc, (int, float)) else "F16 GGUF verified"
                    p4_s = f" · Phi4={p4:.3f}" if isinstance(p4, (int, float)) else ""
                    _add_card(
                        str(a["adapter_id"]),
                        f"Base: {a['base_model']} · r={a['rank']} alpha={a['alpha']} · {acc_s}{p4_s}",
                        "AB",
                        "ubuntu-badge-pink",
                    )

            _add_section("Fast Local Scouts")
            for m in (roster.get("prebuilt_fast") or [])[:12]:
                mon, bcls = c_gtk._model_badge_info(m["model_id"], m["family"], m["backend"])
                _add_card(
                    m["model_id"],
                    f"{m['family']} · {m['backend']} · {m.get('quantization') or 'fp16'} · logprobs={m['supports_logprobs']}",
                    mon,
                    bcls,
                )

            _add_section("Smart Local Models (Escalation)")
            for m in (roster.get("smart_heavy") or [])[:10]:
                mon, bcls = c_gtk._model_badge_info(m["model_id"], m["family"], m["backend"])
                _add_card(
                    m["model_id"],
                    f"{m['family']} · {m['backend']} · {m.get('quantization') or 'gguf'} · logprobs={m['supports_logprobs']}",
                    mon,
                    bcls,
                )

            self.models_list_box.show_all()
            return False

        # ----------------------------------------------------- Target Inspection
        def _refresh_target_view(self) -> None:
            self.target_lbl.set_text(f"Target: {self.target_path}")
            self.target_store.clear()
            self._target_entries = _scan_target_entries(self.target_path)
            for row in self._target_entries:
                self.target_store.append([
                    row["name"],
                    row["kind"],
                    format_bytes_human(row["size_bytes"]),
                    row["path"],
                ])
            if self._target_entries:
                self.target_tree.get_selection().select_path(Gtk.TreePath.new_first())
            else:
                self.slice_view.get_buffer().set_text(
                    "No binary files (.o, .a, ELF, PE) found in target directory.\nClick Open... to select a binary or folder."
                )

        def _on_target_row_selected(self, sel: Gtk.TreeSelection) -> None:
            model_obj, it = sel.get_selected()
            if it is None:
                self._selected_target_file = None
                return
            fpath = Path(str(model_obj[it][3]))
            self._selected_target_file = fpath
            self.slice_hdr.set_text(f"Deterministic Static Slice: {fpath.name}")
            try:
                sl, rec_tool = extract_standalone_binary_slice(fpath)
                txt = json.dumps({"recommended_tool": rec_tool, "slice": sl}, indent=2)
            except Exception as exc:
                txt = f"Unable to slice {fpath.name}: {exc}"
            self.slice_view.get_buffer().set_text(txt)

        def _trigger_selected_target(self, *, cascade: bool) -> None:
            fpath = self._selected_target_file
            if fpath is None and self._target_entries:
                fpath = Path(self._target_entries[0]["path"])
            if fpath is None:
                return
            verb = "cascade" if cascade else "analyze"
            self.re_tabs.set_active("analysis")
            self._send_to_cli(f"{verb} {shlex.quote(str(fpath))}")

        def _choose_target_dialog(self) -> None:
            dlg = Gtk.FileChooserDialog(
                title="Select Binary or Target Directory",
                parent=self,
                action=Gtk.FileChooserAction.OPEN,
            )
            dlg.add_buttons("_Cancel", Gtk.ResponseType.CANCEL, "_Open", Gtk.ResponseType.OK)
            dlg.set_current_folder(str(self.cwd_path))
            resp = dlg.run()
            chosen = dlg.get_filename()
            dlg.destroy()
            if resp == Gtk.ResponseType.OK and chosen:
                self.target_path = Path(chosen).expanduser().resolve()
                self.cwd_path = self.target_path if self.target_path.is_dir() else self.target_path.parent
                self.set_title(f"ABL∀TION · GEM · {self.target_path.name or self.target_path}")
                self._refresh_target_view()
                self._send_to_cli(f"target {shlex.quote(str(self.target_path))}")

        # ---------------------------------------------- Live Session Polling
        def _set_chip(self, key: str) -> None:
            self._active_chip = key
            self.trace_filter.refilter()

        def _on_search_changed(self, text: str) -> None:
            self._search_text = str(text or "").strip().lower()
            self.trace_filter.refilter()

        def _trace_visible_func(self, model_obj: Gtk.TreeModel, it: Gtk.TreeIter, _data: Any) -> bool:
            cat = str(model_obj[it][10] or "")
            if self._active_chip != "all" and cat != self._active_chip:
                return False
            if self._search_text:
                blob = str(model_obj[it][11] or "")
                if self._search_text not in blob:
                    return False
            return True

        def _poll_events(self) -> bool:
            ev_path = self.session.events_path
            if not ev_path.is_file():
                return True
            try:
                size = ev_path.stat().st_size
            except OSError:
                return True
            if size <= self._events_offset:
                return True

            added = 0
            try:
                with ev_path.open("r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(self._events_offset)
                    for ln in fh:
                        ln = ln.strip()
                        if not ln:
                            continue
                        try:
                            ev = json.loads(ln)
                        except ValueError:
                            continue
                        if not isinstance(ev, dict):
                            continue
                        seq = int(ev.get("seq") or 0)
                        if seq in self._seen_seqs:
                            continue
                        self._seen_seqs.add(seq)
                        self._events_by_seq[seq] = ev
                        self._append_trace_row(ev)
                        added += 1
                    self._events_offset = fh.tell()
            except OSError:
                return True

            if added > 0:
                self._update_counts_and_follow()
            return True

        def _append_trace_row(self, ev: Dict[str, Any]) -> None:
            seq = int(ev.get("seq") or 0)
            task = str(ev.get("item_id") or ev.get("phase") or "-")
            model_s = str(ev.get("model") or "-")
            tool_s = str(ev.get("tool_emitted") or ev.get("tool") or "-")
            fw_allowed = ev.get("firewall_allowed")
            fw_raw = str(ev.get("firewall_action") or ev.get("action") or "")
            if fw_allowed is False or "FIREWALL_BLOCKED" in fw_raw.upper():
                fw_s = "BLOCKED"
                fg_hex = "#ff7b72"
            elif fw_allowed is True or "ALLOWED" in fw_raw.upper():
                fw_s = "CLR OK"
                fg_hex = "#3fb950"
            else:
                fw_s = fw_raw[:12] or "-"
                fg_hex = "#94a3b8"

            verdict = str(ev.get("pred") or ev.get("answer") or ev.get("action") or "-")
            if ev.get("correct") is True:
                verdict = f"{verdict} (OK)"
            elif ev.get("correct") is False:
                verdict = f"{verdict} (MISS)"

            pct, accent, when = c_gtk._event_pill_metrics(ev, "pink")
            phi4 = ev.get("phi4")
            a_tau = ev.get("a_tau")
            if isinstance(phi4, (int, float)) and a_tau is not None:
                pill_lbl = f"A={a_tau} · {float(phi4) * 100:.0f}%"
            else:
                pill_lbl = ""

            cat = _classify_event_category(ev)
            blob = f"{seq} {task} {model_s} {tool_s} {fw_s} {verdict} {ev.get('message', '')}".lower()

            self.trace_store.append([
                seq, task, model_s, tool_s, fw_s, verdict,
                float(pct), accent, pill_lbl, when, cat, blob, fg_hex,
            ])
            while len(self.trace_store) > MAX_TRACE_ROWS:
                first_it = self.trace_store.get_iter_first()
                if first_it is None:
                    break
                self.trace_store.remove(first_it)

        def _update_counts_and_follow(self) -> None:
            total = len(self.trace_store)
            sinks_n = 0
            casc_n = 0
            fw_n = 0
            for row in self.trace_store:
                cat = row[10]
                if cat == "sinks":
                    sinks_n += 1
                elif cat == "cascade":
                    casc_n += 1
                elif cat == "firewall":
                    fw_n += 1
            self.chip_all.set_label(f"All ({total})")
            self.chip_sinks.set_label(f"Sinks & CFG ({sinks_n})" if sinks_n else "Sinks & CFG")
            self.chip_cascade.set_label(f"Cascade ({casc_n})" if casc_n else "Cascade")
            self.chip_fw.set_label(f"Firewall ({fw_n})")
            self.chip_fw.set_visible(fw_n > 0)

            self.chain_badge.set_text(f"SHA-384: {total} events")
            if self._follow_live:
                model_obj = self.trace_tree.get_model()
                if model_obj is not None and len(model_obj) > 0:
                    last_path = Gtk.TreePath.new_from_indices([len(model_obj) - 1])
                    self.trace_tree.scroll_to_cell(last_path, None, False, 0.0, 0.0)
                    if self.trace_tree.get_selection().count_selected_rows() == 0:
                        self.trace_tree.get_selection().select_path(last_path)

        def _on_trace_selected(self, sel: Gtk.TreeSelection) -> None:
            model_obj, it = sel.get_selected()
            if it is None:
                return
            seq = int(model_obj[it][0])
            ev = self._events_by_seq.get(seq)
            if ev is None:
                return
            self.summary_inspector.set_event(ev)
            self.record_inspector.set_event(ev)
            self.json_view.get_buffer().set_text(json.dumps(ev, indent=2, sort_keys=True))

        # ----------------------------------------------------- Layout & Prefs
        def _apply_layout(self, mode_key: str, *, persist: bool = False) -> None:
            self.layout_mode = "cli_right" if mode_key == "cli_right" else "cli_left"
            for child in (self.main_paned.get_child1(), self.main_paned.get_child2()):
                if child is not None:
                    self.main_paned.remove(child)
            if no_agent:
                self.main_paned.pack1(self.re_panel, True, True)
            elif self.layout_mode == "cli_left":
                self.main_paned.pack1(self.cli_pane, False, False)
                self.main_paned.pack2(self.re_panel, True, True)
                self.main_paned.set_position(520)
            else:
                self.main_paned.pack1(self.re_panel, True, True)
                self.main_paned.pack2(self.cli_pane, False, False)
                self.main_paned.set_position(900)
            self._update_logo()
            if persist:
                self.prefs["layout"] = self.layout_mode
                _save_local_prefs(self.prefs)

        def toggle_layout(self, *, persist: bool = True) -> None:
            nxt = "cli_right" if self.layout_mode == "cli_left" else "cli_left"
            self._apply_layout(nxt, persist=persist)

        def _save_terminal_prefs(self, tprefs: Dict[str, Any]) -> None:
            self.prefs["terminal"] = dict(tprefs)
            _save_local_prefs(self.prefs)

        def _new_session(self) -> None:
            from caustic.events import CausticSession

            self.session = CausticSession()
            self._events_offset = 0
            self._seen_seqs.clear()
            self._events_by_seq.clear()
            self.trace_store.clear()
            self.summary_inspector.set_empty("New ABL∀TION · GEM SHA-384 session ready.")
            self.record_inspector.set_empty("New ABL∀TION · GEM SHA-384 session ready.")
            self.chain_badge.set_text("SHA-384: 0 events")

        def _on_scale_delta(self, delta: Optional[float]) -> None:
            if delta is None:
                self._font_scale = 1.0
            else:
                self._font_scale = max(0.75, min(1.80, round(self._font_scale + float(delta), 2)))
            self.prefs["font_scale"] = self._font_scale
            _save_local_prefs(self.prefs)
            self._apply_font_scale()

        def _apply_font_scale(self) -> None:
            pt = round(self._base_pt * self._font_scale, 2)
            css = f".caustic-root {{ font-size: {pt}pt; }}\n"
            try:
                self._scale_provider.load_from_data(css.encode("utf-8"))
            except Exception:
                pass
            if hasattr(self, "terminal_pane") and self.terminal_pane is not None:
                self.terminal_pane.set_font_scale(self._font_scale)

        def _sync_system_theme(self) -> None:
            self._mono_font, self._base_pt = c_gtk.configure_native_fonts(self._gsettings)
            self._apply_font_scale()

        def _on_key(self, _w: Gtk.Widget, ev: Gdk.EventKey) -> bool:
            mods = ev.state & Gtk.accelerator_get_default_mod_mask()
            if mods == Gdk.ModifierType.CONTROL_MASK:
                if ev.keyval in (Gdk.KEY_plus, Gdk.KEY_equal, Gdk.KEY_KP_Add):
                    self._on_scale_delta(0.1)
                    return True
                if ev.keyval in (Gdk.KEY_minus, Gdk.KEY_KP_Subtract):
                    self._on_scale_delta(-0.1)
                    return True
                if ev.keyval in (Gdk.KEY_0, Gdk.KEY_KP_0):
                    self._on_scale_delta(None)
                    return True
            return False

        def _on_destroy(self, *_args: Any) -> None:
            if self._poll_id:
                try:
                    GLib.source_remove(self._poll_id)
                except Exception:
                    pass
                self._poll_id = 0
            if self._gsettings is not None:
                for hid in self._gs_handlers:
                    try:
                        self._gsettings.disconnect(hid)
                    except Exception:
                        pass
                self._gs_handlers.clear()
            if hasattr(self, "terminal_pane") and self.terminal_pane is not None:
                self.terminal_pane.stop_all()

    class AblationGemApplication(Gtk.Application):
        def __init__(self) -> None:
            super().__init__(
                application_id=ABLATION_GEM_APP_ID,
                flags=Gio.ApplicationFlags.NON_UNIQUE,
            )
            self.window: Optional[AblationGemWindow] = None

        def do_activate(self) -> None:
            if self.window is None:
                self.window = AblationGemWindow(application=self)
                self.window.show_all()
            self.window.present()

        def do_shutdown(self) -> None:
            if self.window is not None:
                self.window.destroy()
                self.window = None
            Gtk.Application.do_shutdown(self)

    GLib.set_prgname(ABLATION_GEM_APP_ID)
    GLib.set_application_name("ABL∀TION · GEM")
    app = AblationGemApplication()
    return int(app.run([]))
