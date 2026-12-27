import hashlib
import os
from pathlib import Path
import shutil
import sys


AGENT_NAMES = ("kimi", "claude", "codex")

PARTITION_TARGETS = ("handoff", "agy", "codex", "claude", "openai", "gemini", "bedrock")

AGENT_MODE_PRESETS = {
    "zoe-auto": "Zoe Offline ($0.00 Default)",
    "gem-cascade": "ABLATION + GEM Cascade (gemma4 + granite4 -> Qwen4, $0.00)",
    "local-gem:gemma4:e4b": "Local Model: gemma4:e4b (Google Fast, $0.00)",
    "local-gem:granite4:3b": "Local Model: granite4:3b (IBM Fast, $0.00)",
    "local-gem:Qwen/Qwen4-35B-A3B": "Local Model: Qwen4-35B-A3B (Alibaba MoE :8088, $0.00)",
    "local-gem:phi4:14b": "Local Model: phi4:14b (Microsoft 14B, $0.00)",
    "zoe-partition:handoff": "Zoe Partition -> Handoff ($0.00 Slice)",
    "zoe-partition:agy": "Zoe Partition -> Antigravity",
    "zoe-partition:codex": "Zoe Partition -> Codex",
    "zoe-partition:claude": "Zoe Partition -> Claude",
    "zoe-partition:openai": "Zoe Partition -> OpenAI",
    "zoe-partition:gemini": "Zoe Partition -> Gemini",
    "zoe-partition:bedrock": "Zoe Partition -> Bedrock",
}


def local_gem_command(model_id=None, cascade=False):
    if cascade:
        return [
            sys.executable,
            "-m",
            "ablation.cli",
            "zoe",
            "--mode",
            "gem-cascade",
            "--repl",
        ]
    cmd = [
        sys.executable,
        "-m",
        "ablation.cli",
        "zoe",
        "--mode",
        "local-gem",
    ]
    if model_id:
        cmd.extend(["--model", str(model_id)])
    cmd.append("--repl")
    return cmd


def zoe_partition_command(escalate_to="handoff"):
    target = str(escalate_to or "handoff").strip().lower()
    if target not in PARTITION_TARGETS:
        target = "handoff"
    return [
        sys.executable,
        "-m",
        "ablation.cli",
        "zoe",
        "--mode",
        "zoe-partition",
        "--escalate-to",
        target,
        "--repl",
    ]


def command_for_agent_preset(preset_key):
    key = str(preset_key or "zoe-auto").strip()
    if key == "gem-cascade":
        return local_gem_command(cascade=True)
    if key.startswith("local-gem:"):
        _, model_id = key.split(":", 1)
        return local_gem_command(model_id=model_id, cascade=False)
    if key.startswith("zoe-partition:"):
        _, target = key.split(":", 1)
        return zoe_partition_command(target)
    return zoe_offline_command()


def preset_key_for_command(command):
    if not command:
        return "zoe-auto"
    args = [str(x) for x in command]
    if "--mode" in args:
        idx = args.index("--mode")
        if idx + 1 < len(args):
            mode_val = args[idx + 1]
            if mode_val == "gem-cascade":
                return "gem-cascade"
            if mode_val == "local-gem":
                if "--model" in args:
                    m_idx = args.index("--model")
                    if m_idx + 1 < len(args):
                        cand = f"local-gem:{args[m_idx + 1].strip()}"
                        if cand in AGENT_MODE_PRESETS:
                            return cand
                return "local-gem:gemma4:e4b"
            if mode_val == "zoe-partition":
                target = "handoff"
                if "--escalate-to" in args:
                    t_idx = args.index("--escalate-to")
                    if t_idx + 1 < len(args):
                        cand = args[t_idx + 1].strip().lower()
                        if cand == "antigravity":
                            cand = "agy"
                        if cand in PARTITION_TARGETS:
                            target = cand
                return f"zoe-partition:{target}"
    return "zoe-auto"


def prepare_agent_path():
    candidates = [Path.home() / ".local" / "bin"]
    if sys.platform == "darwin":
        candidates.append(Path("/opt/homebrew/bin"))
    if os.name != "nt":
        candidates.append(Path("/usr/local/bin"))
    entries = [entry for entry in os.environ.get("PATH", "").split(os.pathsep) if entry]
    if not entries and os.name != "nt":
        entries = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
    for candidate in candidates:
        if candidate.is_dir() and str(candidate) not in entries:
            entries.append(str(candidate))
    os.environ["PATH"] = os.pathsep.join(entries)


def user_shell_command():
    """Return the user's own interactive CLI shell so they can run any AI agent they choose."""
    if os.name == "nt":
        return [os.environ.get("COMSPEC") or "cmd.exe"]
    shell = str(os.environ.get("SHELL") or "").strip()
    if shell and os.path.isfile(shell):
        return [shell]
    return ["/bin/bash"]


def zoe_offline_command():
    return [sys.executable, "-m", "ablation.cli", "zoe", "--repl"]


def zoe_frontier_command(mode="zoe-auto"):
    if mode == "zoe-auto":
        return zoe_offline_command()
    return [sys.executable, "-m", "ablation.cli", "zoe", "--mode", str(mode), "--repl"]


def default_agent():
    prepare_agent_path()
    return next((name for name in AGENT_NAMES if shutil.which(name)), "")


def resolve_launch_agent(no_agent=False, agent=None, agent_command=None, zoe_offline=False, detector=None):
    """Resolve the right-side working AI agent. Zoe Offline / 0-Cloud-Token is the default."""
    if no_agent:
        return None, None
    if zoe_offline:
        return None, zoe_offline_command()
    if agent_command:
        return None, agent_command
    if agent:
        return agent, None
    # Zoe Offline is the default right-side working AI agent in Ablation GEM Lab.
    return None, zoe_offline_command()


def default_workspace():
    source = Path(__file__).resolve().parent.parent
    if (source / "pyproject.toml").is_file() and (source / "gem" / "__init__.py").is_file():
        return source
    workspace = Path.home() / "gem-lab"
    workspace.mkdir(parents=True, exist_ok=True)
    return workspace


def user_data_root():
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "Ablation" / "GEM"


def session_for_target(target):
    target = Path(target).expanduser().resolve()
    session = user_data_root() / "sessions" / hashlib.sha256(os.fsencode(str(target))).hexdigest()[:16]
    if session == target or target in session.parents:
        raise ValueError(
            "The selected folder contains GEM's session data. Choose a subfolder, or use "
            "gem lab with --session outside the target directory.",
        )
    return session


def show_launch_error(message):
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        try:
            messagebox.showerror("Ablation could not start", message, parent=root)
        finally:
            root.destroy()
    except Exception:
        print(f"Ablation could not start: {message}", file=sys.stderr)
