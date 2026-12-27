"""Ephemeral Intel VT-x / QEMU real-mode live boot and virtual-console smoke harness.

Boots authentic 1982 Concurrent CP/M-86 1.0 .IMD floppy images strictly inside
ephemeral /tmp volatile-RAM sandboxes (-snapshot, -no-reboot, -nic none),
verifying 16-bit Real Mode (CR0 PE=0, PG=0), capturing VGA 0xB8000 text frames
and PPM screendumps via QMP, verifying pre/post host /boot SHA-256 invariance,
and leaving source .IMD archives 100% untouched.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time
from typing import Any, Mapping, Sequence

from .imd import assert_not_inside_git_repo, imd_to_raw_disk, read_imd

CCPM86_KVM_CONTRACT = "ablation-ccpm86-kvm-realmode/v1.0"

_FORBIDDEN_HOST_PREFIXES = (
    "/dev/nvme",
    "/dev/sd",
    "/dev/vd",
    "/dev/hd",
    "/dev/mapper",
    "/dev/dm-",
    "/dev/loop",
    "/boot",
)

_QKEY_MAP: dict[str, list[str]] = {
    " ": ["spc"],
    "\n": ["ret"],
    "\r": ["ret"],
    ":": ["shift", "semicolon"],
    ".": ["dot"],
    "-": ["minus"],
    "/": ["slash"],
    "*": ["shift", "8"],
}

_XP_LINE_RE = re.compile(r"^[0-9a-fA-F]+:\s+(.+)$")
_CR0_RE = re.compile(r"\bCR0=([0-9a-fA-F]{8})\b")
_CS_RE = re.compile(r"\bCS\s*=([0-9a-fA-F]{4})\b")
_EIP_RE = re.compile(r"\bEIP=([0-9a-fA-F]{8})\b")


def constitutional_metadata() -> dict[str, Any]:
    return {
        "advisory_only": True,
        "clinical_action_authorized": False,
        "cure_claim": False,
        "wet_lab_validation_required": True,
        "sentience_claimed": False,
        "zoe_clone_claimed": False,
        "l5_agi_qualified": False,
        "host_disk_access": "BLOCKED",
        "volatile_ram_only": True,
        "tokens_used": 0,
    }


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def snapshot_host_boot(boot_dir: Path = Path("/boot")) -> dict[str, Any]:
    """Read-only stat + SHA-256 fingerprint of host /boot to prove zero host disk mutations."""
    overall = hashlib.sha256()
    count = 0
    if boot_dir.is_dir():
        for p in sorted(boot_dir.glob("*")):
            try:
                st = p.lstat()
            except OSError:
                continue
            digest = "NONFILE"
            if p.is_file() and not p.is_symlink() and os.access(p, os.R_OK):
                h = hashlib.sha256()
                try:
                    with p.open("rb") as fh:
                        for chunk in iter(lambda: fh.read(65536), b""):
                            h.update(chunk)
                    digest = h.hexdigest()
                except OSError:
                    digest = "UNREADABLE"
            overall.update(f"{p}|{st.st_mode}|{st.st_size}|{st.st_mtime_ns}|{digest}\n".encode("utf-8"))
            count += 1
    return {"boot_dir": str(boot_dir), "entry_count": count, "snapshot_sha256": overall.hexdigest()}


def probe_kvm_host() -> dict[str, Any]:
    """Check local /dev/kvm unrestricted_guest and qemu-system-i386 readiness."""
    kvm = Path("/dev/kvm")
    kvm_rw = bool(kvm.exists() and os.access(kvm, os.R_OK | os.W_OK))
    ug_path = Path("/sys/module/kvm_intel/parameters/unrestricted_guest")
    ug = ug_path.read_text(encoding="utf-8", errors="ignore").strip().upper() in ("Y", "1", "TRUE") if ug_path.is_file() else False
    qemu = shutil.which("qemu-system-i386")
    return {
        "kvm_rw": kvm_rw,
        "unrestricted_guest": ug,
        "qemu_system_i386": qemu,
        "realmode_kvm_ready": bool(kvm_rw and ug and qemu),
    }


def validate_qemu_command(cmd: Sequence[str], ephemeral_dir: Path) -> None:
    """Enforce zero host-disk access, volatile -snapshot, -no-reboot, and -nic none."""
    if not cmd or Path(cmd[0]).name not in ("qemu-system-i386", "qemu-system-x86_64"):
        raise ValueError(f"Unsupported QEMU command: {cmd[:1]}")
    joined = " ".join(cmd)
    for bad in _FORBIDDEN_HOST_PREFIXES:
        if bad in joined:
            raise ValueError(f"Forbidden host path {bad!r} in QEMU command")
    for req in ("-snapshot", "-no-reboot"):
        if req not in cmd:
            raise ValueError(f"Missing mandatory safety flag {req}")
    if "-nic" not in cmd or "none" not in cmd:
        raise ValueError("Missing mandatory '-nic none' network isolation flag")
    eph = ephemeral_dir.resolve()
    for i, tok in enumerate(cmd):
        if tok in ("-fda", "-fdb") and i + 1 < len(cmd):
            p = Path(cmd[i + 1]).resolve()
            if not p.is_relative_to(eph):
                raise ValueError(f"Floppy path escapes ephemeral sandbox: {p}")


def decode_vga_text(hmp_xp_output: str, cols: int = 80, rows: int = 25) -> list[str]:
    """Decode QEMU HMP `xp /2000hx 0xb8000` memory dump into 25 clean 80-column text rows."""
    words: list[int] = []
    for line in hmp_xp_output.splitlines():
        m = _XP_LINE_RE.match(line.strip())
        if not m:
            continue
        for tok in m.group(1).split():
            if tok.lower().startswith("0x"):
                try:
                    words.append(int(tok, 16))
                except ValueError:
                    pass
    chars: list[str] = []
    total = cols * rows
    for w in words[:total]:
        ch = w & 0xFF
        if 32 <= ch <= 126:
            chars.append(chr(ch))
        elif ch == 0:
            chars.append(" ")
        else:
            try:
                dec = bytes([ch]).decode("cp437")
                chars.append(dec if dec.isprintable() else " ")
            except Exception:
                chars.append(" ")
    while len(chars) < total:
        chars.append(" ")
    return ["".join(chars[r * cols : (r + 1) * cols]).rstrip() for r in range(rows)]


def parse_cpu_mode(hmp_regs: str) -> dict[str, Any]:
    cr0_m = _CR0_RE.search(hmp_regs)
    cs_m = _CS_RE.search(hmp_regs)
    eip_m = _EIP_RE.search(hmp_regs)
    cr0 = int(cr0_m.group(1), 16) if cr0_m else None
    pe = bool(cr0 & 1) if cr0 is not None else None
    pg = bool((cr0 >> 31) & 1) if cr0 is not None else None
    return {
        "cr0_hex": f"0x{cr0:08x}" if cr0 is not None else None,
        "pe_protected_mode": pe,
        "pg_paging_enabled": pg,
        "real_mode_16bit_active": bool(pe is False and pg is False),
        "cs_hex": f"0x{cs_m.group(1)}" if cs_m else None,
        "eip_hex": f"0x{eip_m.group(1)}" if eip_m else None,
    }


class _QmpSession:
    def __init__(self, sock_path: Path, timeout_s: float = 5.0) -> None:
        self.sock_path = sock_path
        self.timeout_s = timeout_s
        self._sock: socket.socket | None = None
        self._buf = b""

    def connect(self, wait_s: float = 6.0) -> None:
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            if self.sock_path.exists():
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(self.timeout_s)
                try:
                    s.connect(str(self.sock_path))
                    self._sock = s
                    self._recv_msg()
                    self.execute("qmp_capabilities")
                    return
                except OSError:
                    s.close()
            time.sleep(0.05)
        raise TimeoutError(f"QMP socket failed to connect: {self.sock_path}")

    def _recv_msg(self) -> dict[str, Any]:
        assert self._sock is not None
        while b"\n" not in self._buf:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise EOFError("QMP closed")
            self._buf += chunk
        line, self._buf = self._buf.split(b"\n", 1)
        return json.loads(line.decode("utf-8", errors="replace"))

    def execute(self, cmd: str, arguments: Mapping[str, Any] | None = None) -> dict[str, Any]:
        assert self._sock is not None
        req: dict[str, Any] = {"execute": cmd}
        if arguments is not None:
            req["arguments"] = dict(arguments)
        self._sock.sendall((json.dumps(req) + "\n").encode("utf-8"))
        while True:
            msg = self._recv_msg()
            if "event" in msg:
                continue
            return msg

    def hmp(self, command_line: str) -> str:
        res = self.execute("human-monitor-command", {"command-line": command_line})
        return str(res.get("return", ""))

    def send_key(self, qkeys: list[str], hold_ms: int = 35) -> None:
        self.execute(
            "send-key",
            {
                "keys": [{"type": "qcode", "data": k} for k in qkeys],
                "hold-time": hold_ms,
            },
        )

    def send_text(self, text: str, *, inter_key_s: float = 0.08) -> None:
        for ch in text:
            if "a" <= ch <= "z":
                seq = [ch]
            elif "A" <= ch <= "Z":
                seq = ["shift", ch.lower()]
            elif "0" <= ch <= "9":
                seq = [ch]
            elif ch in _QKEY_MAP:
                seq = _QKEY_MAP[ch]
            else:
                raise ValueError(f"Unsupported QMP character: {ch!r}")
            self.send_key(seq)
            time.sleep(inter_key_s)

    def close(self) -> None:
        if self._sock is not None:
            try:
                self.execute("quit")
            except Exception:
                pass
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None


def run_ccpm86_boot_proof(
    disk_a_imd: str | Path,
    *,
    disk_b_imd: str | Path | None = None,
    boot_wait_s: float = 3.5,
    smoke_commands: Sequence[str] = (),
    vc_switch_keys: Sequence[list[str]] = (),
    capture_dir: str | Path | None = None,
    allow_tcg_fallback: bool = True,
) -> dict[str, Any]:
    """Boot Concurrent CP/M-86 1.0 in an ephemeral QEMU/KVM real-mode VM and collect SHA-384 proof."""
    host = probe_kvm_host()
    qemu = host["qemu_system_i386"]
    if not qemu:
        raise RuntimeError("qemu-system-i386 not found on PATH")
    use_kvm = bool(host["realmode_kvm_ready"])
    if not use_kvm and not allow_tcg_fallback:
        raise RuntimeError("Intel VT-x KVM is unavailable and TCG fallback disabled")

    boot_before = snapshot_host_boot()
    src_a_path = Path(disk_a_imd)
    src_a_before_sha = hashlib.sha256(src_a_path.read_bytes()).hexdigest()
    src_b_before_sha = hashlib.sha256(Path(disk_b_imd).read_bytes()).hexdigest() if disk_b_imd else None

    if capture_dir is not None:
        cap = Path(capture_dir)
        assert_not_inside_git_repo(cap)
        cap.mkdir(parents=True, exist_ok=True)
    else:
        cap = None

    with tempfile.TemporaryDirectory(prefix="ablation_ccpm86_kvm_") as td:
        td_path = Path(td)
        img_a = read_imd(src_a_path)
        meta_a = imd_to_raw_disk(
            img_a,
            td_path / "disk_a.img",
            stamp_seabios_boot_sig=True,
            apply_seabios_stack_shim=True,
        )

        cmd = [
            qemu,
            "-machine",
            "pc",
            "-m",
            "1M",
            "-smp",
            "1",
            "-snapshot",
            "-no-reboot",
            "-nic",
            "none",
            "-vga",
            "std",
            "-display",
            "none",
            "-fda",
            str(td_path / "disk_a.img"),
            "-boot",
            "a",
        ]
        meta_b: dict[str, Any] | None = None
        if disk_b_imd is not None:
            img_b = read_imd(disk_b_imd)
            meta_b = imd_to_raw_disk(img_b, td_path / "disk_b.img", stamp_seabios_boot_sig=False)
            cmd.extend(["-fdb", str(td_path / "disk_b.img")])

        if use_kvm:
            cmd.append("-enable-kvm")
        else:
            cmd.extend(["-accel", "tcg"])

        qmp_sock = td_path / "qmp.sock"
        cmd.extend(["-qmp", f"unix:{qmp_sock},server=on,wait=off"])
        validate_qemu_command(cmd, td_path)

        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        qmp = _QmpSession(qmp_sock)
        captures: list[dict[str, Any]] = []
        try:
            qmp.connect()
            time.sleep(boot_wait_s)
            cpu_mode = parse_cpu_mode(qmp.hmp("info registers"))
            boot_lines = decode_vga_text(qmp.hmp("xp /2000hx 0xb8000"))
            ivt_e0_raw = qmp.hmp("xp /2hx 0x380").strip()
            boot_ppm = None
            if cap is not None:
                ppm_p = cap / "00_boot.ppm"
                qmp.execute("screendump", {"filename": str(ppm_p)})
                if ppm_p.is_file():
                    boot_ppm = {"path": str(ppm_p), "sha256": hashlib.sha256(ppm_p.read_bytes()).hexdigest()}
            captures.append(
                {
                    "stage": "boot",
                    "non_empty_lines": sum(1 for ln in boot_lines if ln.strip()),
                    "lines": [ln for ln in boot_lines if ln.strip()],
                    "ppm": boot_ppm,
                }
            )

            for idx, smk in enumerate(smoke_commands, 1):
                qmp.send_text(smk + "\n")
                time.sleep(1.4)
                lines = decode_vga_text(qmp.hmp("xp /2000hx 0xb8000"))
                ppm_rec = None
                if cap is not None:
                    ppm_p = cap / f"{idx:02d}_{re.sub(r'[^A-Za-z0-9]+', '_', smk).strip('_').lower()}.ppm"
                    qmp.execute("screendump", {"filename": str(ppm_p)})
                    if ppm_p.is_file():
                        ppm_rec = {"path": str(ppm_p), "sha256": hashlib.sha256(ppm_p.read_bytes()).hexdigest()}
                captures.append(
                    {
                        "stage": f"cmd:{smk}",
                        "non_empty_lines": sum(1 for ln in lines if ln.strip()),
                        "lines": [ln for ln in lines if ln.strip()],
                        "ppm": ppm_rec,
                    }
                )

            for v_idx, key_combo in enumerate(vc_switch_keys, 1):
                qmp.send_key(list(key_combo), hold_ms=50)
                time.sleep(0.9)
                lines = decode_vga_text(qmp.hmp("xp /2000hx 0xb8000"))
                ppm_rec = None
                if cap is not None:
                    ppm_p = cap / f"vc_{v_idx:02d}_{'_'.join(key_combo)}.ppm"
                    qmp.execute("screendump", {"filename": str(ppm_p)})
                    if ppm_p.is_file():
                        ppm_rec = {"path": str(ppm_p), "sha256": hashlib.sha256(ppm_p.read_bytes()).hexdigest()}
                captures.append(
                    {
                        "stage": f"vc_switch:{'+'.join(key_combo)}",
                        "non_empty_lines": sum(1 for ln in lines if ln.strip()),
                        "lines": [ln for ln in lines if ln.strip()],
                        "ppm": ppm_rec,
                    }
                )
        finally:
            qmp.close()
            try:
                proc.wait(timeout=4.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)

    boot_after = snapshot_host_boot()
    src_a_after_sha = hashlib.sha256(src_a_path.read_bytes()).hexdigest()
    src_b_after_sha = hashlib.sha256(Path(disk_b_imd).read_bytes()).hexdigest() if disk_b_imd else None

    all_text = "\n".join("\n".join(c["lines"]) for c in captures)
    boot_banner_seen = "Concurrent CP/M-86" in all_text
    prompt_seen = bool(re.search(r"[0-3][A-P]>", all_text))

    report: dict[str, Any] = {
        "contract": CCPM86_KVM_CONTRACT,
        "verified_utc": _utc_now(),
        "ok": bool(
            cpu_mode["real_mode_16bit_active"]
            and boot_before["snapshot_sha256"] == boot_after["snapshot_sha256"]
            and src_a_before_sha == src_a_after_sha
            and src_b_before_sha == src_b_after_sha
            and boot_banner_seen
        ),
        "accel": "kvm" if use_kvm else "tcg",
        "cpu_mode": cpu_mode,
        "ivt_int_e0": ivt_e0_raw,
        "boot_banner_seen": boot_banner_seen,
        "prompt_seen": prompt_seen,
        "disk_a": meta_a,
        "disk_b": meta_b,
        "originals_untouched": bool(src_a_before_sha == src_a_after_sha and src_b_before_sha == src_b_after_sha),
        "host_boot_proof": {
            "unchanged": boot_before["snapshot_sha256"] == boot_after["snapshot_sha256"],
            "before_sha256": boot_before["snapshot_sha256"],
            "after_sha256": boot_after["snapshot_sha256"],
            "entry_count": boot_after["entry_count"],
        },
        "captures": captures,
        "constitutional": constitutional_metadata(),
    }
    report["receipt_sha384"] = hashlib.sha384(
        json.dumps(report, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    return report
