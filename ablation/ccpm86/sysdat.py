"""Pure-stdlib structural dissector for Concurrent CP/M-86 1.0 CCPM.SYS kernel images.

Extracts SYSDAT header fields, the 6 resident OS module vectors (SUP, RTM, MEM,
CIO, BDOS, XIOS), the 256-slot INT E0h master syscall routing table, module-local
dispatch tables (including BDOS MXdisk lock flags), built-in mutex queues,
system process descriptors, XIOS hardware configuration metadata, and the linked
Resident System Process (RSP) chain.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
import struct
from typing import Any

from .cmd86 import Cmd86Image, parse_cmd86

SYSDAT_ROUTING_OFFSET = 0x00A0
SYSDAT_ROUTING_SLOTS = 256

MODULE_IDS: dict[int, str] = {
    0: "NONE",
    1: "SUP",
    2: "RTM",
    3: "MEM",
    4: "CIO",
    5: "BDOS",
    6: "XIOS",
    7: "NET",
}

# Authentic Digital Research Concurrent CP/M-86 1.0 Programmer's Guide (Sep 1982)
# INT E0h (INT 224) function name catalog.
CCPM86_SYSCALL_NAMES: dict[int, str] = {
    0: "P_TERMCPM (System Reset)",
    1: "C_READ (Console Input)",
    2: "C_WRITE (Console Output)",
    3: "C_RAWIO_IN (Raw Console Input)",
    4: "C_RAWIO_OUT (Raw Console Output)",
    5: "L_WRITE (List Output)",
    6: "C_RAWIO (Direct Console I/O)",
    9: "C_WRITESTR (Print String)",
    10: "C_READSTR (Read Console Buffer)",
    11: "C_STAT (Get Console Status)",
    12: "S_BDOSVER (Return Version Number)",
    13: "DRV_ALLRESET (Reset Disk System)",
    14: "DRV_SET (Select Disk)",
    15: "F_OPEN (Open File)",
    16: "F_CLOSE (Close File)",
    17: "F_SFIRST (Search for First)",
    18: "F_SNEXT (Search for Next)",
    19: "F_DELETE (Delete File)",
    20: "F_READ (Read Sequential)",
    21: "F_WRITE (Write Sequential)",
    22: "F_MAKE (Make File)",
    23: "F_RENAME (Rename File)",
    24: "DRV_LOGVEC (Return Login Vector)",
    25: "DRV_GET (Return Current Disk)",
    26: "F_DMAOFF (Set DMA Offset)",
    27: "DRV_ALLOCVEC (Get Allocation Vector)",
    28: "DRV_SETRO (Write Protect Disk)",
    29: "DRV_ROVEC (Get Read-Only Vector)",
    30: "F_ATTRIB (Set File Attributes)",
    31: "DRV_DPB (Get Disk Parameter Block)",
    32: "F_USERNUM (Set/Get User Code)",
    33: "F_READRAND (Read Random)",
    34: "F_WRITERAND (Write Random)",
    35: "F_SIZE (Compute File Size)",
    36: "F_RANDREC (Set Random Record)",
    37: "DRV_RESET (Reset Drive)",
    38: "DRV_ACCESS (Access Drive)",
    39: "DRV_FREE (Free Drive)",
    40: "F_WRITEZF (Write Random Zero Fill)",
    41: "F_TESTWRITE (Test and Write Record)",
    42: "F_LOCK (Lock Record)",
    43: "F_UNLOCK (Unlock Record)",
    44: "F_MULTISEC (Set Multi-Sector Count)",
    45: "F_ERRMODE (Set BDOS Error Mode)",
    46: "DRV_SPACE (Get Disk Free Space)",
    47: "P_CHAIN (Chain to Program)",
    48: "DRV_FLUSH (Flush Buffers)",
    49: "S_SYSVAR (Get/Set System Variable)",
    50: "S_BIOS (Direct XIOS Call)",
    51: "F_DMASEG (Set DMA Base Segment)",
    52: "F_DMAGET (Get DMA Base)",
    53: "MC_MAX (Get Max Memory)",
    54: "MC_ABSMAX (Get Abs Max Memory)",
    55: "MC_ALLOC (Allocate Memory)",
    56: "MC_ABSALLOC (Allocate Abs Memory)",
    57: "MC_FREE (Free Memory)",
    58: "MC_ALLFREE (Free All Memory)",
    59: "P_LOAD (Program Load)",
    64: "N_LOGIN (CP/NET Login)",
    65: "N_LOGOFF (CP/NET Logoff)",
    66: "N_SENDMSG (CP/NET Send Message)",
    67: "N_RECVMSG (CP/NET Receive Message)",
    68: "N_GETSTAT (CP/NET Network Status)",
    69: "N_GETCFG (CP/NET Config Table)",
    99: "F_TRUNCATE (Truncate File)",
    100: "DRV_SETLABEL (Set Directory Label)",
    101: "DRV_GETLABEL (Return Dir Label Data)",
    102: "F_TIMEDATE (Read File Date/Password)",
    103: "F_WRITEXFCB (Write File XFCB)",
    104: "T_SET (Set Date and Time)",
    105: "T_GET (Get Date and Time)",
    106: "F_PASSWD (Set Default Password)",
    128: "M_ALLOC (MP/M Abs Memory Request)",
    129: "M_ALLOCREL (MP/M Rel Memory Request)",
    130: "M_FREE (MP/M Free Memory)",
    131: "DEV_POLL (Poll Device)",
    132: "DEV_WAITFLAG (Flag Wait)",
    133: "DEV_SETFLAG (Flag Set)",
    134: "Q_MAKE (Make Queue)",
    135: "Q_OPEN (Open Queue)",
    136: "Q_DELETE (Delete Queue)",
    137: "Q_READ (Read Queue)",
    138: "Q_CREAD (Conditional Read Queue)",
    139: "Q_WRITE (Write Queue)",
    140: "Q_CWRITE (Conditional Write Queue)",
    141: "P_DELAY (Delay Process)",
    142: "P_DISPATCH (Dispatch)",
    143: "P_TERM (Terminate Process)",
    144: "P_CREATE (Create Process)",
    145: "P_PRIORITY (Set Process Priority)",
    146: "C_ATTACH (Attach Console)",
    147: "C_DETACH (Detach Console)",
    148: "C_SET (Set Console)",
    149: "C_ASSIGN (Assign Console)",
    150: "P_CLI (Send CLI Command)",
    151: "P_RPL (Call Resident System Proc)",
    152: "F_PARSE (Parse Filename)",
    153: "C_GET (Get Console Number)",
    154: "S_SYSDAT (System Data Address)",
    155: "T_SECONDS (Get Time and Date)",
    156: "P_PDADR (Return PD Address)",
    157: "P_ABORT (Abort Specified Process)",
    158: "L_ATTACH (Attach List Device)",
    159: "L_DETACH (Detach List Device)",
    160: "L_SET (Set List Device)",
    161: "L_CATTACH (Conditional Attach List)",
    162: "C_CATTACH (Conditional Attach Console)",
    163: "S_OSVER (Return OS Version Number)",
    164: "L_GET (Get List Number)",
}


class CcpmSysError(ValueError):
    """Raised when an image is not a valid Concurrent CP/M-86 1.0 CCPM.SYS kernel."""


@dataclass(frozen=True)
class KernelModuleVector:
    index: int
    name: str
    entry_offset: int
    entry_segment: int
    init_offset: int
    init_segment: int
    code_offset: int | None
    size_bytes: int | None
    copyright_present: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "entry": f"{self.entry_segment:04x}:{self.entry_offset:04x}",
            "init": f"{self.init_segment:04x}:{self.init_offset:04x}",
            "entry_segment": self.entry_segment,
            "entry_offset": self.entry_offset,
            "init_segment": self.init_segment,
            "init_offset": self.init_offset,
            "code_offset": self.code_offset,
            "size_bytes": self.size_bytes,
            "copyright_present": self.copyright_present,
        }


@dataclass(frozen=True)
class SyscallRoute:
    fn_num: int
    name: str
    module_id: int
    module_name: str
    sub_index: int
    flags: int
    net_hook: bool
    implemented: bool
    bdos_requires_mxdisk: bool | None = None
    handler_addr: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "fn": self.fn_num,
            "fn_hex": f"0x{self.fn_num:02x}",
            "name": self.name,
            "module_id": self.module_id,
            "module_name": self.module_name,
            "sub_index": self.sub_index,
            "flags": self.flags,
            "net_hook": self.net_hook,
            "implemented": self.implemented,
            "bdos_requires_mxdisk": self.bdos_requires_mxdisk,
            "handler_addr": self.handler_addr,
        }


@dataclass(frozen=True)
class RspDescriptor:
    index: int
    segment: int
    data_offset: int
    next_segment: int
    name: str
    provenance_banner: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "segment": f"0x{self.segment:04x}",
            "data_offset": f"0x{self.data_offset:05x}",
            "next_segment": f"0x{self.next_segment:04x}",
            "name": self.name,
            "provenance_banner": self.provenance_banner,
        }


@dataclass(frozen=True)
class MutexQueueDescriptor:
    name: str
    data_offset: int
    link_offset: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "data_offset": f"0x{self.data_offset:04x}",
            "link_offset": f"0x{self.link_offset:04x}",
        }


@dataclass(frozen=True)
class SystemProcessDescriptor:
    name: str
    data_offset: int
    priority: int
    status: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "data_offset": f"0x{self.data_offset:04x}",
            "priority": self.priority,
            "status": self.status,
        }


@dataclass(frozen=True)
class CcpmKernelMap:
    source: str
    sha256: str
    code_base_seg: int
    code_bytes: int
    data_base_seg: int
    data_bytes: int
    ccpm_seg: int
    rsp_seg: int
    end_seg: int
    total_fixed_ram_bytes: int
    module_mask: int
    ticks_per_sec: int
    nflags: int
    sysdisk: int
    rlr_offset: int
    thrdrt_offset: int
    qlr_offset: int
    bdos_version_hex: str
    ccpm_version_hex: str
    xios_version_banner: str
    xios_hardware_config: dict[str, str]
    modules: tuple[KernelModuleVector, ...]
    syscall_routes: tuple[SyscallRoute, ...]
    mutex_queues: tuple[MutexQueueDescriptor, ...]
    system_processes: tuple[SystemProcessDescriptor, ...]
    rsps: tuple[RspDescriptor, ...]

    def to_dict(self, *, include_unimplemented_syscalls: bool = False) -> dict[str, Any]:
        routes = [
            r.to_dict()
            for r in self.syscall_routes
            if include_unimplemented_syscalls or r.implemented
        ]
        by_mod: dict[str, int] = {}
        for r in self.syscall_routes:
            if r.implemented:
                by_mod[r.module_name] = by_mod.get(r.module_name, 0) + 1
        return {
            "source": self.source,
            "sha256": self.sha256,
            "code_segment": f"0x{self.code_base_seg:04x}",
            "code_bytes": self.code_bytes,
            "data_segment": f"0x{self.data_base_seg:04x}",
            "data_bytes": self.data_bytes,
            "sysdat": {
                "ccpm_seg": f"0x{self.ccpm_seg:04x}",
                "rsp_seg": f"0x{self.rsp_seg:04x}",
                "end_seg": f"0x{self.end_seg:04x}",
                "total_fixed_ram_bytes": self.total_fixed_ram_bytes,
                "module_mask": f"0x{self.module_mask:04x}",
                "ticks_per_sec": self.ticks_per_sec,
                "nflags": self.nflags,
                "sysdisk": self.sysdisk,
                "rlr_offset": f"0x{self.rlr_offset:04x}",
                "thrdrt_offset": f"0x{self.thrdrt_offset:04x}",
                "qlr_offset": f"0x{self.qlr_offset:04x}",
                "bdos_version_hex": self.bdos_version_hex,
                "ccpm_version_hex": self.ccpm_version_hex,
            },
            "xios_version_banner": self.xios_version_banner,
            "xios_hardware_config": self.xios_hardware_config,
            "module_count": len(self.modules),
            "modules": [m.to_dict() for m in self.modules],
            "implemented_syscall_count": sum(by_mod.values()),
            "implemented_syscalls_by_module": by_mod,
            "total_routing_slots": len(self.syscall_routes),
            "syscall_routes": routes,
            "mutex_queues": [q.to_dict() for q in self.mutex_queues],
            "system_processes": [p.to_dict() for p in self.system_processes],
            "rsp_count": len(self.rsps),
            "rsps": [r.to_dict() for r in self.rsps],
        }


def _extract_xios_config(data: bytes) -> tuple[str, dict[str, str]]:
    ver_m = re.search(rb"XIOS Version of\s+[\x20-\x7e]{4,24}", data)
    banner = ver_m.group(0).decode("ascii", errors="replace").strip() if ver_m else ""
    cfg: dict[str, str] = {}
    for label, key in (
        (rb"Diskette\(s\)\s*:\s*([0-9]+)", "diskettes"),
        (rb"Parallel Printer Port\(s\)\s*:\s*([0-9]+)", "parallel_printers"),
        (rb"Serial Printer Port\(s\)\s*:\s*([0-9]+)", "serial_printers"),
        (rb"Main Memory \(Kb\)\s*:\s*([0-9]+)", "main_memory_kb_banner"),
        (rb"Memory Disk \(Kb\)\s*:\s*([0-9]+)", "memory_disk_kb_banner"),
    ):
        m = re.search(label, data)
        if m:
            cfg[key] = m.group(1).decode("ascii")
    return banner, cfg


def _resolve_module_handler(
    code: bytes,
    mod_name: str,
    mod_vec: KernelModuleVector | None,
    sub_idx: int,
) -> tuple[str | None, bool | None]:
    if mod_vec is None or mod_vec.code_offset is None or mod_vec.size_bytes is None:
        return None, None
    chunk = code[mod_vec.code_offset : mod_vec.code_offset + mod_vec.size_bytes]
    seg = mod_vec.entry_segment
    if mod_name == "RTM":
        # RTM jump table at 0176:00A2 (2-byte offsets)
        t_off = 0x00A2 + sub_idx * 2
        if t_off + 2 <= len(chunk):
            addr = struct.unpack_from("<H", chunk, t_off)[0]
            return f"{seg:04x}:{addr:04x}", None
    elif mod_name == "CIO":
        # CIO jump table at 02FA:0052 (2-byte offsets)
        t_off = 0x0052 + sub_idx * 2
        if t_off + 2 <= len(chunk):
            addr = struct.unpack_from("<H", chunk, t_off)[0]
            return f"{seg:04x}:{addr:04x}", None
    elif mod_name == "BDOS":
        # BDOS 3-byte table at 038E:0052: (uint16 offset, uint8 flags where bit0 = acquire MXdisk)
        t_off = 0x0052 + sub_idx * 3
        if t_off + 3 <= len(chunk):
            addr, flg = struct.unpack_from("<HB", chunk, t_off)
            return f"{seg:04x}:{addr:04x}", bool(flg & 1)
    return None, None


def parse_ccpm_sys(data_or_img: bytes | Cmd86Image, *, source: str = "<CCPM.SYS>") -> CcpmKernelMap:
    """Dissect a Concurrent CP/M-86 1.0 CCPM.SYS kernel binary into its exact SYSDAT architecture."""
    img = data_or_img if isinstance(data_or_img, Cmd86Image) else parse_cmd86(data_or_img, source=source)
    code_grp = img.code_group
    data_grp = img.data_group
    if code_grp is None or data_grp is None:
        raise CcpmSysError("CCPM.SYS must contain both CODE and DATA groups")
    if len(data_grp.data) < 0x1100:
        raise CcpmSysError(f"CCPM.SYS DATA segment too small for SYSDAT+XIOS ({len(data_grp.data)} B)")

    code = code_grp.data
    data = data_grp.data
    code_seg = code_grp.base_paragraph
    data_seg = data_grp.base_paragraph

    # 1. Six kernel module vectors at SYSDAT+0x00..0x2F (8 bytes each: entry off/seg, init off/seg)
    mod_order = ("SUP", "RTM", "MEM", "CIO", "BDOS", "XIOS")
    raw_vecs: list[tuple[int, str, int, int, int, int]] = []
    for idx, mname in enumerate(mod_order):
        e_off, e_seg, i_off, i_seg = struct.unpack_from("<HHHH", data, idx * 8)
        raw_vecs.append((idx, mname, e_off, e_seg, i_off, i_seg))

    modules: list[KernelModuleVector] = []
    mod_by_name: dict[str, KernelModuleVector] = {}
    code_mod_segs = [v[3] for v in raw_vecs[:5]]

    for idx, mname, e_off, e_seg, i_off, i_seg in raw_vecs:
        if idx < 5:
            c_off = (e_seg - code_seg) * 16
            if idx + 1 < 5:
                c_end = (code_mod_segs[idx + 1] - code_seg) * 16
            else:
                c_end = len(code)
            size_b = max(0, c_end - c_off)
            chunk = code[c_off : c_off + size_b]
            has_copy = b"DIGITAL RESEARCH" in chunk.upper()
        else:
            c_off = None
            size_b = None
            has_copy = b"XIOS" in data[i_off : i_off + 0x2500]
        vec = KernelModuleVector(
            index=idx,
            name=mname,
            entry_offset=e_off,
            entry_segment=e_seg,
            init_offset=i_off,
            init_segment=i_seg,
            code_offset=c_off,
            size_bytes=size_b,
            copyright_present=has_copy,
        )
        modules.append(vec)
        mod_by_name[mname] = vec

    # 2. Core SYSDAT scalar fields (verified against 1984 DRI System Guide Fig 1-5 & live CCPM.SYS)
    ccpm_seg, rsp_seg, end_seg, mod_mask = struct.unpack_from("<HHHH", data, 0x40)
    nflags = data[0x4A]
    sysdisk = data[0x4B]
    ticks_per_sec = struct.unpack_from("<H", data, 0x50)[0]
    rlr_offset = struct.unpack_from("<H", data, 0x68)[0]
    thrdrt_offset = struct.unpack_from("<H", data, 0x72)[0]
    qlr_offset = struct.unpack_from("<H", data, 0x74)[0]
    bdos_ver = struct.unpack_from("<H", data, 0x7A)[0]
    ccpm_ver = struct.unpack_from("<H", data, 0x7C)[0]
    total_fixed_ram = end_seg * 16

    # 3. Complete 256-slot INT E0h routing table at SYSDAT+0x00A0..0x039F
    routes: list[SyscallRoute] = []
    for fn in range(SYSDAT_ROUTING_SLOTS):
        off = SYSDAT_ROUTING_OFFSET + fn * 3
        m_id, sub_idx, flg = data[off : off + 3]
        m_name = MODULE_IDS.get(m_id, f"MOD_{m_id}")
        # In Concurrent CP/M-86 1.0, (SUP, sub=1) is the unimplemented/error stub for unused fn numbers >164
        # except fn 49 (S_SYSVAR) which explicitly routes to SUP sub=1 or fn 7/8 -> SUP sub=0.
        implemented = not (m_id == 0 or (m_id == 1 and sub_idx == 1 and fn not in CCPM86_SYSCALL_NAMES) or (m_id == 1 and sub_idx == 0 and fn in (7, 8)))
        h_addr, bdos_mx = _resolve_module_handler(code, m_name, mod_by_name.get(m_name), sub_idx)
        routes.append(
            SyscallRoute(
                fn_num=fn,
                name=CCPM86_SYSCALL_NAMES.get(fn, f"UNASSIGNED_{fn}" if not implemented else f"FN_{fn}"),
                module_id=m_id,
                module_name=m_name,
                sub_index=sub_idx,
                flags=flg,
                net_hook=bool(flg & 1),
                implemented=implemented,
                bdos_requires_mxdisk=bdos_mx,
                handler_addr=h_addr,
            )
        )

    # 4. System Mutex Queues (MX*) via QLR linked list & signature scan
    mutexes: list[MutexQueueDescriptor] = []
    seen_mx: set[int] = set()
    for m in re.finditer(rb"MX[A-Za-z0-9 ]{6}", data[:0x1200]):
        q_off = m.start() - 6
        if q_off < 0 or q_off in seen_mx:
            continue
        q_name = m.group(0).decode("ascii").strip()
        if any(existing.name == q_name for existing in mutexes):
            continue
        link = struct.unpack_from("<H", data, q_off)[0] if q_off + 2 <= len(data) else 0
        seen_mx.add(q_off)
        mutexes.append(MutexQueueDescriptor(name=q_name, data_offset=q_off, link_offset=link))

    # 5. Built-in System Process Descriptors (Init, Idle, Tick) from RLR / THRDRT neighborhood
    sys_procs: list[SystemProcessDescriptor] = []
    for pname in (b"Init    ", b"Idle    ", b"Tick    "):
        idx = data.find(pname, 0x0900, 0x0C00)
        if idx >= 8:
            pd_off = idx - 8
            status = data[pd_off + 4]
            priority = data[pd_off + 5]
            sys_procs.append(
                SystemProcessDescriptor(
                    name=pname.decode("ascii").strip(),
                    data_offset=pd_off,
                    priority=priority,
                    status=status,
                )
            )

    # 6. Walk linked RSP chain starting at SYSDAT+0x42 (rsp_seg)
    rsps: list[RspDescriptor] = []
    cur_seg = rsp_seg
    seen_segs: set[int] = set()
    while cur_seg and cur_seg not in seen_segs and cur_seg >= data_seg:
        rel = (cur_seg - data_seg) * 16
        if rel + 64 > len(data):
            break
        seen_segs.add(cur_seg)
        nxt_seg = struct.unpack_from("<H", data, rel)[0]
        raw_name = data[rel + 24 : rel + 32]
        rsp_name = bytes(b & 0x7F for b in raw_name).decode("ascii", errors="replace").strip()
        # Check for provenance copyright string within this RSP's ~4 KiB window
        window = data[rel : min(len(data), rel + 4096)]
        cm = re.search(rb"COPYRIGHT[^\x00\x1a$]{8,72}", window, re.IGNORECASE)
        prov = cm.group(0).decode("ascii", errors="replace").strip() if cm else None
        rsps.append(
            RspDescriptor(
                index=len(rsps),
                segment=cur_seg,
                data_offset=rel,
                next_segment=nxt_seg,
                name=rsp_name or f"RSP_{len(rsps)}",
                provenance_banner=prov,
            )
        )
        cur_seg = nxt_seg

    xios_banner, xios_cfg = _extract_xios_config(data)

    return CcpmKernelMap(
        source=img.source,
        sha256=img.sha256,
        code_base_seg=code_seg,
        code_bytes=len(code),
        data_base_seg=data_seg,
        data_bytes=len(data),
        ccpm_seg=ccpm_seg,
        rsp_seg=rsp_seg,
        end_seg=end_seg,
        total_fixed_ram_bytes=total_fixed_ram,
        module_mask=mod_mask,
        ticks_per_sec=ticks_per_sec,
        nflags=nflags,
        sysdisk=sysdisk,
        rlr_offset=rlr_offset,
        thrdrt_offset=thrdrt_offset,
        qlr_offset=qlr_offset,
        bdos_version_hex=f"0x{bdos_ver:04x}",
        ccpm_version_hex=f"0x{ccpm_ver:04x}",
        xios_version_banner=xios_banner,
        xios_hardware_config=xios_cfg,
        modules=tuple(modules),
        syscall_routes=tuple(routes),
        mutex_queues=tuple(mutexes),
        system_processes=tuple(sys_procs),
        rsps=tuple(rsps),
    )
