"""Clean-room Halbwachs synchronous deterministic multitasking microkernel.

Synthesizes the verified 1982 Concurrent CP/M-86 1.0 architectural invariants
(SUP 256-slot routing, RTM priority scheduling & MX* mutual-exclusion queues,
MEM disjoint paragraph allocation, CIO 4 virtual consoles with DYNAMIC/BUFFERED
modes, BDOS MXdisk serialization, and System Flags 0..31) inside a bounded,
loop-free synchronous reactive kernel modeled after Halbwachs (1993):
  - Explicit pre(state) unit delays on every feedback loop
  - Past-time safety/liveness observers (never_deadlock, never_orphan_mutex,
    never_mem_overlap, never_vc_overflow, since_vc_attached)
  - Esterel-style WATCHING preemption for ABORT RSP mutex cleanup
  - Strict lock hierarchy MXcli(1) < MXLoad(2) < MXmemory(3) < MXdisk(4)
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from enum import Enum, IntEnum
import hashlib
import json
import random
from typing import Any, Generic, TypeVar

T = TypeVar("T")

KERNEL_MODEL_CONTRACT = "ablation-ccpm86-halbwachs-kernel/v1.0"


class MutexRank(IntEnum):
    """Strict total order over Concurrent CP/M-86 1.0 kernel mutual-exclusion queues."""

    MXCLI = 1
    MXLOAD = 2
    MXMEMORY = 3
    MXDISK = 4


class ProcState(str, Enum):
    RUN = "RUN"
    READY = "READY"
    DELAY = "DELAY"
    WAIT_Q = "WAIT_Q"
    WAIT_FLAG = "WAIT_FLAG"
    POLL = "POLL"
    TERM = "TERM"


class VcMode(str, Enum):
    DYNAMIC = "DYNAMIC"
    BUFFERED = "BUFFERED"


class FlagState(str, Enum):
    RESET = "RESET"
    SET = "SET"
    WAIT = "WAIT"


class LockOrderViolation(RuntimeError):
    """Raised when a v2 strict-order process attempts out-of-order MX* acquisition."""


class PreDelay(Generic[T]):
    """Halbwachs synchronous unit delay pre(x) breaking algebraic causality loops."""

    def __init__(self, initial: T) -> None:
        self._prev: T = initial
        self._tick: int = 0

    @property
    def prev(self) -> T:
        return self._prev

    def step(self, current: T) -> T:
        out = self._prev
        self._prev = current
        self._tick += 1
        return out


class NeverObserver:
    """Past-time observer: ok iff bad_condition has never fired."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.violations = 0
        self.first_tick: int | None = None

    @property
    def ok(self) -> bool:
        return self.violations == 0

    def observe(self, bad_condition: bool, tick: int) -> bool:
        if bad_condition:
            if self.first_tick is None:
                self.first_tick = tick
            self.violations += 1
        return self.ok


class SinceObserver:
    """Past-time observer: since(hold, trigger)."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.active = False

    def observe(self, hold: bool, trigger: bool) -> bool:
        if trigger:
            self.active = True
        elif not hold:
            self.active = False
        return self.active


@dataclass
class ProcessDescriptor:
    pid: int
    name: str
    priority: int  # smaller = higher priority (0..255)
    console_id: int
    state: ProcState = ProcState.READY
    delay_ticks: int = 0
    waiting_on_mutex: MutexRank | None = None
    waiting_on_flag: int | None = None
    held_mutexes: list[MutexRank] = field(default_factory=list)
    memory_segments: list[tuple[int, int]] = field(default_factory=list)


@dataclass
class VirtualConsole:
    console_id: int
    mode: VcMode = VcMode.BUFFERED
    owner_pid: int | None = None
    buffer_cap: int = 256
    spool: deque[str] = field(default_factory=deque)
    dropped_lines: int = 0
    suspended_writers: list[int] = field(default_factory=list)


class HalbwachsCcpmKernel:
    """Clean-room deterministic multitasking kernel mirroring Concurrent CP/M-86 1.0."""

    def __init__(
        self,
        *,
        enforce_lock_order: bool = True,
        mem_start_para: int = 0x1742,
        mem_end_para: int = 0x4000,  # 256 KiB standard IBM PC configuration
        num_consoles: int = 4,
        num_flags: int = 32,
        module_mask: int = 0x043F,
    ) -> None:
        self.enforce_lock_order = enforce_lock_order
        self.mem_start_para = mem_start_para
        self.mem_end_para = mem_end_para
        self.module_mask = module_mask
        self.tick = 0
        self.next_pid = 1
        self.active_console = 0
        self.running_pid: int | None = None

        self.procs: dict[int, ProcessDescriptor] = {}
        self.mutex_owners: dict[MutexRank, int | None] = {m: None for m in MutexRank}
        self.mutex_waiters: dict[MutexRank, deque[int]] = {m: deque() for m in MutexRank}
        self.flags: dict[int, FlagState] = {i: FlagState.RESET for i in range(num_flags)}
        self.flag_waiters: dict[int, int | None] = {i: None for i in range(num_flags)}
        self.consoles: dict[int, VirtualConsole] = {i: VirtualConsole(i) for i in range(num_consoles)}
        self.free_blocks: list[tuple[int, int]] = [(mem_start_para, mem_end_para - mem_start_para)]
        self.allocations: dict[tuple[int, int], int] = {}

        # Halbwachs unit delays and verification wrapper B observers
        self.pre_running_pid: PreDelay[int | None] = PreDelay(None)
        self.pre_active_vc: PreDelay[int] = PreDelay(0)
        self.obs_never_deadlock = NeverObserver("never_deadlock")
        self.obs_never_orphan_mutex = NeverObserver("never_orphan_mutex")
        self.obs_never_mem_overlap = NeverObserver("never_mem_overlap")
        self.obs_never_vc_overflow = NeverObserver("never_vc_overflow")
        self.obs_since_vc0_attached = SinceObserver("since_vc0_attached")

        # 256-slot SUP routing table (fn -> (module_id, sub_index))
        self.routing_table: list[tuple[int, int]] = [(1, 1)] * 256
        self._init_default_routing()

    def _init_default_routing(self) -> None:
        # Authentic 1982 module map: 1=SUP, 2=RTM, 3=MEM, 4=CIO, 5=BDOS, 6=XIOS, 7=NET
        for fn in (0, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 156, 157):
            self.routing_table[fn] = (2, fn & 0x1F)
        for fn in (53, 54, 55, 56, 57, 58, 128, 129, 130):
            self.routing_table[fn] = (3, fn & 0x0F)
        for fn in (1, 2, 3, 4, 5, 6, 9, 10, 11, 146, 147, 148, 149, 153, 158, 159, 160, 161, 162, 164):
            self.routing_table[fn] = (4, fn & 0x1F)
        for fn in (*range(13, 47), 48, 51, 52, *range(99, 107)):
            self.routing_table[fn] = (5, fn & 0x3F)
        for fn in (12, 47, 49, 50, 59, 150, 151, 152, 154, 155, 163):
            self.routing_table[fn] = (1, fn & 0x0F)
        for fn in range(64, 70):
            self.routing_table[fn] = (7, fn)

    def sup_dispatch(self, fn_num: int) -> tuple[str, int, bool]:
        """Total O(1) SUP syscall routing with module-presence mask check (SYSDAT[0x46])."""
        slot = fn_num & 0xFF
        mod_id, sub_idx = self.routing_table[slot]
        mod_bit = 1 << (mod_id - 1) if mod_id >= 1 else 0
        present = bool(self.module_mask & mod_bit)
        mod_names = {1: "SUP", 2: "RTM", 3: "MEM", 4: "CIO", 5: "BDOS", 6: "XIOS", 7: "NET"}
        if not present:
            return "SUP", 1, False
        return mod_names.get(mod_id, "SUP"), sub_idx, True

    def create_process(self, name: str, *, priority: int = 200, console_id: int = 0) -> int:
        if console_id not in self.consoles:
            raise ValueError(f"Invalid virtual console {console_id}")
        pid = self.next_pid
        self.next_pid += 1
        self.procs[pid] = ProcessDescriptor(pid=pid, name=name[:8], priority=priority & 0xFF, console_id=console_id)
        if self.consoles[console_id].owner_pid is None:
            self.consoles[console_id].owner_pid = pid
        return pid

    def acquire_mutex(self, pid: int, rank: MutexRank) -> bool:
        """Acquire an MX* mutual-exclusion queue. Returns True if acquired, False if blocked."""
        p = self.procs[pid]
        if p.state not in (ProcState.RUN, ProcState.READY):
            return False
        if self.mutex_owners[rank] == pid:
            return True  # Re-entrant owner (exact CCPM.SYS MEM 0251:006C check)
        if self.enforce_lock_order and p.held_mutexes:
            max_held = max(p.held_mutexes)
            if rank <= max_held:
                raise LockOrderViolation(
                    f"Process {pid} holding {max_held.name} cannot acquire lower/equal {rank.name}"
                )
        if self.mutex_owners[rank] is None:
            self.mutex_owners[rank] = pid
            p.held_mutexes.append(rank)
            return True
        p.state = ProcState.WAIT_Q
        p.waiting_on_mutex = rank
        if pid not in self.mutex_waiters[rank]:
            self.mutex_waiters[rank].append(pid)
        if self.running_pid == pid:
            self.running_pid = None
        return False

    def release_mutex(self, pid: int, rank: MutexRank) -> None:
        if self.mutex_owners[rank] != pid:
            return
        p = self.procs[pid]
        if rank in p.held_mutexes:
            p.held_mutexes.remove(rank)
        self.mutex_owners[rank] = None
        while self.mutex_waiters[rank]:
            nxt = self.mutex_waiters[rank].popleft()
            np = self.procs.get(nxt)
            if np is not None and np.state == ProcState.WAIT_Q and np.waiting_on_mutex == rank:
                np.waiting_on_mutex = None
                np.state = ProcState.READY
                self.mutex_owners[rank] = nxt
                np.held_mutexes.append(rank)
                break

    def alloc_memory(self, pid: int, paragraphs: int) -> tuple[int, int] | None:
        """MEM first-fit paragraph allocator guarded by MXmemory."""
        if paragraphs <= 0:
            raise ValueError("paragraphs must be positive")
        acquired = self.acquire_mutex(pid, MutexRank.MXMEMORY)
        if not acquired:
            return None
        try:
            for idx, (base, length) in enumerate(self.free_blocks):
                if length >= paragraphs:
                    alloc = (base, paragraphs)
                    if length == paragraphs:
                        self.free_blocks.pop(idx)
                    else:
                        self.free_blocks[idx] = (base + paragraphs, length - paragraphs)
                    self.allocations[alloc] = pid
                    self.procs[pid].memory_segments.append(alloc)
                    return alloc
            return None
        finally:
            self.release_mutex(pid, MutexRank.MXMEMORY)

    def free_memory(self, pid: int, seg: tuple[int, int]) -> None:
        if self.allocations.get(seg) != pid:
            return
        del self.allocations[seg]
        if seg in self.procs[pid].memory_segments:
            self.procs[pid].memory_segments.remove(seg)
        self.free_blocks.append(seg)
        self.free_blocks.sort()
        merged: list[tuple[int, int]] = []
        for base, length in self.free_blocks:
            if merged and merged[-1][0] + merged[-1][1] == base:
                merged[-1] = (merged[-1][0], merged[-1][1] + length)
            else:
                merged.append((base, length))
        self.free_blocks = merged

    def flag_wait(self, pid: int, flag_id: int) -> bool:
        """RTM Function 132 (DEV_WAITFLAG): single-waiter flag wait."""
        if flag_id not in self.flags:
            raise ValueError(f"Invalid flag {flag_id}")
        if self.procs[pid].state not in (ProcState.RUN, ProcState.READY):
            return False
        if self.flags[flag_id] == FlagState.SET:
            self.flags[flag_id] = FlagState.RESET
            return True
        if self.flags[flag_id] == FlagState.WAIT:
            return False  # Single-waiter under-run/already-waited error (FFh in CCPM-86)
        self.flags[flag_id] = FlagState.WAIT
        self.flag_waiters[flag_id] = pid
        self.procs[pid].state = ProcState.WAIT_FLAG
        self.procs[pid].waiting_on_flag = flag_id
        if self.running_pid == pid:
            self.running_pid = None
        return True

    def flag_set(self, flag_id: int) -> bool:
        """RTM Function 133 (DEV_SETFLAG): wake single waiter or latch SET."""
        if flag_id not in self.flags:
            raise ValueError(f"Invalid flag {flag_id}")
        if self.flags[flag_id] == FlagState.SET:
            return False  # Overrun error (FFh in CCPM-86)
        waiter = self.flag_waiters[flag_id]
        if self.flags[flag_id] == FlagState.WAIT and waiter is not None:
            self.flags[flag_id] = FlagState.RESET
            self.flag_waiters[flag_id] = None
            wp = self.procs.get(waiter)
            if wp is not None and wp.state == ProcState.WAIT_FLAG:
                wp.waiting_on_flag = None
                wp.state = ProcState.READY
            return True
        self.flags[flag_id] = FlagState.SET
        return True

    def vc_write(self, pid: int, line: str) -> bool:
        """CIO virtual console write honoring DYNAMIC vs BUFFERED VCMODE."""
        p = self.procs[pid]
        if p.state not in (ProcState.RUN, ProcState.READY):
            return False
        vc = self.consoles[p.console_id]
        if p.console_id == self.active_console:
            if len(vc.spool) >= vc.buffer_cap:
                vc.spool.popleft()
            vc.spool.append(line)
            return True
        if vc.mode == VcMode.BUFFERED:
            if len(vc.spool) >= vc.buffer_cap:
                vc.spool.popleft()
                vc.dropped_lines += 1
            vc.spool.append(line)
            return True
        # DYNAMIC mode halts background writer cleanly until foreground switch
        p.state = ProcState.POLL
        if pid not in vc.suspended_writers:
            vc.suspended_writers.append(pid)
        if self.running_pid == pid:
            self.running_pid = None
        return False

    def switch_console(self, console_id: int) -> None:
        if console_id not in self.consoles:
            raise ValueError(f"Invalid virtual console {console_id}")
        self.active_console = console_id
        vc = self.consoles[console_id]
        while vc.suspended_writers:
            pid = vc.suspended_writers.pop(0)
            p = self.procs.get(pid)
            if p is not None and p.state == ProcState.POLL:
                p.state = ProcState.READY

    def abort_process(self, pid: int) -> int:
        """Esterel WATCHING / ABORT RSP: release all held MX* queues, flags, and memory deterministically."""
        p = self.procs.get(pid)
        if p is None or p.state == ProcState.TERM:
            return 0
        # Remove from any waiter queues
        if p.waiting_on_mutex is not None and pid in self.mutex_waiters[p.waiting_on_mutex]:
            self.mutex_waiters[p.waiting_on_mutex].remove(pid)
            p.waiting_on_mutex = None
        if p.waiting_on_flag is not None:
            fid = p.waiting_on_flag
            if self.flag_waiters.get(fid) == pid:
                self.flag_waiters[fid] = None
                self.flags[fid] = FlagState.RESET
            p.waiting_on_flag = None
        # Release all held mutexes in reverse rank order (rlsmx restart-from-head guarantee)
        released = 0
        for rank in sorted(list(p.held_mutexes), reverse=True):
            self.release_mutex(pid, rank)
            released += 1
        # Reclaim all allocated memory paragraphs
        for seg in list(p.memory_segments):
            self.free_memory(pid, seg)
        # Detach virtual console ownership if owned
        vc = self.consoles[p.console_id]
        if vc.owner_pid == pid:
            vc.owner_pid = None
        p.state = ProcState.TERM
        if self.running_pid == pid:
            self.running_pid = None
        return released

    def has_mutex_deadlock_cycle(self) -> bool:
        """Exact wait-for graph cycle detection over MX* queues."""
        graph: dict[int, int] = {}
        for pid, p in self.procs.items():
            if p.state == ProcState.WAIT_Q and p.waiting_on_mutex is not None:
                owner = self.mutex_owners[p.waiting_on_mutex]
                if owner is not None:
                    graph[pid] = owner
        for start in graph:
            seen: set[int] = set()
            cur: int | None = start
            while cur is not None and cur in graph:
                if cur in seen:
                    return True
                seen.add(cur)
                cur = graph.get(cur)
        return False

    def has_memory_overlap(self) -> bool:
        segs = sorted(self.allocations.keys())
        for i in range(len(segs)):
            b1, l1 = segs[i]
            if b1 < self.mem_start_para or (b1 + l1) > self.mem_end_para:
                return True
            if i + 1 < len(segs) and (b1 + l1) > segs[i + 1][0]:
                return True
        return False

    def step_tick(self) -> dict[str, Any]:
        """Execute one bounded synchronous kernel tick and update all Halbwachs observers."""
        self.tick += 1
        # 1. Decrement DELAY processes
        for p in self.procs.values():
            if p.state == ProcState.DELAY:
                p.delay_ticks = max(0, p.delay_ticks - 1)
                if p.delay_ticks == 0:
                    p.state = ProcState.READY

        # 2. Priority dispatch (lowest numeric priority wins; tie broken by pid)
        if self.running_pid is not None and self.procs[self.running_pid].state == ProcState.RUN:
            self.procs[self.running_pid].state = ProcState.READY
        ready = [p for p in self.procs.values() if p.state == ProcState.READY]
        if ready:
            ready.sort(key=lambda p: (p.priority, p.pid))
            chosen = ready[0]
            chosen.state = ProcState.RUN
            self.running_pid = chosen.pid
        else:
            self.running_pid = None

        # 3. Advance pre(x) unit delays
        prev_pid = self.pre_running_pid.step(self.running_pid)
        prev_vc = self.pre_active_vc.step(self.active_console)

        # 4. Evaluate Verification Wrapper B past-time invariants
        deadlock = self.has_mutex_deadlock_cycle()
        orphan_mx = any(
            owner is not None and self.procs[owner].state == ProcState.TERM
            for owner in self.mutex_owners.values()
        )
        mem_overlap = self.has_memory_overlap()
        vc_overflow = any(len(vc.spool) > vc.buffer_cap for vc in self.consoles.values())

        self.obs_never_deadlock.observe(deadlock, self.tick)
        self.obs_never_orphan_mutex.observe(orphan_mx, self.tick)
        self.obs_never_mem_overlap.observe(mem_overlap, self.tick)
        self.obs_never_vc_overflow.observe(vc_overflow, self.tick)
        self.obs_since_vc0_attached.observe(
            self.consoles[0].owner_pid is not None,
            self.consoles[0].owner_pid is not None and self.tick == 1,
        )

        return {
            "tick": self.tick,
            "running_pid": self.running_pid,
            "prev_running_pid": prev_pid,
            "active_console": self.active_console,
            "prev_console": prev_vc,
            "all_invariants_ok": self.all_invariants_ok(),
        }

    def all_invariants_ok(self) -> bool:
        return (
            self.obs_never_deadlock.ok
            and self.obs_never_orphan_mutex.ok
            and self.obs_never_mem_overlap.ok
            and self.obs_never_vc_overflow.ok
        )


def run_deterministic_lockstep(ops: int = 1000, seed: int = 20261227) -> dict[str, Any]:
    """Run two independent HalbwachsCcpmKernel instances in lockstep over `ops` operations."""
    k1 = HalbwachsCcpmKernel(enforce_lock_order=True)
    k2 = HalbwachsCcpmKernel(enforce_lock_order=True)
    rng = random.Random(seed)
    ranks = list(MutexRank)

    pids_a = [k1.create_process(f"P{i}", priority=190 + (i % 12), console_id=i % 4) for i in range(8)]
    pids_b = [k2.create_process(f"P{i}", priority=190 + (i % 12), console_id=i % 4) for i in range(8)]
    assert pids_a == pids_b

    divergences = 0
    order_rejections = 0
    aborts_executed = 0

    for step in range(ops):
        op = rng.choice(("acq", "rel", "alloc", "flag_w", "flag_s", "vc_w", "vc_sw", "abort", "tick"))
        pid = rng.choice(pids_a)
        r1 = r2 = None

        if op == "acq":
            rk = rng.choice(ranks)
            for k_idx, k in enumerate((k1, k2)):
                try:
                    val = k.acquire_mutex(pid, rk)
                except LockOrderViolation:
                    val = "LOCK_ORDER_REJECT"
                    if k_idx == 0:
                        order_rejections += 1
                if k_idx == 0:
                    r1 = val
                else:
                    r2 = val
        elif op == "rel":
            rk = rng.choice(ranks)
            k1.release_mutex(pid, rk)
            k2.release_mutex(pid, rk)
        elif op == "alloc":
            sz = rng.randint(16, 128)
            for k_idx, k in enumerate((k1, k2)):
                try:
                    val = k.alloc_memory(pid, sz)
                except LockOrderViolation:
                    val = "LOCK_ORDER_REJECT"
                    if k_idx == 0:
                        order_rejections += 1
                if k_idx == 0:
                    r1 = val
                else:
                    r2 = val
        elif op == "flag_w":
            fid = rng.randint(0, 7)
            r1 = k1.flag_wait(pid, fid)
            r2 = k2.flag_wait(pid, fid)
        elif op == "flag_s":
            fid = rng.randint(0, 7)
            r1 = k1.flag_set(fid)
            r2 = k2.flag_set(fid)
        elif op == "vc_w":
            msg = f"tick-{step}-p{pid}"
            r1 = k1.vc_write(pid, msg)
            r2 = k2.vc_write(pid, msg)
        elif op == "vc_sw":
            vc = rng.randint(0, 3)
            k1.switch_console(vc)
            k2.switch_console(vc)
        elif op == "abort" and step % 40 == 0:
            r1 = k1.abort_process(pid)
            r2 = k2.abort_process(pid)
            aborts_executed += 1
            # Respawn replacement to keep steady workload
            np1 = k1.create_process(f"R{step % 99}", priority=195, console_id=step % 4)
            np2 = k2.create_process(f"R{step % 99}", priority=195, console_id=step % 4)
            pids_a.append(np1)
            pids_b.append(np2)
        else:
            r1 = k1.step_tick()
            r2 = k2.step_tick()

        s1 = k1.step_tick()
        s2 = k2.step_tick()
        if r1 != r2 or s1 != s2:
            divergences += 1

    payload = {
        "contract": KERNEL_MODEL_CONTRACT,
        "ops": ops,
        "seed": seed,
        "divergences": divergences,
        "order_rejections_caught": order_rejections,
        "aborts_executed": aborts_executed,
        "all_invariants_ok": bool(k1.all_invariants_ok() and k2.all_invariants_ok()),
        "observers": {
            "never_deadlock": k1.obs_never_deadlock.ok,
            "never_orphan_mutex": k1.obs_never_orphan_mutex.ok,
            "never_mem_overlap": k1.obs_never_mem_overlap.ok,
            "never_vc_overflow": k1.obs_never_vc_overflow.ok,
        },
    }
    payload["receipt_sha384"] = hashlib.sha384(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return payload
