# Concurrent CP/M-86 1.0 Module (`ablation.ccpm86`)

Clean-room static reverse-engineering, ephemeral Intel VT-x real-mode emulation, and Halbwachs formal verification package for 1982 Digital Research Concurrent CP/M-86 1.0 floppy archives (`.IMD`), CP/M-86 filesystems, 128-byte `.CMD`/`.SYS` executables, and `CCPM.SYS` kernel internals.

## Architecture & Pure-Stdlib Core

```text
  .IMD Floppy (read-only) -> imd.py -> cpmfs.py -> cmd86.py -> sysdat.py (SYSDAT + 6 mods + 13 RSPs)
                                                          |-> help_pfk.py (HELP.HLP / DATA.PFK / $n$.SUP)
                                                          |-> disasm.py (16-bit x86 + direct/stub INT E0h)
                                                          |-> kvm_boot.py (ephemeral VT-x QEMU + QMP proof)
                                                          |-> kernel_model.py + formal_verify.py (T1..T8)
```

- **Pure-stdlib parsers:** `imd.py`, `cpmfs.py`, `cmd86.py`, `sysdat.py`, `help_pfk.py`, `kvm_boot.py`, `kernel_model.py`, and `cli.py` use Python's standard library only.
- **Optional RE & Formal Engines:** `disasm.py` uses `capstone` (`CS_MODE_16`); `formal_verify.py` uses `sympy` and `z3`.
- **Copyright & Host-Safety Firewalls:** `imd_to_raw_disk` and `extract_cpm86_fs` refuse output paths inside any `.git` repository (`assert_not_inside_git_repo`). `kvm_boot.py` enforces `-snapshot -no-reboot -nic none`, blocks `/dev/nvme*`/`/dev/sd*`/`/boot`, verifies pre/post host `/boot` SHA-256 invariance, and stamps SeaBIOS `0x55AA` and the 15-byte `SS:SP = 1B00:0FF0` stack-precondition shim strictly on ephemeral `/tmp` copies.

## CLI Invocations (`ablation ccpm86` / `python3 -m ablation.ccpm86`)

| Subcommand | Description |
| :--- | :--- |
| `ablation ccpm86 imd-info <file.imd> [--tracks]` | Inspect ImageDisk geometry, modes, boot signature, and raw SHA-256 |
| `ablation ccpm86 fs-list <file.imd\|raw.img>` | List CP/M-86 directory entries, blocks, attributes, and Track 0 boot bounds |
| `ablation ccpm86 fs-extract <disk> --out <dir>` | Safely extract CP/M-86 files and Track 0 outside any git repository |
| `ablation ccpm86 cmd-info <file.cmd> [--analyze]` | Parse 128-byte CP/M-86 group header and optional Capstone `INT E0h` call graph |
| `ablation ccpm86 kernel-map <CCPM.SYS\|disk1.imd> [--all-syscalls] [--disasm-summary]` | Dissect `SYSDAT`, 6 modules (`SUP`/`RTM`/`MEM`/`CIO`/`BDOS`/`XIOS`), 256-slot `INT E0h` table, 4 `MX*` queues, 3 system PDs, and 13 linked RSPs |
| `ablation ccpm86 corpus-audit <disk1.imd> <disk2.imd>` | Run full 2-disk read-only static audit (`28` files, `21` `.CMD` call graphs, `HELP.HLP`, `DATA.PFK`) |
| `ablation ccpm86 kvm-boot <disk1.imd> [--disk-b <disk2.imd>] [--smoke] [--capture-dir <dir>]` | Boot in ephemeral Intel VT-x QEMU real mode, capture VGA `0xB8000` and PPM screendumps, switch virtual consoles via `Ctrl+Keypad 0..2`, and emit a SHA-384 receipt |
| `ablation ccpm86 verify-proofs [--ops 1000] [--seed 20261227]` | Execute all 8 SymPy/Z3 theorems (`T1`-`T8`) and the 1,000-op Halbwachs lockstep proof |

## Verified Results & Scope Boundaries

- **Kernel Map (`CCPM.SYS`, `94,208 B`, `0050h..1742h`, `95,264 B` fixed RAM):** `6` resident modules (`SUP`, `RTM`, `MEM`, `CIO`, `BDOS`, `XIOS Version of 8/27/82`), `256` routing slots (`110` active incl. `6` masked `NET` calls under `043Fh`), `4` mutex queues (`MXLoad`, `MXcli`, `MXmemory`, `MXdisk`), `3` built-in system PDs (`Init`, `Idle`, `Tick`), and `13` linked RSPs (`VOUT0..3`, `Tmp0..3`, `PIN`, `DSKRESET`, `DIR`, `CLOCK`, `ABORT`).
- **Transient `.CMD` Corpus (`21` Disk 2 Utilities):** `5` direct `ASM86` binaries and `16` `PL/M-86`/runtime-stub binaries yielding `46` unique recovered `INT E0h` syscalls.
- **Formal Proofs (`docs/papers/ccpm86-1.0/`):** `8/8` SymPy/Z3 theorems proved with `0` symbolic residual and `0` divergences across `1,000` Halbwachs lockstep operations (`SHA384SUMS.txt` sealed).
- **Live VT-x Boot & Emulation Limit:** Boots live in 16-bit Real Mode (`CR0 PE=0, PG=0`, `IVT INT E0h = 0050:01BF`, `0A>`, `639 KiB` RAM, `192 KiB` RAM disk, live 60 Hz clock, `Console=0/1/2` switching). Direct `XIOS` 160 KiB 8-sector uPD765 FDC directory reads return blank buffers under QEMU `isa-fdc` (`144/288/120` profiles only), documented as an explicit hardware-emulation boundary.

## Verification Commands

```bash
cd /home/cowboy/research/ablation
/home/cowboy/security-tools/bin/python3 -m pytest tests/test_ccpm86.py tests/test_flexos_4690.py -v
cd docs/papers/ccpm86-1.0 && /home/cowboy/security-tools/bin/python3 verify_proof_packet.py && sha384sum -c SHA384SUMS.txt
```

## Constitutional Invariants

`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`.
