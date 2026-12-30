# Ablation FlexOS Static Reverse-Engineering Suite

`ablation.flexos` parses Digital Research FlexOS 286/386 and IBM 4690 binary formats using Python's standard library only, without mounting images or executing target code. Every parser enforces strict bounds checks, overflow guards, and read-only access over plain files, ISO9660 images (`iso::member`), ZIP archives (`zip::member`), and nested ZIP containers (`zip::inner.zip::member`).

## Modules

| Module | Format Scope | Core Capabilities |
| :--- | :--- | :--- |
| `cmd286.py` | FlexOS `.286` / `.SRL` | 128-byte header, group descriptors, relocations, RLL/SRL tables, flat-32 variant, fast-load detection |
| `dat.py` | IBM 4690 `.DAT` | Seekable streaming parser for `0x98765432` and `0x98765AA5` archives, fail-closed safe extraction |
| `coff386.py` | 1987 FlexOS 386 COFF | `0x014C` `FILHDR`, 36-byte `EXTHDR` (`0x01C0` Fast Load + `res` + `stk_size`), sections, relocations, symbols/strings, Theorem `T6` 4 KiB page-alignment verification |
| `sym.py` | DRI `.SYM` | `LABELS` / `VARIABLES` segment parser, 6-category kernel taxonomy classifier (`mmu_paging`, `v86_dae`, `isr_asr_sched`, `evb_swi`, `sasid_debug`, `security_net_pipe_wm`), deterministic two-version diff engine |
| `imd.py` | ImageDisk `.IMD` v1.18 + FAT12 | ASCII comment header, all 9 sector modes (`0..8`), optional cylinder/head maps, BPB geometry, `0x55AA` vs `DRI 5.0` `0x0000` boot-signature classifier, non-mounting FAT12 walker and traversal-guarded extractor |
| `omf86.py` | Intel OMF-86 `.OBJ` & DRI `LIB-86` `.L86` | Record walker (`0x80`..`0xC6`) with checksum verification, segment/group/public/external decoding, and `0xA4` `LIBHED` (`0xA6`/`0xA8`/`0xAA`) embedded-module inventory |
| `tac.py` | MetaWare High C `.TAC` & `POSTLINK` `.286` | `.TAC` 48-byte preamble and entropy forensic classifier (`1.TAC`, `SMALL..OVERLAYS.TAC`, `UTILS.TAC`) plus `POSTLINK` enhanced `.286` fast-load detector |
| `cli.py` | CLI & Inventory | Subcommand interface (`python3 -m ablation.flexos` and `ablation flexos`) with recursive directory, ISO9660, and ZIP format census |

## CLI Reference

Run commands through `python3 -m ablation.flexos <subcommand>` or `ablation flexos <subcommand>`.

### FlexOS `.286`, `.DAT`, and `.386` PE32

```bash
python3 -m ablation.flexos info <path-or-archive::member> [--full]
python3 -m ablation.flexos sections <path-or-archive::member>
python3 -m ablation.flexos fixups <path-or-archive::member> [--limit N]
python3 -m ablation.flexos symbols <path-or-archive::member>
python3 -m ablation.flexos disassemble <path-or-archive::member> [--start HEX] [--length HEX] [--limit N]
python3 -m ablation.flexos dat-info <path-or-iso::member> [--no-members]
python3 -m ablation.flexos dat-extract <path-or-iso::member> <output_dir> [--overwrite] [--skip-compressed] [--max-output BYTES] [--max-files N]
python3 -m ablation.flexos pe386-info <path-or-archive::member>
```

### Extended FlexOS 386/286 Parsers

```bash
# 1987 FlexOS 386 COFF and Theorem T6 fast-load page alignment
python3 -m ablation.flexos coff386-info <zip::inner.zip::coff_tls/csid.386> [--full]

# DRI .SYM symbol inspection, taxonomy filter, and cross-release diff
python3 -m ablation.flexos sym-info <zip::FLEX386.SYM> [--category mmu_paging] [--limit 50] [--no-entries]
python3 -m ablation.flexos sym-diff <old.sym> <new.sym> [--full]

# ImageDisk .IMD v1.18 inspection, non-mounting FAT12 listing, and safe extraction
python3 -m ablation.flexos imd-info <zip::386SBK5.IMD> [--tracks]
python3 -m ablation.flexos imd-ls <zip::386PTK1.IMD> [--include-dirs]
python3 -m ablation.flexos imd-extract <zip::1.3_UPD2.IMD> <output_dir> [--overwrite] [--max-output BYTES] [--max-files N]

# Intel OMF-86 .OBJ and DRI LIB-86 .L86 inspection
python3 -m ablation.flexos omf-info <zip::386DAE.ZIP::de_objs/em386.obj> [--full] [--strict-checksums]
python3 -m ablation.flexos l86-info <zip::386DAE.ZIP::de_lib/felib.l86> [--full] [--strict-checksums]

# MetaWare High C .TAC container classification and POSTLINK .286 fast-load detection
python3 -m ablation.flexos tac-info <zip::HIC2.ZIP::small.tac>
python3 -m ablation.flexos tac-info <zip::HIC1.ZIP::hc.286> --postlink

# Non-mounting census of a directory, ISO9660 image, or ZIP archive
python3 -m ablation.flexos inventory <target_path> [--include-other]
```

## Safety and Verification

All extractors (`dat-extract`, `imd-extract`) reject path traversal (`..`, absolute paths, drive prefixes, control characters), reject symlink output targets or parent directories, enforce `max_output` and `max_files` caps, detect cyclic FAT12 cluster chains, and fail closed on opaque compressed `.DAT` streams unless `--skip-compressed` is passed.

Run the full test suite and bytecode check from the repository root:

```bash
python3 -m py_compile ablation/flexos/*.py
/home/cowboy/security-tools/bin/pytest tests/test_flexos*.py -q
```
