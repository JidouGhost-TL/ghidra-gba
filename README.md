# ghidra-gba

Clean-room **Ghidra 12** extension for **Game Boy Advance (ARM7TDMI)** cartridge ROMs: auto-detecting ROM loader, complete GBA memory map & MMIO register labels, bank-aligned multi-cart `crt0` detector, BIOS SWI annotator, two-pass ARM/Thumb CDL & trace execution-evidence seeder, and headless `functions.tsv` + decompilation exporter.

Part of the [**gbakit**](https://github.com/JidouGhost-TL/gbakit) ecosystem. No ROMs are included; use cartridge dumps you are entitled to use.

## Community & Support

Discuss Game Boy Advance reverse engineering, report bugs, or get help with your own project: [Join our Discord](https://discord.gg/khwxFSVNrS) (`https://discord.gg/khwxFSVNrS`).

## Features

- **`GbaRomLoader`** (`AbstractLibrarySupportLoader`):
  - Auto-detects GBA cartridge ROMs via the 156-byte boot logo (`0x04..0x9F`), fixed byte `0x96` (`0xB2`), and header complement checksum (`0xBD`), selecting `ARM:LE:32:v4t` (`default`).
  - Maps the complete GBA memory layout:
    - `EWRAM` (`0x02000000`, 256 KiB, RWX)
    - `IWRAM` (`0x03000000`, 32 KiB, RWX)
    - `IO_MMIO` (`0x04000000`, 1 KiB, RW, volatile)
    - `PALETTE_RAM` (`0x05000000`, 1 KiB, RW)
    - `VRAM` (`0x06000000`, 96 KiB, RW)
    - `OAM` (`0x07000000`, 1 KiB, RW)
    - `ROM` (`0x08000000`, ROM bytes, RX)
    - `SRAM` (`0x0E000000`, 64 KiB, RW)
  - Pre-labels **104** canonical GBA MMIO/video/DMA/timer/sound/SIO/keypad/interrupt registers (`REG_DISPCNT`, `REG_DISPSTAT`, `REG_VCOUNT`, `REG_BG0CNT..BG3CNT`, `REG_SOUNDCNT_L/H/X`, `REG_FIFO_A/B`, `REG_DMA0..3`, `REG_TM0..3`, `REG_KEYINPUT`, `REG_IE/IF/IME`, etc.).
  - Parses and comments the 192-byte cartridge header at `0x08000000`.
  - Always seeds the primary ARM `crt0` at `0x08000000` (`TMode=0`, `gba_rom_entry`) and auto-detects bank-aligned multi-cart secondary `crt0` entries (`>= 0x10000`, 64 KiB step).
- **`GbaBiosSwiAnalyzer`** (`AbstractAnalyzer`):
  - Scans decoded ARM and Thumb `swi` / `svc` instructions and annotates all canonical GBA BIOS SWI calls (`0x00` `SoftReset` .. `0x2A` `SoundGetJumpList`, including `VBlankIntrWait`, `Div`, `CpuSet`, `CpuFastSet`, `LZ77UnCompWram`, `LZ77UnCompVram`, `HuffUnComp`, `RLUnCompWram`, `RLUnCompVram`) with EOL comments, analysis bookmarks, and non-primary `GBA_BIOS` labels.
- **`GbaCdlSeedAnalyzer` & `SeedGbaCdlScript.java`**:
  - Two-pass `TMode` ARM/Thumb execution-evidence seeder supporting both TSV PC lists (`address_hex \t arm|thumb [\t label]`) and unified `.cdl` / `.cdl.gz` bitmasks (`CDL_CODE=0x01`, stripping an optional 9-byte `CDLv2` header) without `ContextChangeException`, skipping addresses inside `>= 64 B` `0x00`/`0xFF` padding runs.
- **`GbaPaddingClipper` & `ExportGbaDecomp.java`**:
  - Atomically exports exact non-contiguous `func.getBody()` ranges to `functions.tsv` — clipping any `>= 64 B` contiguous `0x00` (`andeq r0, r0, r0` slide) or `0xFF` ROM padding run while preserving short `< 64 B` literal pools — before running a time-capped `decompiled.c.gz` + `decomp_meta.json` export.

## Requirements

- Ghidra **12.1.3**
- JDK **21**

## Build & Install

```sh
GHIDRA_INSTALL_DIR=/path/to/ghidra_12.1.3_PUBLIC ./build.sh buildExtension test
```

The extension ZIP is written to `dist/ghidra_12.1.3_PUBLIC_*_ghidra-gba.zip`.

In Ghidra: **File → Install Extensions…**, click **+**, select the built ZIP, enable `ghidra-gba`, and restart Ghidra.

## Headless Usage

Once installed in your Ghidra user extensions directory, `GbaRomLoader` is selected automatically for valid GBA ROMs (no `-loader BinaryLoader` required):

```sh
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.1.3_PUBLIC
export GHIDRA_HEADLESS_MAXMEM=4G
$GHIDRA_INSTALL_DIR/support/analyzeHeadless <proj_dir> <project_name> \
  -import game.gba \
  -preScript SeedGbaCdlScript.java game.cdl.gz \
  -postScript ExportGbaDecomp.java out/decompiled.c.gz out/decomp_meta.json 15 240 out/functions.tsv
```

> **Heap note (Ghidra 12.1.3):** Set `GHIDRA_HEADLESS_MAXMEM` (not `MAXMEM`) when analyzing large 16–32 MiB ROMs so `analyzeHeadless` does not default to a 2 GiB heap.

In the GUI, you can also configure `.cdl`, `.cdl.gz`, or `.tsv` seed paths directly under **Analysis Options → GBA CDL/Trace Execution Evidence**.

## License

Dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
