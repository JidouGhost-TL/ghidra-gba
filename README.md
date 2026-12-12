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
- **`GbaThumbSwitchAnalyzer`** (`AbstractAnalyzer`, new in `v0.2.0`):
  - Recovers inline Thumb switch-table dispatchers strictly from already-disassembled code across the three empirical GBA compiler idioms:
    - GCC / `agbcc` 5-instruction 32-bit pointer tables (`lsls; ldr [pc]; adds; ldr; mov pc`)
    - GCC 3.x fused 4-instruction 32-bit pointer tables (`ldr [pc]; lsls; ldr [rS, rZ]; mov pc`)
    - ARM ADS / SDT 8-bit PC-relative byte-offset tables (`adr; ldrb; lsls #1; add pc`)
  - Bound-checks case counts from preceding `cmp` + `bhi`/`bcs`/`bgt`/`bge` (or inverted `bls`/`ble`/`bcc`/`blt` + `b`) guards, validates targets against the enclosing ROM block and padding-run guards, types jump tables, wires `COMPUTED_JUMP` references, and writes Ghidra `JumpTable` overrides.
- **`GbaVeneerAnalyzer`** (`AbstractAnalyzer`, new in `v0.2.0`):
  - Labels GCC 4-byte-nop (`bx rN; nop`), packed 2-byte Thumb, and ARM 4-byte `__call_via_rX` indirect-call veneers.
  - Resolves SN Systems ProDG Thumb long-branch veneers (`push {r0}; ldr r0, [pc, #8]; mov ip, r0; pop {r0}; bx ip`), typing the literal target pointer, wiring jump references, and linking ROM targets as thunks.
- **`GbaRuntimeLibraryAnalyzer`** (`AbstractAnalyzer`, updated in `v0.3.0`):
  - Auto-labels canonical `libagbsyscall.a` Thumb (`swi #N; bx lr`) and ARM (`swi #N<<16; bx lr`, including Thumb-to-ARM `bx pc; nop` interworking stubs) BIOS SWI veneer thunks (`SoftReset`..`SoundGetJumpList`, including `VBlankIntrWait`, `Div`, `Sqrt`, `CpuSet`, `CpuFastSet`, `BgAffineSet`, `ObjAffineSet`, `LZ77UnCompWram`, `LZ77UnCompVram`, `HuffUnComp`, `RLUnCompWram`, `RLUnCompVram`), `libgcc` Thumb/ARM div/mod, `newlib` `memcpy`/`memset`, and ARM ADS `__rt_*` + `__cpp_initialize__aeabi_`.
- **`GbaAssetMapImporter`, `GbaAssetMapAnalyzer` & `ImportGbaAssetMapScript.java`** (new in `v0.3.0`):
  - Imports `gbakit` `.asset-map.json` and `.asset-map.json.gz` (`formatkit.asset-map.v1`) files produced by `gbakit map generate`.
  - Maps ROM offsets to `0x08000000 + offset`, creates bookmarks, plate comments, and `asset_<format>_<offset>` symbols, and defines non-code asset ranges as typed byte arrays (safely clearing bogus speculative non-entry disassembly so Ghidra does not mis-disassemble compressed graphics, palettes, or audio banks).
- **`GbaCallbackTableAnalyzer`** (`AbstractAnalyzer`, new in `v0.3.0`):
  - Scans unanalyzed 4-byte-aligned ROM data regions (skipping header, existing code, defined data, padding runs, and annotated `gbakit` non-code assets) for contiguous runs of `>= 4` valid ROM code pointers (`0x08000000..0x09FFFFFF`) targeting validated Thumb (`PUSH {..., lr}` `0xB5xx`) or ARM (`STMFD sp!, {..., lr}` `0xE92D4xxx` / `STR lr, [sp, #-4]!`) function prologues.
  - Labels confirmed tables as `cb_table_<addr>`, types entries as 32-bit pointers, and disassembles + creates functions at newly discovered callback targets.
- **`GbaSoundEngineAnalyzer`** (`AbstractAnalyzer`, new in `v0.3.0`):
  - Detects and annotates 4-byte-aligned M4A/Sappy `"Smsh"` (`0x68736D53`) `SoundInfo.ident` literal-pool markers referenced by decoded instructions, labels `SOUND_INFO_PTR` (`0x03007FF0`) when confirmed, and classifies referencing routines (`m4aSoundMain`, `m4aSoundVSync`, `m4aSoundInit`, `m4aSoundVSyncOff`, `m4aSoundVSyncOn`) with zero false positives.
- **`GbaO0FrameAnalyzer`** (`AbstractAnalyzer`, new in `v0.2.0`):
  - Recognizes unoptimized (`-O0`) Thumb frame-pointer prologues (`push {r7, lr}; mov r7, sp`) in already-disassembled code and creates clean function boundaries without re-enabling speculative scanning.
- **`GbaCdlSeedAnalyzer` & `SeedGbaCdlScript.java`**:
  - Two-pass `TMode` ARM/Thumb execution-evidence seeder supporting both TSV PC lists (`address_hex \t arm|thumb [\t label]`) and unified `.cdl` / `.cdl.gz` bitmasks (`CDL_CODE=0x01`, stripping an optional 9-byte `CDLv2` header) without `ContextChangeException`, skipping addresses inside `>= 64 B` `0x00`/`0xFF` padding runs.
- **`GbaPaddingClipper` & `ExportGbaDecomp.java`**:
  - Atomically exports exact non-contiguous `func.getBody()` ranges to `functions.tsv` — clipping any `>= 64 B` contiguous `0x00` (`andeq r0, r0, r0` slide) or `0xFF` ROM padding run while preserving short `< 64 B` literal pools — before running a time-capped `decompiled.c.gz` + `decomp_meta.json` export.

## Empirical Headless A/B Benchmark (`v0.1.2` vs `v0.2.0`)

Static-only Ghidra 12.1.3 headless runs (`GHIDRA_HEADLESS_MAXMEM=4G`, no CDL seeds, speculative analyzers disabled) across four compiler families:

| Game Code | Compiler Family | Version | Functions | `code_static` (B) | Switches | `__call_via_rX` | ProDG Veneers | BIOS / Runtime | `-O0` Frames |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `AMTE` | `agbcc` (GCC 2.95) | `v0.1.2` | 2,088 | 250,190 | 235 | 0 | 0 | 0 / 0 | 0 |
| `AMTE` | `agbcc` (GCC 2.95) | `v0.2.0` | **2,094** | **253,754** | **236** | **15** | 0 | **2 / 5** | 0 |
| `AJJE` | SN Systems ProDG | `v0.1.2` | 284 | 29,256 | 22 | 0 | 0 | 0 / 0 | 0 |
| `AJJE` | SN Systems ProDG | `v0.2.0` | 284 | 29,256 | 22 | **15** | **7** | **3 / 7** | 0 |
| `BG3E` | ARM ADS 1.x C++ | `v0.1.2` | 359 | 32,940 | 0 | 0 | 0 | 0 / 0 | 0 |
| `BG3E` | ARM ADS 1.x C++ | `v0.2.0` | 359 | 32,940 | 0 | **8** | 0 | **0 / 3** | 0 |
| `BPTE` | `agbcc` (`-O0`) | `v0.1.2` | 185 | 36,382 | 20 | 0 | 0 | 0 / 0 | 17 |
| `BPTE` | `agbcc` (`-O0`) | `v0.2.0` | **194** | **37,368** | 20 | **15** | 0 | **3 / 4** | **26** |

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
  -preScript ImportGbaAssetMapScript.java game.asset-map.json.gz \
  -preScript SeedGbaCdlScript.java game.cdl.gz \
  -postScript ExportGbaDecomp.java out/decompiled.c.gz out/decomp_meta.json 15 240 out/functions.tsv
```

> **Heap note (Ghidra 12.1.3):** Set `GHIDRA_HEADLESS_MAXMEM` (not `MAXMEM`) when analyzing large 16–32 MiB ROMs so `analyzeHeadless` does not default to a 2 GiB heap.

In the GUI, you can also configure `.asset-map.json[.gz]` paths under **Analysis Options → GBA gbakit Asset-Map Importer** and `.cdl`/`.cdl.gz`/`.tsv` seed paths under **Analysis Options → GBA CDL/Trace Execution Evidence**.

## License

Dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
