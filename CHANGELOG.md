# Changelog

All notable changes to `ghidra-gba` are documented in this file.

## [0.3.0] - 2026-12-12

### Added
- **`gbakit` Asset-Map Importer** (`GbaAssetMapImporter`, `GbaAssetMapAnalyzer`, `ImportGbaAssetMapScript.java`):
  - Parses `formatkit.asset-map.v1` `.asset-map.json` and `.asset-map.json.gz` files produced by `gbakit map generate` (using Ghidra's bundled Gson).
  - Maps ROM offsets to `0x08000000 + offset`, creates analysis bookmarks, plate comments, and `asset_<format>_<offset>` symbols, and marks non-code asset ranges as typed byte arrays (safely clearing bogus speculative non-entry disassembly).
- **Pointer-Table Callback & Handler Recovery Analyzer** (`GbaCallbackTableAnalyzer`):
  - Scans aligned ROM data regions (skipping header, existing code, defined data, padding runs, and annotated `gbakit` non-code assets) for contiguous runs of `>= 4` valid ROM code pointers (`0x08000000..0x09FFFFFF`) targeting validated Thumb (`PUSH {..., lr}` `0xB5xx`) or ARM (`STMFD sp!, {..., lr}` `0xE92D4xxx` / `STR lr, [sp, #-4]!`) function prologues.
  - Labels tables as `cb_table_<addr>`, types entries as 32-bit pointers, and disassembles + creates functions at newly discovered callback targets.
- **M4A / Sappy Sound Engine Signature Analyzer** (`GbaSoundEngineAnalyzer`):
  - Detects and annotates 4-byte-aligned `"Smsh"` (`0x68736D53`) `SoundInfo.ident` literal-pool constants actively referenced by decoded instructions, labels `SOUND_INFO_PTR` (`0x03007FF0`), and classifies `m4aSoundMain`, `m4aSoundVSync`, `m4aSoundInit`, `m4aSoundVSyncOff`, and `m4aSoundVSyncOn` with zero false positives.
- **ARM BIOS SWI Veneer Thunk Detection** in `GbaRuntimeLibraryAnalyzer`:
  - Extends `matchBiosSwiWrapper` to recognize 8-byte ARM `swi #(N << 16); bx lr` and `swi #N; bx lr` stubs (plus 4-byte Thumb-to-ARM `bx pc; nop` interworking prefixes) in addition to 4-byte Thumb `swi #N; bx lr` veneers.

## [0.2.0] - 2026-12-01

### Added
- Compiler-tuned GBA analyzers: `GbaThumbSwitchAnalyzer`, `GbaVeneerAnalyzer`, `GbaRuntimeLibraryAnalyzer`, and `GbaO0FrameAnalyzer`.

## [0.1.2] - 2026-11-30

### Added
- Cartridge header data protection (`0x08000004..0x080000BF`) and default disabling of speculative Ghidra analyzers.

## [0.1.1] - 2026-11-28

### Added
- `GbaPaddingClipper` (`>= 64 B` `0x00`/`0xFF` padding clip guard for `andeq` slides).

## [0.1.0] - 2026-11-27

### Added
- Initial release: `GbaRomLoader`, 104 MMIO register labels, multi-cart `crt0` detector, `GbaBiosSwiAnalyzer`, `GbaCdlSeedAnalyzer`, `SeedGbaCdlScript.java`, and `ExportGbaDecomp.java`.
