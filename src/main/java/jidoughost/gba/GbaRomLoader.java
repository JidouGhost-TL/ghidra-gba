// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.AbstractLibrarySupportLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.framework.options.Options;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Game Boy Advance (GBA) cartridge ROM loader for Ghidra 12.
 *
 * <p>Auto-detects GBA ROM images by verifying the 156-byte boot logo (0x04..0x9F),
 * fixed byte 0x96 (0xB2), and header complement checksum (0xBD). Maps the complete
 * GBA address space, labels canonical MMIO/video registers, annotates the 192-byte
 * cartridge header, seeds the primary ARM crt0 entry at 0x08000000, and auto-detects
 * bank-aligned multi-cart secondary crt0 entries.
 */
public class GbaRomLoader extends AbstractLibrarySupportLoader {

    public static final String NAME = "Game Boy Advance ROM";
    public static final String LANG_ID = "ARM:LE:32:v4t";
    public static final String COMPILER_SPEC = "default";
    public static final String OPTIONS_CATEGORY = "GBA";

    /** Start offset (relative to cartridge base) of protected non-code header data. */
    public static final int HEADER_DATA_OFFSET = GbaHardware.LOGO_OFFSET; // 0x04
    /** Byte length of protected non-code header data (0x04..0xBF inclusive = 188 bytes). */
    public static final int HEADER_DATA_LENGTH = GbaHardware.HEADER_SIZE - GbaHardware.LOGO_OFFSET; // 0xBC

    /** Typed byte-array segments covering 0x04..0xBF contiguously to prevent header/logo disassembly. */
    public record HeaderFieldSpan(int offset, int length, String label) {
    }

    public static final List<HeaderFieldSpan> HEADER_DATA_SPANS = List.of(
        new HeaderFieldSpan(GbaHardware.LOGO_OFFSET, GbaHardware.LOGO_LENGTH, "gba_hdr_logo"),
        new HeaderFieldSpan(GbaHardware.TITLE_OFFSET, GbaHardware.TITLE_LENGTH, "gba_hdr_title"),
        new HeaderFieldSpan(GbaHardware.GAME_CODE_OFFSET, GbaHardware.GAME_CODE_LENGTH, "gba_hdr_game_code"),
        new HeaderFieldSpan(GbaHardware.MAKER_CODE_OFFSET, GbaHardware.MAKER_CODE_LENGTH, "gba_hdr_maker_code"),
        new HeaderFieldSpan(GbaHardware.FIXED_VALUE_OFFSET, 1, "gba_hdr_fixed_96"),
        new HeaderFieldSpan(GbaHardware.UNIT_CODE_OFFSET, 1, "gba_hdr_unit_code"),
        new HeaderFieldSpan(GbaHardware.DEVICE_TYPE_OFFSET, 1, "gba_hdr_device_type"),
        new HeaderFieldSpan(0xB5, 7, "gba_hdr_reserved_b5"),
        new HeaderFieldSpan(GbaHardware.SOFTWARE_VERSION_OFFSET, 1, "gba_hdr_version"),
        new HeaderFieldSpan(GbaHardware.HEADER_CHECKSUM_OFFSET, 1, "gba_hdr_checksum"),
        new HeaderFieldSpan(0xBE, 2, "gba_hdr_reserved_be")
    );

    /**
     * Speculative Ghidra analyzers disabled by default on GBA ROMs to prevent
     * false-positive disassembly of compressed graphics, audio banks, and asset tables.
     */
    public static final List<String> SPECULATIVE_ANALYZERS = List.of(
        "Function Start Pre Search",
        "Function Start Search",
        "Function Start Search After Code",
        "Function Start Search After Data",
        "ARM Constant Reference Analyzer",
        "Aggressive Instruction Finder",
        "ARM Aggressive Instruction Finder"
    );

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
        List<LoadSpec> specs = new ArrayList<>();
        long len = provider.length();
        if (len < GbaHardware.HEADER_SIZE || len > GbaHardware.ROM_MAX_SIZE * 2L) {
            return specs;
        }
        byte[] hdrBytes = provider.readBytes(0, GbaHardware.HEADER_SIZE);
        GbaHardware.Header hdr = GbaHardware.parseHeader(hdrBytes);
        if (!hdr.isValidGbaHeader()) {
            return specs;
        }
        specs.add(new LoadSpec(
            this,
            GbaHardware.ROM_BASE,
            new LanguageCompilerSpecPair(LANG_ID, COMPILER_SPEC),
            true
        ));
        return specs;
    }

    @Override
    protected void load(Program program, ImporterSettings settings) throws CancelledException, IOException {
        ByteProvider provider = settings.provider();
        TaskMonitor monitor = settings.monitor();
        long fileLen = provider.length();
        long mappedRomLen = Math.min(fileLen, GbaHardware.ROM_MAX_SIZE);

        byte[] hdrBytes = provider.readBytes(0, GbaHardware.HEADER_SIZE);
        GbaHardware.Header hdr = GbaHardware.parseHeader(hdrBytes);

        Memory mem = program.getMemory();
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        FileBytes fileBytes = MemoryBlockUtils.createFileBytes(program, provider, monitor);

        try {
            // 1) Create canonical GBA memory map
            createRamBlock(mem, space, "EWRAM", GbaHardware.EWRAM_BASE, GbaHardware.EWRAM_SIZE, true, false);
            createRamBlock(mem, space, "IWRAM", GbaHardware.IWRAM_BASE, GbaHardware.IWRAM_SIZE, true, false);
            createRamBlock(mem, space, "IO_MMIO", GbaHardware.IO_MMIO_BASE, GbaHardware.IO_MMIO_SIZE, false, true);
            createRamBlock(mem, space, "PALETTE_RAM", GbaHardware.PALETTE_RAM_BASE, GbaHardware.PALETTE_RAM_SIZE, false, false);
            createRamBlock(mem, space, "VRAM", GbaHardware.VRAM_BASE, GbaHardware.VRAM_SIZE, false, false);
            createRamBlock(mem, space, "OAM", GbaHardware.OAM_BASE, GbaHardware.OAM_SIZE, false, false);

            MemoryBlock romBlock = mem.createInitializedBlock(
                "ROM",
                space.getAddress(GbaHardware.ROM_BASE),
                fileBytes,
                0,
                mappedRomLen,
                false
            );
            romBlock.setRead(true);
            romBlock.setWrite(false);
            romBlock.setExecute(true);

            createRamBlock(mem, space, "SRAM", GbaHardware.SRAM_BASE, GbaHardware.SRAM_SIZE, false, false);

            // 2) Pre-label all canonical GBA MMIO and video RAM symbols
            int labeled = labelMmioRegisters(program);

            // 3) Protect 0x08000004..0x080000BF as typed data & annotate the 192-byte cartridge header
            protectHeaderData(program, GbaHardware.ROM_BASE);
            annotateHeader(program, space, hdr, mappedRomLen);

            // 4) Disable speculative analyzers that over-disassemble asset/audio/compressed regions
            int disabledAnalyzers = disableSpeculativeAnalyzers(program);

            // 5) Seed primary ARM crt0 entry (0x08000000) and multi-cart secondary entries
            Map<Address, GbaCdlSeeder.Seed> entrySeeds = new LinkedHashMap<>();
            Address primaryEntry = space.getAddress(GbaHardware.ROM_BASE);
            entrySeeds.put(primaryEntry, new GbaCdlSeeder.Seed(primaryEntry, false, "gba_rom_entry"));
            int multiCartCount = GbaCdlSeeder.detectMultiCartEntries(program, entrySeeds, monitor);
            for (Address entryAddr : entrySeeds.keySet()) {
                long off = entryAddr.getOffset();
                if (off != GbaHardware.ROM_BASE) {
                    protectHeaderData(program, off);
                }
            }

            seedArmEntries(program, entrySeeds, monitor);

            // 6) Record GBA metadata options on the program
            Options gbaOpts = program.getOptions(OPTIONS_CATEGORY);
            gbaOpts.setString("Title", hdr.title());
            gbaOpts.setString("Game Code", hdr.gameCode());
            gbaOpts.setString("Maker Code", hdr.makerCode());
            gbaOpts.setInt("Software Version", hdr.softwareVersion());
            gbaOpts.setBoolean("Header Checksum OK", hdr.checksumValid());
            gbaOpts.setInt("Multi-Cart Entries", multiCartCount);

            settings.log().appendMsg(String.format(
                "GbaRomLoader: loaded %d bytes at 0x%08X (code=%s maker=%s ver=%d mmio_labels=%d multicart_entries=%d disabled_speculative=%d)",
                mappedRomLen, GbaHardware.ROM_BASE, hdr.gameCode(), hdr.makerCode(),
                hdr.softwareVersion(), labeled, multiCartCount, disabledAnalyzers
            ));
        } catch (CancelledException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Failed to load GBA ROM: " + e.getMessage(), e);
        }
    }

    private static void createRamBlock(
        Memory mem,
        AddressSpace space,
        String name,
        long base,
        long size,
        boolean execute,
        boolean volatileFlag
    ) throws Exception {
        Address addr = space.getAddress(base);
        if (mem.getBlock(addr) != null) {
            return;
        }
        MemoryBlock blk = mem.createUninitializedBlock(name, addr, size, false);
        blk.setRead(true);
        blk.setWrite(true);
        blk.setExecute(execute);
        blk.setVolatile(volatileFlag);
    }

    /** Label all canonical GBA MMIO and video RAM registers on the program (idempotent). */
    public static int labelMmioRegisters(Program program) {
        SymbolTable symTable = program.getSymbolTable();
        Listing listing = program.getListing();
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        Memory mem = program.getMemory();
        int labeled = 0;

        for (GbaHardware.MmioRegister reg : GbaHardware.MMIO_REGISTERS) {
            Address addr = space.getAddress(reg.address());
            if (!mem.contains(addr)) {
                continue;
            }
            try {
                symTable.createLabel(addr, reg.name(), SourceType.IMPORTED);
                if (listing.getComment(CommentType.EOL, addr) == null) {
                    listing.setComment(addr, CommentType.EOL, reg.description());
                }
                labeled++;
            } catch (Exception ignored) {
            }
        }
        return labeled;
    }

    /**
     * Define typed byte-array data covering {@code headerBase + 0x04 .. headerBase + 0xBF}
     * (188 bytes: boot logo + cartridge header metadata) so Ghidra auto-analysis never
     * disassembles the logo or header as ARM/Thumb instructions.
     */
    public static int protectHeaderData(Program program) {
        return protectHeaderData(program, GbaHardware.ROM_BASE);
    }

    /** Define typed byte-array data covering {@code headerBase + 0x04 .. headerBase + 0xBF}. */
    public static int protectHeaderData(Program program, long headerBase) {
        Memory mem = program.getMemory();
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        Address start = space.getAddress(headerBase + HEADER_DATA_OFFSET);
        Address end = space.getAddress(headerBase + GbaHardware.HEADER_SIZE - 1L);
        if (!mem.contains(start) || !mem.contains(end)) {
            return 0;
        }
        Listing listing = program.getListing();
        listing.clearCodeUnits(start, end, false);
        int created = 0;
        for (HeaderFieldSpan span : HEADER_DATA_SPANS) {
            Address addr = space.getAddress(headerBase + span.offset());
            DataType dt = (span.length() == 1)
                ? ByteDataType.dataType
                : new ArrayDataType(ByteDataType.dataType, span.length(), 1);
            try {
                listing.createData(addr, dt);
                created++;
            } catch (Exception ignored) {
            }
        }
        return created;
    }

    /**
     * Disable speculative Ghidra analyzers on a GBA ROM program to prevent runaway
     * false-positive disassembly across graphics, audio, and compressed data regions.
     */
    public static int disableSpeculativeAnalyzers(Program program) {
        Options analysisOpts = program.getOptions(Program.ANALYSIS_PROPERTIES);
        return disableSpeculativeAnalyzers(analysisOpts);
    }

    /** Disable speculative Ghidra analyzers on the supplied {@code Analyzers} options object. */
    public static int disableSpeculativeAnalyzers(Options analysisOptions) {
        if (analysisOptions == null) {
            return 0;
        }
        int disabled = 0;
        for (String name : SPECULATIVE_ANALYZERS) {
            analysisOptions.setBoolean(name, false);
            disabled++;
        }
        return disabled;
    }

    private static void annotateHeader(Program program, AddressSpace space, GbaHardware.Header hdr, long romSize) {
        Listing listing = program.getListing();
        SymbolTable symTable = program.getSymbolTable();
        Address base = space.getAddress(GbaHardware.ROM_BASE);

        String plate = String.format(
            "Game Boy Advance Cartridge Header\n"
                + "  Title:        %s\n"
                + "  Game Code:    %s\n"
                + "  Maker Code:   %s\n"
                + "  Version:      %d\n"
                + "  Unit/Device:  0x%02X / 0x%02X\n"
                + "  Checksum:     0x%02X (computed 0x%02X, %s)\n"
                + "  Mapped Size:  %d bytes (0x%X)",
            hdr.title(),
            hdr.gameCode(),
            hdr.makerCode(),
            hdr.softwareVersion(),
            hdr.unitCode(),
            hdr.deviceType(),
            hdr.storedChecksum(),
            hdr.computedChecksum(),
            hdr.checksumValid() ? "OK" : "MISMATCH",
            romSize,
            romSize
        );
        listing.setComment(base, CommentType.PLATE, plate);

        annotateHeaderField(symTable, listing, space, GbaHardware.ROM_BASE + GbaHardware.LOGO_OFFSET,
            "gba_hdr_logo", "156-byte GBA boot logo bitmap");
        annotateHeaderField(symTable, listing, space, GbaHardware.ROM_BASE + GbaHardware.TITLE_OFFSET,
            "gba_hdr_title", "Game Title: " + hdr.title());
        annotateHeaderField(symTable, listing, space, GbaHardware.ROM_BASE + GbaHardware.GAME_CODE_OFFSET,
            "gba_hdr_game_code", "Game Code: " + hdr.gameCode());
        annotateHeaderField(symTable, listing, space, GbaHardware.ROM_BASE + GbaHardware.MAKER_CODE_OFFSET,
            "gba_hdr_maker_code", "Maker Code: " + hdr.makerCode());
        annotateHeaderField(symTable, listing, space, GbaHardware.ROM_BASE + GbaHardware.FIXED_VALUE_OFFSET,
            "gba_hdr_fixed_96", String.format("Fixed value: 0x%02X", hdr.fixedValue()));
        annotateHeaderField(symTable, listing, space, GbaHardware.ROM_BASE + GbaHardware.SOFTWARE_VERSION_OFFSET,
            "gba_hdr_version", "Software Version: " + hdr.softwareVersion());
        annotateHeaderField(symTable, listing, space, GbaHardware.ROM_BASE + GbaHardware.HEADER_CHECKSUM_OFFSET,
            "gba_hdr_checksum", String.format("Header Complement Checksum: 0x%02X", hdr.storedChecksum()));
    }

    private static void annotateHeaderField(
        SymbolTable symTable,
        Listing listing,
        AddressSpace space,
        long addrVal,
        String label,
        String comment
    ) {
        Address addr = space.getAddress(addrVal);
        try {
            symTable.createLabel(addr, label, SourceType.IMPORTED);
            listing.setComment(addr, CommentType.EOL, comment);
        } catch (Exception ignored) {
        }
    }

    private static void seedArmEntries(
        Program program,
        Map<Address, GbaCdlSeeder.Seed> entrySeeds,
        TaskMonitor monitor
    ) {
        ProgramContext ctx = program.getProgramContext();
        Register tmode = ctx.getRegister("TMode");
        SymbolTable symTable = program.getSymbolTable();

        // Pass 1: Set TMode=0 (ARM) on all entry points before any disassembly
        for (GbaCdlSeeder.Seed s : entrySeeds.values()) {
            if (monitor.isCancelled()) {
                return;
            }
            if (tmode != null) {
                try {
                    ctx.setRegisterValue(s.addr(), s.addr(), new RegisterValue(tmode, BigInteger.ZERO));
                } catch (Exception ignored) {
                }
            }
        }

        // Pass 2: Disassemble, label, create entry function, and mark external entry point
        for (GbaCdlSeeder.Seed s : entrySeeds.values()) {
            if (monitor.isCancelled()) {
                return;
            }
            try {
                if (s.label() != null && !s.label().isBlank()) {
                    symTable.createLabel(s.addr(), s.label(), SourceType.IMPORTED);
                }
                symTable.addExternalEntryPoint(s.addr());
                ArmDisassembleCommand dis = new ArmDisassembleCommand(s.addr(), null, false);
                dis.applyTo(program, monitor);
                CreateFunctionCmd cf = new CreateFunctionCmd(s.label(), s.addr(), null, SourceType.IMPORTED);
                cf.applyTo(program, monitor);
            } catch (Exception ignored) {
            }
        }
    }
}
