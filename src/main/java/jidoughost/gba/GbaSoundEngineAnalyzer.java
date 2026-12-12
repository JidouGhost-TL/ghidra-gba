// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Detects and labels canonical GBA M4A (MusicPlayer2000 / Sappy) sound engine structural
 * markers with zero false positives.
 *
 * <p>Locates 4-byte-aligned {@code 0x68736D53} ({@code "Smsh"}, {@code SoundInfo.ident})
 * literal pool constants in initialized ROM that are actively referenced by decoded
 * instructions, annotates the literal pool entries, labels {@code SOUND_INFO_PTR}
 * ({@code 0x03007FF0}) when referenced alongside {@code "Smsh"}, and classifies referencing
 * functions ({@code m4aSoundMain}, {@code m4aSoundVSync}, {@code m4aSoundInit},
 * {@code m4aSoundVSyncOff}, {@code m4aSoundVSyncOn}).
 */
public class GbaSoundEngineAnalyzer extends AbstractAnalyzer {

    public static final String NAME = "GBA Sound Engine (M4A/Sappy) Analyzer";
    private static final String DESCRIPTION =
        "Detects and labels M4A/Sappy SoundMain, m4aSoundVSync, and SoundInfo 'Smsh' (0x68736D53) "
            + "literal-pool markers referenced by decoded instructions.";
    public static final String BOOKMARK_CATEGORY = "GBA Sound Engine";

    /** M4A {@code SoundInfo.ident} active magic ({@code "Smsh"} in little-endian). */
    public static final int M4A_SMSH_MAGIC = 0x68736D53;
    /** M4A {@code SoundInfo.ident} locked-during-mix magic ({@code "Tmsh"} / {@code ident + 1}). */
    public static final int M4A_LOCK_MAGIC = 0x68736D54;
    /** GBA BIOS {@code SOUND_INFO_PTR} pointer slot in IWRAM. */
    public static final long SOUND_INFO_PTR_ADDR = 0x03007FF0L;

    /** Direct Sound DMA1/DMA2 control and destination MMIO addresses used by {@code m4aSoundVSync}. */
    private static final long REG_DMA1DAD = 0x040000C0L;
    private static final long REG_DMA1CNT_H = 0x040000C6L;
    private static final long REG_DMA2DAD = 0x040000CCL;
    private static final long REG_DMA2CNT_H = 0x040000D2L;

    /** Classified role of a function referencing the M4A {@code "Smsh"} magic. */
    public enum M4aFunctionRole {
        SOUND_MAIN("m4aSoundMain", "M4A sound engine main frame mixer / sequencer driver"),
        SOUND_VSYNC("m4aSoundVSync", "M4A sound engine VBlank Direct Sound DMA reset handler"),
        SOUND_INIT("m4aSoundInit", "M4A sound engine initializer"),
        SOUND_VSYNC_OFF("m4aSoundVSyncOff", "M4A sound engine VSync disable helper"),
        SOUND_VSYNC_ON("m4aSoundVSyncOn", "M4A sound engine VSync enable helper"),
        SOUND_ROUTINE(null, "M4A sound engine routine (references 'Smsh' SoundInfo magic)");

        public final String symbolName;
        public final String description;

        M4aFunctionRole(String symbolName, String description) {
            this.symbolName = symbolName;
            this.description = description;
        }
    }

    public GbaSoundEngineAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.FUNCTION_ANALYZER);
        setPriority(AnalysisPriority.FUNCTION_ANALYSIS.after());
        setDefaultEnablement(true);
        setSupportsOneTimeAnalysis();
    }

    @Override
    public boolean canAnalyze(Program program) {
        if (!"ARM".equalsIgnoreCase(program.getLanguage().getProcessor().toString())) {
            return false;
        }
        if (program.getOptions(GbaRomLoader.OPTIONS_CATEGORY).contains("Game Code")) {
            return true;
        }
        Address romBase = program.getAddressFactory().getDefaultAddressSpace().getAddress(GbaHardware.ROM_BASE);
        return program.getMemory().getBlock(romBase) != null;
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
            throws CancelledException {
        Memory mem = program.getMemory();
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        Address romBase = space.getAddress(GbaHardware.ROM_BASE);
        MemoryBlock romBlock = mem.getBlock(romBase);
        if (romBlock == null || !romBlock.isInitialized()) {
            return true;
        }
        long romSizeLong = romBlock.getSize();
        if (romSizeLong < GbaHardware.HEADER_SIZE + 4L || romSizeLong > GbaHardware.ROM_MAX_SIZE) {
            return true;
        }

        byte[] romBytes = new byte[(int) romSizeLong];
        try {
            if (mem.getBytes(romBase, romBytes) != romBytes.length) {
                return true;
            }
        } catch (Exception e) {
            return true;
        }

        List<Integer> smshOffsets = findSmshOffsets(romBytes);
        if (smshOffsets.isEmpty()) {
            return true;
        }

        Listing listing = program.getListing();
        ReferenceManager refMgr = program.getReferenceManager();
        FunctionManager funcMgr = program.getFunctionManager();
        BookmarkManager bookmarks = program.getBookmarkManager();
        SymbolTable symTable = program.getSymbolTable();
        AddressSet nonCodeAssets = GbaAssetMapImporter.collectNonCodeAssetRanges(program);

        int markersAnnotated = 0;
        int functionsLabeled = 0;
        Set<Address> processedFunctions = new HashSet<>();
        Set<String> assignedNames = new HashSet<>();
        boolean sawSoundInfoPtr = false;

        for (int off : smshOffsets) {
            monitor.checkCancelled();
            Address litAddr = space.getAddress(GbaHardware.ROM_BASE + off);
            if (nonCodeAssets.contains(litAddr)) {
                continue;
            }

            // Require at least one decoded instruction referencing this literal pool word (0 false positives)
            Set<Function> referencingFuncs = collectReferencingFunctions(litAddr, listing, refMgr, funcMgr);
            if (referencingFuncs.isEmpty()) {
                continue;
            }

            // Annotate the "Smsh" literal pool word
            if (listing.getComment(CommentType.EOL, litAddr) == null) {
                listing.setComment(litAddr, CommentType.EOL, "M4A SoundInfo magic ('Smsh' / 0x68736D53)");
            }
            bookmarks.setBookmark(
                litAddr,
                BookmarkType.ANALYSIS,
                BOOKMARK_CATEGORY,
                "M4A SoundInfo magic ('Smsh' / 0x68736D53)"
            );
            markersAnnotated++;

            for (Function func : referencingFuncs) {
                monitor.checkCancelled();
                Address entry = func.getEntryPoint();
                if (!processedFunctions.add(entry)) {
                    continue;
                }

                M4aFunctionRole role = inspectAndClassifyFunction(func, listing, refMgr, mem);
                if (referencesAddress(func, listing, refMgr, mem, SOUND_INFO_PTR_ADDR)) {
                    sawSoundInfoPtr = true;
                }

                // Add plate comment and analysis bookmark
                String existingPlate = listing.getComment(CommentType.PLATE, entry);
                if (existingPlate == null || existingPlate.isBlank()) {
                    listing.setComment(entry, CommentType.PLATE, role.description);
                } else if (!existingPlate.contains("M4A sound engine")) {
                    listing.setComment(entry, CommentType.PLATE, existingPlate + "\n" + role.description);
                }
                bookmarks.setBookmark(
                    entry,
                    BookmarkType.ANALYSIS,
                    BOOKMARK_CATEGORY,
                    role.symbolName != null ? role.symbolName : "M4A sound routine"
                );

                // Label default-named function if we have a specific canonical M4A role
                if (role.symbolName != null
                        && func.getSymbol().getSource() == SourceType.DEFAULT
                        && assignedNames.add(role.symbolName)) {
                    try {
                        func.setName(role.symbolName, SourceType.ANALYSIS);
                        functionsLabeled++;
                    } catch (Exception ignored) {
                    }
                }
            }
        }

        // Label SOUND_INFO_PTR (0x03007FF0) in IWRAM if confirmed by an M4A routine
        if (sawSoundInfoPtr) {
            Address ptrAddr = space.getAddress(SOUND_INFO_PTR_ADDR);
            if (mem.contains(ptrAddr)) {
                try {
                    if (symTable.getPrimarySymbol(ptrAddr) == null
                            || symTable.getPrimarySymbol(ptrAddr).getSource() == SourceType.DEFAULT) {
                        symTable.createLabel(ptrAddr, "SOUND_INFO_PTR", SourceType.ANALYSIS);
                    }
                    if (listing.getComment(CommentType.EOL, ptrAddr) == null) {
                        listing.setComment(ptrAddr, CommentType.EOL, "GBA BIOS / M4A SoundInfo pointer");
                    }
                } catch (Exception ignored) {
                }
            }
        }

        if (markersAnnotated > 0 || functionsLabeled > 0) {
            log.appendMsg(String.format(
                "%s: annotated %d M4A 'Smsh' marker(s) and labeled %d sound engine function(s).",
                NAME, markersAnnotated, functionsLabeled
            ));
        }
        return true;
    }

    /** Pure scanner for 4-byte-aligned {@code 0x68736D53} ({@code "Smsh"}) offsets past the ROM header. */
    public static List<Integer> findSmshOffsets(byte[] romBytes) {
        List<Integer> offsets = new ArrayList<>();
        if (romBytes == null || romBytes.length < GbaHardware.HEADER_SIZE + 4) {
            return offsets;
        }
        for (int off = GbaHardware.HEADER_SIZE; off + 4 <= romBytes.length; off += 4) {
            if (romBytes[off] == 'S'
                    && romBytes[off + 1] == 'm'
                    && romBytes[off + 2] == 's'
                    && romBytes[off + 3] == 'h') {
                offsets.add(off);
            }
        }
        return offsets;
    }

    /**
     * Pure structural classifier for an M4A sound engine function referencing {@code "Smsh"}.
     */
    public static M4aFunctionRole classifyM4aFunction(
        boolean hasSwiMain,
        boolean hasSwiVsync,
        boolean hasSwiInit,
        boolean hasSwiVsyncOff,
        boolean hasSwiVsyncOn,
        boolean hasDma1Or2,
        boolean hasLockMagic,
        boolean hasSoundInfoPtr,
        long bodySize
    ) {
        if (hasSwiInit) {
            return M4aFunctionRole.SOUND_INIT;
        }
        if (hasSwiVsyncOff) {
            return M4aFunctionRole.SOUND_VSYNC_OFF;
        }
        if (hasSwiVsyncOn) {
            return M4aFunctionRole.SOUND_VSYNC_ON;
        }
        if (hasSwiVsync || (hasDma1Or2 && !hasSwiMain && !hasLockMagic)) {
            return M4aFunctionRole.SOUND_VSYNC;
        }
        if (hasSwiMain || hasLockMagic || (hasSoundInfoPtr && bodySize > 0x60L)) {
            return M4aFunctionRole.SOUND_MAIN;
        }
        return M4aFunctionRole.SOUND_ROUTINE;
    }

    private static Set<Function> collectReferencingFunctions(
        Address litAddr,
        Listing listing,
        ReferenceManager refMgr,
        FunctionManager funcMgr
    ) {
        Set<Function> funcs = new LinkedHashSet<>();
        ReferenceIterator rit = refMgr.getReferencesTo(litAddr);
        while (rit.hasNext()) {
            Reference ref = rit.next();
            Address from = ref.getFromAddress();
            if (listing.getInstructionAt(from) == null) {
                continue;
            }
            Function fn = funcMgr.getFunctionContaining(from);
            if (fn != null && !fn.isThunk() && !fn.isExternal()) {
                funcs.add(fn);
            }
        }
        return funcs;
    }

    private static M4aFunctionRole inspectAndClassifyFunction(
        Function func,
        Listing listing,
        ReferenceManager refMgr,
        Memory mem
    ) {
        boolean hasSwiMain = false;
        boolean hasSwiVsync = false;
        boolean hasSwiInit = false;
        boolean hasSwiVsyncOff = false;
        boolean hasSwiVsyncOn = false;
        boolean hasDma1Or2 = false;
        boolean hasLockMagic = false;
        boolean hasSoundInfoPtr = false;

        InstructionIterator it = listing.getInstructions(func.getBody(), true);
        while (it.hasNext()) {
            Instruction insn = it.next();
            String mnem = insn.getMnemonicString();
            if (mnem != null) {
                String lower = mnem.toLowerCase();
                if (lower.startsWith("swi") || lower.startsWith("svc")) {
                    int swiNum = GbaBiosSwiAnalyzer.extractSwiNumber(insn);
                    if (swiNum == 0x1A) {
                        hasSwiInit = true;
                    } else if (swiNum == 0x1C) {
                        hasSwiMain = true;
                    } else if (swiNum == 0x1D) {
                        hasSwiVsync = true;
                    } else if (swiNum == 0x28) {
                        hasSwiVsyncOff = true;
                    } else if (swiNum == 0x29) {
                        hasSwiVsyncOn = true;
                    }
                }
            }

            for (Reference ref : refMgr.getReferencesFrom(insn.getAddress())) {
                Address to = ref.getToAddress();
                long toOff = to.getOffset();
                if (isDma1Or2Addr(toOff)) {
                    hasDma1Or2 = true;
                } else if (toOff == SOUND_INFO_PTR_ADDR) {
                    hasSoundInfoPtr = true;
                } else if (GbaHardware.isRomAddress(toOff)) {
                    int val = readU32Safe(mem, to);
                    if (val == M4A_LOCK_MAGIC) {
                        hasLockMagic = true;
                    } else if (val == (int) SOUND_INFO_PTR_ADDR) {
                        hasSoundInfoPtr = true;
                    } else if (isDma1Or2Addr(val & 0xFFFFFFFFL)) {
                        hasDma1Or2 = true;
                    }
                }
            }
        }

        long bodySize = func.getBody().getNumAddresses();
        return classifyM4aFunction(
            hasSwiMain, hasSwiVsync, hasSwiInit, hasSwiVsyncOff, hasSwiVsyncOn,
            hasDma1Or2, hasLockMagic, hasSoundInfoPtr, bodySize
        );
    }

    private static boolean referencesAddress(
        Function func,
        Listing listing,
        ReferenceManager refMgr,
        Memory mem,
        long targetVal
    ) {
        InstructionIterator it = listing.getInstructions(func.getBody(), true);
        while (it.hasNext()) {
            Instruction insn = it.next();
            for (Reference ref : refMgr.getReferencesFrom(insn.getAddress())) {
                Address to = ref.getToAddress();
                long toOff = to.getOffset();
                if (toOff == targetVal) {
                    return true;
                }
                if (GbaHardware.isRomAddress(toOff)
                        && (readU32Safe(mem, to) & 0xFFFFFFFFL) == targetVal) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isDma1Or2Addr(long addr) {
        return addr == REG_DMA1DAD || addr == REG_DMA1CNT_H
            || addr == REG_DMA2DAD || addr == REG_DMA2CNT_H;
    }

    private static int readU32Safe(Memory mem, Address addr) {
        try {
            byte[] b = new byte[4];
            if (mem.getBytes(addr, b) != 4) {
                return 0;
            }
            return (b[0] & 0xFF)
                | ((b[1] & 0xFF) << 8)
                | ((b[2] & 0xFF) << 16)
                | ((b[3] & 0xFF) << 24);
        } catch (Exception e) {
            return 0;
        }
    }
}
