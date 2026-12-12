// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.Pointer32DataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Pointer-table callback and handler recovery analyzer for GBA ROMs (matching {@code gbakit}'s
 * {@code rom.pointer-table} concept).
 *
 * <p>Scans unanalyzed 4-byte-aligned ROM data regions (skipping header, existing code,
 * already-defined data, and mapped {@code gbakit} non-code assets) for contiguous runs of
 * {@code >= 4} valid Wait State 0 ROM code pointers ({@code 0x08000000..0x09FFFFFF}) whose
 * targets begin with plausible Thumb ({@code addr & 1 == 1}, {@code PUSH {..., lr}} {@code 0xB5xx})
 * or ARM ({@code addr & 3 == 0}, {@code STMFD sp!, {..., lr}} {@code 0xE92D4xxx} /
 * {@code STR lr, [sp, #-4]!}) function prologues.
 *
 * <p>Labels confirmed tables as {@code cb_table_<addr>}, types entries as 32-bit pointers,
 * and disassembles + creates functions at newly discovered callback targets.
 */
public class GbaCallbackTableAnalyzer extends AbstractAnalyzer {

    public static final String NAME = "GBA Callback Pointer-Table Analyzer";
    private static final String DESCRIPTION =
        "Recovers aligned ROM callback/handler pointer tables (>= 4 entries) targeting validated "
            + "Thumb (PUSH {..., lr}) or ARM (STMFD sp!, {..., lr}) function prologues.";
    private static final String OPT_MIN_ENTRIES = "Minimum consecutive pointer-table entries";

    public static final int DEFAULT_MIN_ENTRIES = 4;
    public static final int MIN_DISTINCT_TARGETS = 2;
    private static final int MAX_TABLES_PER_ROM = 4096;

    /** ARM {@code str lr, [sp, #-4]!} single-register push prologue. */
    private static final long ARM_PUSH_LR = 0xE52DE004L;
    /** ARM {@code bx lr} return stub. */
    private static final long ARM_BX_LR = 0xE12FFF1EL;
    /** Thumb {@code bx lr} return stub. */
    private static final int THUMB_BX_LR = 0x4770;

    private int minEntries = DEFAULT_MIN_ENTRIES;

    /** Validated callback target decoded from a 32-bit ROM pointer word. */
    public record CallbackTarget(long targetAddr, boolean thumb, boolean strongPrologue) {
    }

    /** Detected callback pointer table in ROM. */
    public record CallbackTable(long tableRomOffset, List<CallbackTarget> entries, int distinctTargets) {
        public long tableAddress() {
            return GbaHardware.ROM_BASE + tableRomOffset;
        }

        public int byteLength() {
            return entries.size() * 4;
        }
    }

    public GbaCallbackTableAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
        setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after());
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
    public void registerOptions(Options options, Program program) {
        options.registerOption(
            OPT_MIN_ENTRIES,
            minEntries,
            null,
            "Minimum number of consecutive valid code pointers required to form a callback table (must be >= 4)."
        );
    }

    @Override
    public void optionsChanged(Options options, Program program) {
        minEntries = Math.max(DEFAULT_MIN_ENTRIES, options.getInt(OPT_MIN_ENTRIES, minEntries));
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
        if (romSizeLong < GbaHardware.HEADER_SIZE + 16L || romSizeLong > GbaHardware.ROM_MAX_SIZE) {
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

        Listing listing = program.getListing();
        SymbolTable symTable = program.getSymbolTable();
        FunctionManager funcMgr = program.getFunctionManager();
        ProgramContext ctx = program.getProgramContext();
        Register tmode = ctx.getRegister("TMode");
        AddressSet nonCodeAssets = GbaAssetMapImporter.collectNonCodeAssetRanges(program);

        List<CallbackTable> candidates = scanCallbackTables(romBytes, minEntries, MIN_DISTINCT_TARGETS);

        int tablesLabeled = 0;
        int targetsDisassembled = 0;
        int functionsCreated = 0;
        Map<Address, Boolean> targetsToSeed = new LinkedHashMap<>();

        for (CallbackTable table : candidates) {
            monitor.checkCancelled();
            if (tablesLabeled >= MAX_TABLES_PER_ROM) {
                break;
            }

            Address tableStart = space.getAddress(table.tableAddress());
            Address tableEnd = space.getAddress(table.tableAddress() + table.byteLength() - 1L);
            AddressSet tableRange = new AddressSet(tableStart, tableEnd);

            // Guard: table itself must not overlap annotated non-code assets, existing code, or defined data
            if (nonCodeAssets.intersects(tableRange)) {
                continue;
            }
            if (listing.getInstructions(tableRange, true).hasNext()) {
                continue;
            }
            if (listing.getDefinedData(tableRange, true).hasNext()) {
                continue;
            }

            // Guard: validate all targets against non-code assets and already-defined data
            int validStrong = 0;
            Set<Long> validDistinct = new HashSet<>();
            boolean allTargetsSafe = true;
            for (CallbackTarget t : table.entries()) {
                Address tAddr = space.getAddress(t.targetAddr());
                if (nonCodeAssets.contains(tAddr) || listing.getDefinedDataContaining(tAddr) != null) {
                    allTargetsSafe = false;
                    break;
                }
                validDistinct.add(t.targetAddr());
                if (t.strongPrologue()) {
                    validStrong++;
                }
            }
            if (!allTargetsSafe
                    || validDistinct.size() < MIN_DISTINCT_TARGETS
                    || !hasEnoughStrongPrologues(table.entries().size(), validStrong)) {
                continue;
            }

            // Label table as cb_table_<addr>
            String tableLabel = String.format("cb_table_%08x", table.tableAddress());
            try {
                Symbol primary = symTable.getPrimarySymbol(tableStart);
                if (primary == null || primary.getSource() == SourceType.DEFAULT) {
                    symTable.createLabel(tableStart, tableLabel, SourceType.ANALYSIS);
                }
                if (listing.getComment(CommentType.EOL, tableStart) == null) {
                    listing.setComment(
                        tableStart,
                        CommentType.EOL,
                        String.format(
                            "Callback pointer table (%d entries, %d distinct targets)",
                            table.entries().size(), validDistinct.size()
                        )
                    );
                }
            } catch (Exception ignored) {
            }

            // Type table entries as 32-bit pointers
            for (int i = 0; i < table.entries().size(); i++) {
                Address entryAddr = space.getAddress(table.tableAddress() + (i * 4L));
                try {
                    listing.createData(entryAddr, Pointer32DataType.dataType);
                } catch (Exception ignored) {
                }
                CallbackTarget t = table.entries().get(i);
                targetsToSeed.putIfAbsent(space.getAddress(t.targetAddr()), t.thumb());
            }

            tablesLabeled++;
        }

        // Two-pass TMode set + disassemble + create functions for newly discovered callback targets
        for (Map.Entry<Address, Boolean> e : targetsToSeed.entrySet()) {
            monitor.checkCancelled();
            Address targetAddr = e.getKey();
            boolean isThumb = e.getValue();
            if (listing.getInstructionContaining(targetAddr) != null) {
                continue;
            }
            if (tmode != null) {
                try {
                    BigInteger tv = isThumb ? BigInteger.ONE : BigInteger.ZERO;
                    ctx.setRegisterValue(targetAddr, targetAddr, new RegisterValue(tmode, tv));
                } catch (Exception ignored) {
                }
            }
        }

        for (Map.Entry<Address, Boolean> e : targetsToSeed.entrySet()) {
            monitor.checkCancelled();
            Address targetAddr = e.getKey();
            boolean isThumb = e.getValue();
            try {
                if (listing.getInstructionContaining(targetAddr) == null) {
                    ArmDisassembleCommand dis = new ArmDisassembleCommand(targetAddr, null, isThumb);
                    if (dis.applyTo(program, monitor)) {
                        targetsDisassembled++;
                    }
                }
                if (funcMgr.getFunctionAt(targetAddr) == null
                        && listing.getInstructionAt(targetAddr) != null) {
                    CreateFunctionCmd cf = new CreateFunctionCmd(targetAddr);
                    if (cf.applyTo(program, monitor)) {
                        functionsCreated++;
                    }
                }
            } catch (Exception ignored) {
            }
        }

        if (tablesLabeled > 0 || functionsCreated > 0) {
            log.appendMsg(String.format(
                "%s: recovered %d callback table(s), disassembled %d target(s), created %d function(s).",
                NAME, tablesLabeled, targetsDisassembled, functionsCreated
            ));
        }
        return true;
    }

    /**
     * Pure ROM byte-array scanner for 4-byte-aligned runs of {@code >= minEntries} valid
     * GBA callback pointers targeting plausible Thumb or ARM function prologues.
     */
    public static List<CallbackTable> scanCallbackTables(
        byte[] romBytes,
        int minEntries,
        int minDistinctTargets
    ) {
        List<CallbackTable> tables = new ArrayList<>();
        if (romBytes == null || romBytes.length < GbaHardware.HEADER_SIZE + (minEntries * 4)) {
            return tables;
        }
        int effectiveMin = Math.max(DEFAULT_MIN_ENTRIES, minEntries);
        int effectiveDistinct = Math.max(1, minDistinctTargets);
        int limit = romBytes.length - 3;
        int off = GbaHardware.HEADER_SIZE;

        while (off < limit) {
            CallbackTarget first = classifyCallbackTarget(readU32LE(romBytes, off), romBytes);
            if (first == null) {
                off += 4;
                continue;
            }

            List<CallbackTarget> run = new ArrayList<>();
            Set<Long> distinct = new HashSet<>();
            int strongCount = 0;
            int cursor = off;

            while (cursor < limit) {
                CallbackTarget target = classifyCallbackTarget(readU32LE(romBytes, cursor), romBytes);
                if (target == null) {
                    break;
                }
                run.add(target);
                distinct.add(target.targetAddr());
                if (target.strongPrologue()) {
                    strongCount++;
                }
                cursor += 4;
            }

            if (run.size() >= effectiveMin
                    && distinct.size() >= effectiveDistinct
                    && hasEnoughStrongPrologues(run.size(), strongCount)) {
                tables.add(new CallbackTable(off, List.copyOf(run), distinct.size()));
            }
            off = cursor + 4;
        }
        return tables;
    }

    /**
     * Pure classifier for a single 32-bit little-endian candidate callback pointer word
     * against the ROM image bytes.
     */
    public static CallbackTarget classifyCallbackTarget(long rawPtr, byte[] romBytes) {
        if (romBytes == null || romBytes.length < GbaHardware.HEADER_SIZE + 4) {
            return null;
        }
        // Strictly Wait State 0 ROM (0x08000000..0x09FFFFFF)
        if (rawPtr < GbaHardware.ROM_BASE || rawPtr >= GbaHardware.ROM_BASE + GbaHardware.ROM_MAX_SIZE) {
            return null;
        }

        int lowBits = (int) (rawPtr & 3L);
        boolean isThumb;
        if ((lowBits & 1) == 1) {
            isThumb = true;
        } else if (lowBits == 0) {
            isThumb = false;
        } else {
            // Unaligned ARM pointer (addr & 3 == 2) is invalid
            return null;
        }

        long targetAddr = rawPtr & ~1L;
        long targetOffLong = targetAddr - GbaHardware.ROM_BASE;
        if (targetOffLong < GbaHardware.HEADER_SIZE || targetOffLong + 4L > romBytes.length) {
            return null;
        }
        int targetOff = (int) targetOffLong;

        if (GbaPaddingClipper.isInsidePaddingRun(
                romBytes, targetOff, GbaPaddingClipper.DEFAULT_MIN_PADDING_RUN)) {
            return null;
        }

        if (isThumb) {
            int hw0 = readU16LE(romBytes, targetOff);
            int hw1 = readU16LE(romBytes, targetOff + 2);
            if (isStrongThumbPrologue(hw0, hw1)) {
                return new CallbackTarget(targetAddr, true, true);
            }
            if (hw0 == THUMB_BX_LR) {
                return new CallbackTarget(targetAddr, true, false);
            }
            return null;
        } else {
            long w0 = readU32LE(romBytes, targetOff);
            if (isStrongArmPrologue(w0)) {
                return new CallbackTarget(targetAddr, false, true);
            }
            if (w0 == ARM_BX_LR) {
                return new CallbackTarget(targetAddr, false, false);
            }
            return null;
        }
    }

    /** True for canonical Thumb {@code PUSH {..., lr}} ({@code 0xB5xx}) not followed by erased flash {@code 0xFFFF}. */
    public static boolean isStrongThumbPrologue(int hw0, int hw1) {
        return (hw0 & 0xFF00) == 0xB500 && hw1 != 0xFFFF;
    }

    /** True for canonical ARM {@code STMFD sp!, {..., lr}} ({@code 0xE92D4xxx}) or {@code STR lr, [sp, #-4]!}. */
    public static boolean isStrongArmPrologue(long w0) {
        return (w0 & 0xFFFFC000L) == 0xE92D4000L || w0 == ARM_PUSH_LR;
    }

    private static boolean hasEnoughStrongPrologues(int totalEntries, int strongCount) {
        return strongCount >= 3 && strongCount * 2 >= totalEntries;
    }

    private static int readU16LE(byte[] buf, int off) {
        return (buf[off] & 0xFF) | ((buf[off + 1] & 0xFF) << 8);
    }

    private static long readU32LE(byte[] buf, int off) {
        return (buf[off] & 0xFFL)
            | ((buf[off + 1] & 0xFFL) << 8)
            | ((buf[off + 2] & 0xFFL) << 16)
            | ((buf[off + 3] & 0xFFL) << 24);
    }
}
