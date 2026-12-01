// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.Pointer32DataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Recognizes and resolves compiler-generated indirect-call and long-branch veneers
 * in already-disassembled GBA ROM code.
 *
 * <p>Covers:
 * <ul>
 *   <li>GCC 4-byte-nop Thumb {@code __call_via_r0..r14} ({@code bx rN; nop})</li>
 *   <li>Packed 2-byte Thumb {@code __call_via_r0..r7} ({@code bx r0; bx r1; ...})</li>
 *   <li>ARM 4-byte {@code __call_via_r0..r14} ({@code bx r0; bx r1; ...})</li>
 *   <li>SN Systems ProDG Thumb long-branch veneers
 *       ({@code push {r0}; ldr r0, [pc, #8]; mov ip, r0; pop {r0}; bx ip})</li>
 * </ul>
 *
 * <p>Strictly non-speculative: triggers only on already-disassembled instructions.
 */
public class GbaVeneerAnalyzer extends AbstractAnalyzer {

    public static final String NAME = "GBA Veneer & Indirect-Call Analyzer";
    private static final String DESCRIPTION =
        "Labels GCC/ADS __call_via_rX indirect-call veneers and resolves SN Systems ProDG Thumb "
            + "long-branch veneer thunks from already-disassembled code.";

    /** Exact 10-byte SN Systems ProDG Thumb long-branch veneer sequence. */
    public static final byte[] PRODG_THUMB_VENEER = new byte[] {
        (byte) 0x01, (byte) 0xB4, // push {r0}
        (byte) 0x02, (byte) 0x48, // ldr r0, [pc, #8]
        (byte) 0x84, (byte) 0x46, // mov ip, r0
        (byte) 0x01, (byte) 0xBC, // pop {r0}
        (byte) 0x60, (byte) 0x47  // bx ip
    };

    /** Kind of indirect-call veneer table. */
    public enum CallViaKind {
        GCC_THUMB_4B_NOP(4),
        PACKED_THUMB_2B(2),
        ARM_4B(4);

        public final int stride;

        CallViaKind(int stride) {
            this.stride = stride;
        }
    }

    /** Decoded ProDG veneer target information. */
    public record ProdGTarget(long poolAddr, long targetAddr, boolean thumb) {
    }

    public GbaVeneerAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
        setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after());
        setDefaultEnablement(true);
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
        Listing listing = program.getListing();
        Memory mem = program.getMemory();
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        SymbolTable symTable = program.getSymbolTable();
        FunctionManager funcMgr = program.getFunctionManager();
        ReferenceManager refMgr = program.getReferenceManager();
        ProgramContext ctx = program.getProgramContext();
        Register tmode = ctx.getRegister("TMode");

        Set<Long> handledCallViaBases = new HashSet<>();
        int callViaLabeled = 0;
        int prodgResolved = 0;

        InstructionIterator it = listing.getInstructions(set, true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction insn = it.next();
            Address addr = insn.getAddress();
            long addrOff = addr.getOffset();
            if (!GbaHardware.isRomAddress(addrOff)) {
                continue;
            }

            int len = insn.getLength();
            if (len == 2) {
                int hw = readU16(insn);
                if (hw < 0) {
                    continue;
                }

                // 1) Check ProDG Thumb long-branch veneer starting at `push {r0}` (0xB401)
                if (hw == 0xB401 && matchesBytes(mem, addr, PRODG_THUMB_VENEER)) {
                    if (resolveProdGVeneer(program, listing, mem, space, funcMgr, refMgr, ctx, tmode, addr, monitor)) {
                        prodgResolved++;
                    }
                    continue;
                }

                // 2) Check Thumb `bx rN` (0x4700 | (rN << 3)), excluding `bx lr` (r14) and `bx pc` (r15)
                if ((hw & 0xFF87) == 0x4700) {
                    int reg = (hw >>> 3) & 0xF;
                    if (reg <= 12) {
                        int n = tryLabelThumbCallVia(
                            program, listing, mem, space, symTable, funcMgr, addrOff, reg, handledCallViaBases, monitor
                        );
                        callViaLabeled += n;
                    }
                }
            } else if (len == 4) {
                long w = readU32(insn);
                // 3) Check ARM `bx rN` (0xE12FFF10 | rN), excluding lr/pc
                if ((w & 0xFFFFFFF0L) == 0xE12FFF10L) {
                    int reg = (int) (w & 0xFL);
                    if (reg <= 12) {
                        int n = tryLabelArmCallVia(
                            program, listing, mem, space, symTable, funcMgr, addrOff, reg, handledCallViaBases, monitor
                        );
                        callViaLabeled += n;
                    }
                }
            }
        }

        if (callViaLabeled > 0 || prodgResolved > 0) {
            log.appendMsg(String.format(
                "%s: labeled %d __call_via_rX veneer(s), resolved %d ProDG long-branch veneer(s).",
                NAME, callViaLabeled, prodgResolved
            ));
        }
        return true;
    }

    /**
     * Pure decoder for a ProDG Thumb long-branch veneer at {@code veneerAddr}.
     * Computes literal pool address {@code Align(veneerAddr + 6, 4) + 8} and decodes target/mode.
     * Returns {@code null} if the decoded target is an unaligned ARM address ({@code !thumb && (target & 3) != 0}).
     */
    public static ProdGTarget decodeProdGVeneer(long veneerAddr, long rawTargetWord) {
        long poolAddr = ((veneerAddr + 6L) & ~3L) + 8L;
        boolean thumb = (rawTargetWord & 1L) != 0L;
        long target = GbaHardware.normalizeRomAddress(rawTargetWord & ~1L);
        if (!thumb && (target & 3L) != 0L) {
            return null;
        }
        return new ProdGTarget(poolAddr, target, thumb);
    }

    /**
     * Pure detector for a GCC 4B-nop, packed 2B Thumb, or ARM 4B {@code __call_via_r0..rK} table
     * starting at {@code baseBuf[0]}. Returns the number of consecutive register entries
     * ({@code >= 4} for a confirmed table, or {@code 0} if not a match).
     */
    public static int detectCallViaTableEntries(byte[] buf, CallViaKind kind) {
        if (buf == null) {
            return 0;
        }
        int maxRegs = (kind == CallViaKind.PACKED_THUMB_2B) ? 8 : 15;
        int matched = 0;
        for (int r = 0; r < maxRegs; r++) {
            int off = r * kind.stride;
            if (off + kind.stride > buf.length) {
                break;
            }
            if (kind == CallViaKind.GCC_THUMB_4B_NOP) {
                int hw0 = (buf[off] & 0xFF) | ((buf[off + 1] & 0xFF) << 8);
                int hw1 = (buf[off + 2] & 0xFF) | ((buf[off + 3] & 0xFF) << 8);
                if (hw0 != (0x4700 | (r << 3)) || hw1 != 0x46C0) {
                    break;
                }
            } else if (kind == CallViaKind.PACKED_THUMB_2B) {
                int hw0 = (buf[off] & 0xFF) | ((buf[off + 1] & 0xFF) << 8);
                if (hw0 != (0x4700 | (r << 3))) {
                    break;
                }
            } else {
                long w = (buf[off] & 0xFFL)
                    | ((buf[off + 1] & 0xFFL) << 8)
                    | ((buf[off + 2] & 0xFFL) << 16)
                    | ((buf[off + 3] & 0xFFL) << 24);
                if (w != (0xE12FFF10L | r)) {
                    break;
                }
            }
            matched++;
        }
        return (matched >= 4) ? matched : 0;
    }

    private static int tryLabelThumbCallVia(
        Program program,
        Listing listing,
        Memory mem,
        AddressSpace space,
        SymbolTable symTable,
        FunctionManager funcMgr,
        long addrOff,
        int reg,
        Set<Long> handledBases,
        TaskMonitor monitor
    ) {
        // Try GCC 4B-nop first (base = addrOff - reg * 4)
        long base4 = addrOff - (reg * 4L);
        if (!handledBases.contains(base4) && base4 >= GbaHardware.ROM_BASE) {
            byte[] buf = readAvailableBytes(mem, space.getAddress(base4), 15 * 4);
            int entries = detectCallViaTableEntries(buf, CallViaKind.GCC_THUMB_4B_NOP);
            if (entries >= 4 && reg < entries) {
                handledBases.add(base4);
                return labelCallViaEntries(
                    program, listing, space, symTable, funcMgr, base4, entries, CallViaKind.GCC_THUMB_4B_NOP, monitor
                );
            }
        }

        // Try packed 2B Thumb (base = addrOff - reg * 2)
        long base2 = addrOff - (reg * 2L);
        if (!handledBases.contains(base2) && base2 >= GbaHardware.ROM_BASE) {
            byte[] buf = readAvailableBytes(mem, space.getAddress(base2), 8 * 2);
            int entries = detectCallViaTableEntries(buf, CallViaKind.PACKED_THUMB_2B);
            if (entries >= 4 && reg < entries) {
                handledBases.add(base2);
                return labelCallViaEntries(
                    program, listing, space, symTable, funcMgr, base2, entries, CallViaKind.PACKED_THUMB_2B, monitor
                );
            }
        }
        return 0;
    }

    private static int tryLabelArmCallVia(
        Program program,
        Listing listing,
        Memory mem,
        AddressSpace space,
        SymbolTable symTable,
        FunctionManager funcMgr,
        long addrOff,
        int reg,
        Set<Long> handledBases,
        TaskMonitor monitor
    ) {
        long base = addrOff - (reg * 4L);
        if (handledBases.contains(base) || base < GbaHardware.ROM_BASE || (base & 3L) != 0L) {
            return 0;
        }
        byte[] buf = readAvailableBytes(mem, space.getAddress(base), 15 * 4);
        int entries = detectCallViaTableEntries(buf, CallViaKind.ARM_4B);
        if (entries >= 4 && reg < entries) {
            handledBases.add(base);
            return labelCallViaEntries(
                program, listing, space, symTable, funcMgr, base, entries, CallViaKind.ARM_4B, monitor
            );
        }
        return 0;
    }

    private static int labelCallViaEntries(
        Program program,
        Listing listing,
        AddressSpace space,
        SymbolTable symTable,
        FunctionManager funcMgr,
        long baseOff,
        int entries,
        CallViaKind kind,
        TaskMonitor monitor
    ) {
        int labeled = 0;
        for (int r = 0; r < entries; r++) {
            Address entryAddr = space.getAddress(baseOff + ((long) r * kind.stride));
            String symName = "__call_via_r" + r;
            try {
                Function func = funcMgr.getFunctionAt(entryAddr);
                if (func != null) {
                    if (func.getSymbol().getSource() == SourceType.DEFAULT) {
                        func.setName(symName, SourceType.ANALYSIS);
                        labeled++;
                    }
                } else {
                    Symbol primary = symTable.getPrimarySymbol(entryAddr);
                    boolean hasCustomSymbol = (primary != null && primary.getSource() != SourceType.DEFAULT);
                    if (!hasCustomSymbol) {
                        symTable.createLabel(entryAddr, symName, SourceType.ANALYSIS);
                        labeled++;
                    }
                    // If already disassembled at this stub, also create a clean function boundary
                    // without overwriting an existing non-DEFAULT primary symbol.
                    if (listing.getInstructionAt(entryAddr) != null) {
                        CreateFunctionCmd cf = hasCustomSymbol
                            ? new CreateFunctionCmd(entryAddr)
                            : new CreateFunctionCmd(symName, entryAddr, null, SourceType.ANALYSIS);
                        cf.applyTo(program, monitor);
                    }
                }
                if (listing.getComment(CommentType.EOL, entryAddr) == null) {
                    listing.setComment(entryAddr, CommentType.EOL, "Indirect-call veneer: bx r" + r);
                }
            } catch (Exception ignored) {
            }
        }
        return labeled;
    }

    private static boolean resolveProdGVeneer(
        Program program,
        Listing listing,
        Memory mem,
        AddressSpace space,
        FunctionManager funcMgr,
        ReferenceManager refMgr,
        ProgramContext ctx,
        Register tmode,
        Address veneerAddr,
        TaskMonitor monitor
    ) {
        long veneerOff = veneerAddr.getOffset();
        long poolOff = ((veneerOff + 6L) & ~3L) + 8L;
        Address poolAddr = space.getAddress(poolOff);
        byte[] wordBytes = readBytes(mem, poolAddr, 4);
        if (wordBytes == null) {
            return false;
        }
        long rawTarget = (wordBytes[0] & 0xFFL)
            | ((wordBytes[1] & 0xFFL) << 8)
            | ((wordBytes[2] & 0xFFL) << 16)
            | ((wordBytes[3] & 0xFFL) << 24);

        ProdGTarget decoded = decodeProdGVeneer(veneerOff, rawTarget);
        if (decoded == null) {
            return false;
        }
        long targetOff = decoded.targetAddr();
        if (!decoded.thumb() && (targetOff & 3L) != 0L) {
            return false;
        }

        boolean inRom = GbaHardware.isRomAddress(targetOff) && !GbaHardware.isProtectedHeaderAddress(targetOff);
        boolean inRam = GbaHardware.isExecRamAddress(targetOff);
        if (!inRom && !inRam) {
            return false;
        }

        Address targetAddr = space.getAddress(targetOff);
        if (targetAddr.equals(veneerAddr)) {
            return false;
        }
        MemoryBlock targetBlock = mem.getBlock(targetAddr);
        if (targetBlock == null) {
            return false;
        }
        if (inRom && GbaPaddingClipper.isMemoryAddressInPaddingRun(
                mem, targetAddr, GbaPaddingClipper.DEFAULT_MIN_PADDING_RUN)) {
            return false;
        }

        // Type the literal pool entry as a 32-bit pointer if it does not overlap any instruction
        Address poolEnd = poolAddr.add(3L);
        if (!(listing.getCodeUnitContaining(poolAddr) instanceof Instruction)
                && !listing.getInstructions(new AddressSet(poolAddr, poolEnd), true).hasNext()) {
            try {
                listing.clearCodeUnits(poolAddr, poolEnd, false);
                listing.createData(poolAddr, Pointer32DataType.dataType);
            } catch (Exception ignored) {
            }
        }

        // Add jump reference from `bx ip` (veneerAddr + 8) to targetAddr
        Address bxAddr = veneerAddr.add(8L);
        refMgr.addMemoryReference(bxAddr, targetAddr, RefType.UNCONDITIONAL_JUMP, SourceType.ANALYSIS, 0);

        // Ensure veneer function exists unless veneerAddr is strictly inside another function body
        Function containing = funcMgr.getFunctionContaining(veneerAddr);
        boolean strictlyNested = (containing != null && !containing.getEntryPoint().equals(veneerAddr));
        Function veneerFunc = strictlyNested ? null : funcMgr.getFunctionAt(veneerAddr);
        if (!strictlyNested && veneerFunc == null) {
            CreateFunctionCmd cf = new CreateFunctionCmd(veneerAddr);
            cf.applyTo(program, monitor);
            veneerFunc = funcMgr.getFunctionAt(veneerAddr);
        }

        // If target is in initialized ROM, disassemble and link thunk
        if (inRom && targetBlock.isInitialized()) {
            if (listing.getInstructionContaining(targetAddr) == null) {
                try {
                    if (tmode != null) {
                        BigInteger tv = decoded.thumb() ? BigInteger.ONE : BigInteger.ZERO;
                        ctx.setRegisterValue(targetAddr, targetAddr, new RegisterValue(tmode, tv));
                    }
                    ArmDisassembleCommand dis = new ArmDisassembleCommand(targetAddr, null, decoded.thumb());
                    dis.applyTo(program, monitor);
                } catch (Exception ignored) {
                }
            }
            Function targetFunc = funcMgr.getFunctionAt(targetAddr);
            if (targetFunc == null && listing.getInstructionAt(targetAddr) != null) {
                CreateFunctionCmd cfTarget = new CreateFunctionCmd(targetAddr);
                cfTarget.applyTo(program, monitor);
                targetFunc = funcMgr.getFunctionAt(targetAddr);
            }
            if (veneerFunc != null && targetFunc != null && !veneerFunc.isThunk()
                    && !targetFunc.equals(veneerFunc)) {
                try {
                    veneerFunc.setThunkedFunction(targetFunc);
                } catch (Exception ignored) {
                }
            }
        } else if (veneerFunc != null && veneerFunc.getSymbol().getSource() == SourceType.DEFAULT) {
            try {
                veneerFunc.setName(String.format("prodg_veneer_%08x", targetOff), SourceType.ANALYSIS);
            } catch (Exception ignored) {
            }
        }

        String eol = String.format(
            "ProDG long-branch veneer -> 0x%08X (%s)",
            targetOff, decoded.thumb() ? "Thumb" : "ARM"
        );
        if (listing.getComment(CommentType.EOL, veneerAddr) == null) {
            listing.setComment(veneerAddr, CommentType.EOL, eol);
        }
        return true;
    }

    private static boolean matchesBytes(Memory mem, Address addr, byte[] pattern) {
        byte[] buf = readBytes(mem, addr, pattern.length);
        if (buf == null) {
            return false;
        }
        for (int i = 0; i < pattern.length; i++) {
            if (buf[i] != pattern[i]) {
                return false;
            }
        }
        return true;
    }

    private static byte[] readBytes(Memory mem, Address addr, int len) {
        try {
            byte[] buf = new byte[len];
            int got = mem.getBytes(addr, buf);
            return (got == len) ? buf : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] readAvailableBytes(Memory mem, Address addr, int maxLen) {
        try {
            MemoryBlock block = mem.getBlock(addr);
            if (block == null || !block.isInitialized()) {
                return null;
            }
            long avail = block.getEnd().subtract(addr) + 1L;
            if (avail <= 0L) {
                return null;
            }
            int toRead = (int) Math.min(maxLen, avail);
            byte[] buf = new byte[toRead];
            int got = mem.getBytes(addr, buf);
            if (got <= 0) {
                return null;
            }
            return (got == toRead) ? buf : Arrays.copyOf(buf, got);
        } catch (Exception e) {
            return null;
        }
    }

    private static int readU16(Instruction insn) {
        try {
            byte[] b = insn.getBytes();
            if (b == null || b.length != 2) {
                return -1;
            }
            return (b[0] & 0xFF) | ((b[1] & 0xFF) << 8);
        } catch (Exception e) {
            return -1;
        }
    }

    private static long readU32(Instruction insn) {
        try {
            byte[] b = insn.getBytes();
            if (b == null || b.length != 4) {
                return -1L;
            }
            return (b[0] & 0xFFL)
                | ((b[1] & 0xFFL) << 8)
                | ((b[2] & 0xFFL) << 16)
                | ((b[3] & 0xFFL) << 24);
        } catch (Exception e) {
            return -1L;
        }
    }
}
