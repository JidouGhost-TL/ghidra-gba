// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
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
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Pointer32DataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Recovers inline Thumb switch-table dispatchers in already-disassembled GBA ROM code.
 *
 * <p>Handles the three empirical inline Thumb switch idioms observed across retail GBA ROMs:
 * <ol>
 *   <li>GCC / {@code agbcc} 5-instruction 32-bit pointer table:
 *       {@code lsls rX, rY, #2; ldr rZ, [pc, #imm]; adds rX, rX, rZ; ldr rX, [rX]; mov pc, rX}</li>
 *   <li>GCC 3.x fused 4-instruction 32-bit pointer table:
 *       {@code ldr rZ, [pc, #imm]; lsls rX, rY, #2; ldr rX, [rX, rZ]; mov pc, rX}</li>
 *   <li>ARM ADS / SDT 8-bit PC-relative byte offset table:
 *       {@code adr rD, #4|#8; ldrb rD, [rD, rY]; lsls rD, rD, #1; add pc, rD}</li>
 * </ol>
 *
 * <p>Strictly non-speculative: inspects only already-disassembled Thumb instructions and
 * validates every recovered case target against the enclosing ROM block, header protection,
 * and padding-run guards before disassembling or wiring {@code COMPUTED_JUMP} references.
 */
public class GbaThumbSwitchAnalyzer extends AbstractAnalyzer {

    public static final String NAME = "GBA Thumb Inline Switch Recovery";
    private static final String DESCRIPTION =
        "Recovers GCC/agbcc 32-bit and ARM ADS 8-bit inline Thumb switch tables from already-disassembled code, "
            + "wiring COMPUTED_JUMP references, JumpTable overrides, and typed jump tables.";

    public static final int MAX_SWITCH_CASES = 256;
    private static final int MAX_FALLBACK_CASES = 128;
    private static final long MAX_32BIT_CASE_SPAN = 0x10000L;
    private static final long MAX_8BIT_CASE_SPAN = 0x2000L;

    /** Recognized inline Thumb switch idiom kind. */
    public enum SwitchKind {
        GCC_32BIT_5INSN,
        GCC3_32BIT_4INSN,
        ADS_8BIT_PCREL
    }

    /** Decoded inline Thumb switch pattern match. */
    public record SwitchMatch(
        SwitchKind kind,
        long startAddr,
        long dispatchAddr,
        int indexReg,
        long literalPoolAddr,
        long directTableAddr
    ) {
    }

    public GbaThumbSwitchAnalyzer() {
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
        ReferenceManager refMgr = program.getReferenceManager();
        ProgramContext ctx = program.getProgramContext();
        Register tmode = ctx.getRegister("TMode");

        int recovered = 0;
        int gcc5Count = 0;
        int gcc3Count = 0;
        int ads8Count = 0;
        int totalTargetsWired = 0;

        InstructionIterator it = listing.getInstructions(set, true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction insn = it.next();
            if (insn.getLength() != 2) {
                continue;
            }
            int hw = readU16(insn);
            if (hw < 0) {
                continue;
            }
            boolean isMovPc = (hw & 0xFFC7) == 0x4687;
            boolean isAddPc = (hw & 0xFFC7) == 0x4487;
            if (!isMovPc && !isAddPc) {
                continue;
            }

            Address dispatchAddr = insn.getAddress();
            MemoryBlock romBlock = mem.getBlock(dispatchAddr);
            if (romBlock == null || !romBlock.isInitialized()
                    || !GbaHardware.isRomAddress(dispatchAddr.getOffset())) {
                continue;
            }

            if (countComputedJumpRefs(refMgr, dispatchAddr) >= 2) {
                continue;
            }

            SwitchMatch match = tryMatchAtDispatch(listing, insn, hw, isMovPc);
            if (match == null) {
                continue;
            }

            long tableAddrOff;
            if (match.kind() == SwitchKind.ADS_8BIT_PCREL) {
                tableAddrOff = match.directTableAddr();
            } else {
                long rawPtr = readU32(mem, space, match.literalPoolAddr());
                if (rawPtr < 0) {
                    continue;
                }
                tableAddrOff = GbaHardware.normalizeRomAddress(rawPtr);
                if ((tableAddrOff & 3L) != 0L) {
                    continue;
                }
            }

            Address tableAddr = space.getAddress(tableAddrOff);
            if (!romBlock.contains(tableAddr) || GbaHardware.isProtectedHeaderAddress(tableAddrOff)) {
                continue;
            }

            int[] preHws = readPrecedingThumbHalfwords(listing, space.getAddress(match.startAddr()), 8);
            int boundedCount = inferCaseCountFromGuard(preHws, preHws.length, match.indexReg());

            List<Long> targetOffsets;
            int tableEntries;
            if (match.kind() == SwitchKind.ADS_8BIT_PCREL) {
                targetOffsets = extractAds8Targets(
                    mem, space, romBlock, tableAddrOff, match.dispatchAddr(), boundedCount
                );
                tableEntries = targetOffsets.size();
            } else {
                targetOffsets = extractPointer32Targets(
                    mem, space, romBlock, tableAddrOff, match.dispatchAddr(), boundedCount
                );
                tableEntries = targetOffsets.size();
            }

            if (tableEntries < 2) {
                continue;
            }

            Set<Address> uniqueTargets = new LinkedHashSet<>();
            for (long tOff : targetOffsets) {
                uniqueTargets.add(space.getAddress(tOff));
            }
            if (uniqueTargets.size() < 2) {
                continue;
            }

            // Type the jump table if it does not collide with decoded instructions
            if (match.kind() == SwitchKind.ADS_8BIT_PCREL) {
                typeTableData(listing, tableAddr, tableEntries, 1, ByteDataType.dataType);
            } else {
                typeTableData(listing, tableAddr, tableEntries, 4, Pointer32DataType.dataType);
            }

            // Wire COMPUTED_JUMP references and disassemble validated Thumb targets
            ArrayList<Address> orderedTargets = new ArrayList<>(uniqueTargets);
            for (Address targetAddr : orderedTargets) {
                refMgr.addMemoryReference(
                    dispatchAddr, targetAddr, RefType.COMPUTED_JUMP, SourceType.ANALYSIS, 0
                );
                if (listing.getInstructionContaining(targetAddr) == null) {
                    disassembleThumbTarget(program, ctx, tmode, targetAddr, monitor);
                }
            }

            // Write Ghidra JumpTable override and fix up enclosing function body
            Function func = program.getFunctionManager().getFunctionContaining(dispatchAddr);
            if (func != null) {
                try {
                    JumpTable jt = new JumpTable(dispatchAddr, orderedTargets, true, 0);
                    jt.writeOverride(func);
                } catch (Exception ignored) {
                }
                try {
                    CreateFunctionCmd.fixupFunctionBody(program, func, monitor);
                } catch (Exception ignored) {
                }
            }

            String comment = String.format(
                "GBA %s switch (%d cases, table @ 0x%08X)",
                match.kind().name(), tableEntries, tableAddrOff
            );
            if (listing.getComment(CommentType.EOL, dispatchAddr) == null) {
                listing.setComment(dispatchAddr, CommentType.EOL, comment);
            }

            recovered++;
            totalTargetsWired += orderedTargets.size();
            switch (match.kind()) {
                case GCC_32BIT_5INSN -> gcc5Count++;
                case GCC3_32BIT_4INSN -> gcc3Count++;
                case ADS_8BIT_PCREL -> ads8Count++;
            }
        }

        if (recovered > 0) {
            log.appendMsg(String.format(
                "%s: recovered %d inline Thumb switch table(s) (gcc5=%d gcc3=%d ads8=%d, targets=%d).",
                NAME, recovered, gcc5Count, gcc3Count, ads8Count, totalTargetsWired
            ));
        }
        return true;
    }

    private static SwitchMatch tryMatchAtDispatch(Listing listing, Instruction dispatchInsn, int hwDispatch, boolean isMovPc) {
        long dAddr = dispatchInsn.getAddress().getOffset();
        if (isMovPc) {
            int[] hws5 = readContiguousWindow(listing, dispatchInsn, 5);
            if (hws5 != null) {
                SwitchMatch m = matchGcc5Insn(hws5, dAddr);
                if (m != null) {
                    return m;
                }
            }
            int[] hws4 = readContiguousWindow(listing, dispatchInsn, 4);
            if (hws4 != null) {
                return matchGcc3Fused4Insn(hws4, dAddr);
            }
            return null;
        } else {
            int[] hws4 = readContiguousWindow(listing, dispatchInsn, 4);
            if (hws4 != null) {
                return matchAds8Bit(hws4, dAddr);
            }
            return null;
        }
    }

    /**
     * Pure matcher for GCC / {@code agbcc} 5-instruction inline 32-bit Thumb switch:
     * {@code lsls rX, rY, #2; ldr rZ, [pc, #imm]; adds rX, rX, rZ; ldr rX, [rX]; mov pc, rX}.
     */
    public static SwitchMatch matchGcc5Insn(int[] hws, long dispatchAddr) {
        if (hws == null || hws.length != 5) {
            return null;
        }
        int hw0 = hws[0];
        int hw1 = hws[1];
        int hw2 = hws[2];
        int hw3 = hws[3];
        int hw4 = hws[4];

        // i4: mov pc, rX (0x4687 | (rX << 3), rX in 0..7)
        if ((hw4 & 0xFFC7) != 0x4687) {
            return null;
        }
        int rX = (hw4 >>> 3) & 0x7;

        // i3: ldr rX, [rX, #0]
        if (hw3 != (0x6800 | (rX << 3) | rX)) {
            return null;
        }

        // i2: adds rX, rX, rZ  OR  adds rX, rZ, rX
        if ((hw2 & 0xFE00) != 0x1800) {
            return null;
        }
        int addRd = hw2 & 0x7;
        int addRn = (hw2 >>> 3) & 0x7;
        int addRm = (hw2 >>> 6) & 0x7;
        if (addRd != rX) {
            return null;
        }
        int rZ;
        if (addRn == rX) {
            rZ = addRm;
        } else if (addRm == rX) {
            rZ = addRn;
        } else {
            return null;
        }
        if (rZ == rX) {
            return null;
        }

        // i1: ldr rZ, [pc, #imm8*4]
        if ((hw1 & 0xF800) != 0x4800 || ((hw1 >>> 8) & 0x7) != rZ) {
            return null;
        }
        int imm8 = hw1 & 0xFF;
        long i1Addr = dispatchAddr - 6L;
        long poolAddr = ((i1Addr + 4L) & ~3L) + (imm8 * 4L);

        // i0: lsls rX, rY, #2
        if ((hw0 & 0xFFC0) != 0x0080 || (hw0 & 0x7) != rX) {
            return null;
        }
        int rY = (hw0 >>> 3) & 0x7;

        return new SwitchMatch(SwitchKind.GCC_32BIT_5INSN, dispatchAddr - 8L, dispatchAddr, rY, poolAddr, -1L);
    }

    /**
     * Pure matcher for GCC 3.x fused 4-instruction inline 32-bit Thumb switch:
     * {@code ldr rZ, [pc, #imm]; lsls rS, rY, #2; ldr rX, [rS, rZ]; mov pc, rX}.
     */
    public static SwitchMatch matchGcc3Fused4Insn(int[] hws, long dispatchAddr) {
        if (hws == null || hws.length != 4) {
            return null;
        }
        int hw0 = hws[0];
        int hw1 = hws[1];
        int hw2 = hws[2];
        int hw3 = hws[3];

        // i3: mov pc, rX
        if ((hw3 & 0xFFC7) != 0x4687) {
            return null;
        }
        int rX = (hw3 >>> 3) & 0x7;

        // i1: lsls rS, rY, #2
        if ((hw1 & 0xFFC0) != 0x0080) {
            return null;
        }
        int rS = hw1 & 0x7;
        int rY = (hw1 >>> 3) & 0x7;

        // i2: ldr rX, [rS, rZ]  OR  ldr rX, [rZ, rS]
        if ((hw2 & 0xFE00) != 0x5800) {
            return null;
        }
        int ldrRt = hw2 & 0x7;
        int ldrRn = (hw2 >>> 3) & 0x7;
        int ldrRm = (hw2 >>> 6) & 0x7;
        if (ldrRt != rX) {
            return null;
        }
        int rZ;
        if (ldrRn == rS) {
            rZ = ldrRm;
        } else if (ldrRm == rS) {
            rZ = ldrRn;
        } else {
            return null;
        }
        if (rS == rZ) {
            return null;
        }

        // i0: ldr rZ, [pc, #imm8*4]
        if ((hw0 & 0xF800) != 0x4800 || ((hw0 >>> 8) & 0x7) != rZ) {
            return null;
        }
        int imm8 = hw0 & 0xFF;
        long i0Addr = dispatchAddr - 6L;
        long poolAddr = ((i0Addr + 4L) & ~3L) + (imm8 * 4L);

        return new SwitchMatch(SwitchKind.GCC3_32BIT_4INSN, i0Addr, dispatchAddr, rY, poolAddr, -1L);
    }

    /**
     * Pure matcher for ARM ADS / SDT inline 8-bit PC-relative Thumb switch:
     * {@code adr rD, #4|#8; ldrb rD, [rD, rY]; lsls rD, rD, #1; add pc, rD}.
     */
    public static SwitchMatch matchAds8Bit(int[] hws, long dispatchAddr) {
        if (hws == null || hws.length != 4) {
            return null;
        }
        int hw0 = hws[0];
        int hw1 = hws[1];
        int hw2 = hws[2];
        int hw3 = hws[3];

        // i3: add pc, rD (0x4487 | (rD << 3), rD in 0..7)
        if ((hw3 & 0xFFC7) != 0x4487) {
            return null;
        }
        int rD = (hw3 >>> 3) & 0x7;

        // i2: lsls rD, rD, #1
        if (hw2 != (0x0040 | (rD << 3) | rD)) {
            return null;
        }

        // i1: ldrb rD, [rD, rY]  OR  ldrb rD, [rY, rD]
        if ((hw1 & 0xFE00) != 0x5C00) {
            return null;
        }
        int ldrbRt = hw1 & 0x7;
        int ldrbRn = (hw1 >>> 3) & 0x7;
        int ldrbRm = (hw1 >>> 6) & 0x7;
        if (ldrbRt != rD) {
            return null;
        }
        int rY;
        if (ldrbRn == rD) {
            rY = ldrbRm;
        } else if (ldrbRm == rD) {
            rY = ldrbRn;
        } else {
            return null;
        }
        if (rY == rD) {
            return null;
        }

        // i0: adr rD, [pc, #imm8*4] (0xA000 | (rD << 8) | imm8), imm8 typically 1 or 2
        if ((hw0 & 0xF800) != 0xA000 || ((hw0 >>> 8) & 0x7) != rD) {
            return null;
        }
        int imm8 = hw0 & 0xFF;
        if (imm8 < 1 || imm8 > 4) {
            return null;
        }
        long i0Addr = dispatchAddr - 6L;
        long tableAddr = ((i0Addr + 4L) & ~3L) + (imm8 * 4L);

        return new SwitchMatch(SwitchKind.ADS_8BIT_PCREL, i0Addr, dispatchAddr, rY, -1L, tableAddr);
    }

    /**
     * Pure helper to infer switch case count from the preceding Thumb guard sequence:
     * {@code cmp rY, #N} + {@code bhi}/{@code bgt}/{@code bcs}/{@code bge} (or inverted
     * {@code bls/ble/bcc/blt +0; b default}).
     *
     * @param preHws Thumb halfwords immediately preceding the switch start (chronological order)
     * @param count number of valid entries in {@code preHws}
     * @param indexReg switch index register (0..7)
     * @return inferred case count in {@code [2, MAX_SWITCH_CASES]}, or {@code -1} if not found
     */
    public static int inferCaseCountFromGuard(int[] preHws, int count, int indexReg) {
        if (preHws == null || count < 2 || count > preHws.length || indexReg < 0 || indexReg > 7) {
            return -1;
        }
        int lastIdx = count - 1;
        int lastHw = preHws[lastIdx];

        boolean addOne;
        int condIdx;

        // Pattern 1: direct guard branch right before switch (bhi/bgt/bcs/bge)
        int lastHi = lastHw & 0xFF00;
        if (lastHi == 0xD800 || lastHi == 0xDC00) {
            // bhi (unsigned >) or bgt (signed >) -> valid cases are 0..N => N+1 cases
            addOne = true;
            condIdx = lastIdx;
        } else if (lastHi == 0xD200 || lastHi == 0xDA00) {
            // bcs/bhs (unsigned >=) or bge (signed >=) -> valid cases are 0..N-1 => N cases
            addOne = false;
            condIdx = lastIdx;
        } else if ((lastHw & 0xF800) == 0xE000 && count >= 3) {
            // Pattern 2: inverted guard `bls/ble/bcc/blt +0; b default`
            int prevHw = preHws[lastIdx - 1];
            int prevHi = prevHw & 0xFF00;
            int prevImm = prevHw & 0xFF;
            if ((prevHi == 0xD900 || prevHi == 0xDD00) && prevImm == 0x00) {
                addOne = true;
                condIdx = lastIdx - 1;
            } else if ((prevHi == 0xD300 || prevHi == 0xDB00) && prevImm == 0x00) {
                addOne = false;
                condIdx = lastIdx - 1;
            } else {
                return -1;
            }
        } else {
            return -1;
        }

        // Walk back up to 6 halfwords before condIdx for `cmp rY, #N` (0x2800 | (rY << 8) | N),
        // stopping on any flag-clobbering or control-flow Thumb instruction.
        int cmpOpcode = 0x2800 | (indexReg << 8);
        int limit = Math.max(0, condIdx - 6);
        for (int i = condIdx - 1; i >= limit; i--) {
            int hw = preHws[i];
            if ((hw & 0xFF00) == cmpOpcode) {
                int n = hw & 0xFF;
                int cases = addOne ? (n + 1) : n;
                return (cases >= 2 && cases <= MAX_SWITCH_CASES) ? cases : -1;
            }
            if (!isNonFlagSettingThumbInsn(hw)) {
                break;
            }
        }
        return -1;
    }

    /**
     * Returns true iff the 16-bit Thumb instruction {@code hw} does not modify CPSR flags
     * and does not alter control flow (safe to step past when scanning back from a guard branch
     * to its governing {@code cmp}).
     */
    private static boolean isNonFlagSettingThumbInsn(int hw) {
        int hi4 = hw & 0xF000;
        // ldr/str (reg offset, imm word/byte, imm halfword, sp-relative), adr/add sp, ldmia/stmia
        if (hi4 == 0x5000 || hi4 == 0x6000 || hi4 == 0x7000
                || hi4 == 0x8000 || hi4 == 0x9000 || hi4 == 0xA000 || hi4 == 0xC000) {
            return true;
        }
        // PC-relative ldr Rd, [pc, #imm]
        if ((hw & 0xF800) == 0x4800) {
            return true;
        }
        // High-register add/mov (excluding cmp 0x45xx, bx 0x47xx, and writes to pc)
        if ((hw & 0xFF00) == 0x4400 || (hw & 0xFF00) == 0x4600) {
            return (hw & 0x0087) != 0x0087;
        }
        // add/sub sp, #imm
        if ((hw & 0xFF00) == 0xB000) {
            return true;
        }
        // push {rlist[, lr]}
        if ((hw & 0xFE00) == 0xB400) {
            return true;
        }
        // pop {rlist} without pc (0xBDxx pops pc and returns)
        return (hw & 0xFF00) == 0xBC00;
    }

    private static List<Long> extractPointer32Targets(
        Memory mem,
        AddressSpace space,
        MemoryBlock romBlock,
        long tableAddrOff,
        long dispatchAddrOff,
        int boundedCount
    ) {
        int maxEntries = (boundedCount > 0) ? boundedCount : MAX_FALLBACK_CASES;
        List<Long> targets = new ArrayList<>();
        for (int i = 0; i < maxEntries; i++) {
            long entryOff = tableAddrOff + (i * 4L);
            Address entryAddr = space.getAddress(entryOff);
            if (!romBlock.contains(entryAddr) || !romBlock.contains(entryAddr.add(3L))) {
                if (boundedCount > 0) {
                    return List.of();
                }
                break;
            }
            long raw = readU32(mem, space, entryOff);
            if (raw < 0) {
                if (boundedCount > 0) {
                    return List.of();
                }
                break;
            }
            long norm = GbaHardware.normalizeRomAddress(raw & ~1L);
            if (!isValidSwitchTarget(mem, space, romBlock, norm, dispatchAddrOff, MAX_32BIT_CASE_SPAN)) {
                if (boundedCount > 0) {
                    return List.of();
                }
                break;
            }
            targets.add(norm);
        }
        if (boundedCount > 0 && targets.size() != boundedCount) {
            return List.of();
        }
        return targets;
    }

    private static List<Long> extractAds8Targets(
        Memory mem,
        AddressSpace space,
        MemoryBlock romBlock,
        long tableAddrOff,
        long dispatchAddrOff,
        int boundedCount
    ) {
        int maxEntries = (boundedCount > 0) ? boundedCount : MAX_FALLBACK_CASES;
        long basePc = dispatchAddrOff + 4L;
        long minTarget = Long.MAX_VALUE;
        List<Long> targets = new ArrayList<>();

        for (int i = 0; i < maxEntries; i++) {
            long entryAddr = tableAddrOff + i;
            if (boundedCount < 0 && entryAddr >= minTarget) {
                break;
            }
            Address addr = space.getAddress(entryAddr);
            if (!romBlock.contains(addr)) {
                if (boundedCount > 0) {
                    return List.of();
                }
                break;
            }
            int b;
            try {
                b = mem.getByte(addr) & 0xFF;
            } catch (Exception e) {
                return List.of();
            }
            long targetOff = basePc + ((long) b << 1);
            if (targetOff <= tableAddrOff
                    || !isValidSwitchTarget(mem, space, romBlock, targetOff, dispatchAddrOff, MAX_8BIT_CASE_SPAN)) {
                if (boundedCount > 0) {
                    return List.of();
                }
                break;
            }
            if (targetOff < minTarget) {
                minTarget = targetOff;
            }
            targets.add(targetOff);
        }

        if (boundedCount > 0 && targets.size() != boundedCount) {
            return List.of();
        }
        // Sanity check: table bytes must not overlap the earliest case target
        if (tableAddrOff + targets.size() > minTarget) {
            return List.of();
        }
        return targets;
    }

    private static boolean isValidSwitchTarget(
        Memory mem,
        AddressSpace space,
        MemoryBlock romBlock,
        long targetOff,
        long dispatchAddrOff,
        long maxSpan
    ) {
        if ((targetOff & 1L) != 0L) {
            return false;
        }
        if (!GbaHardware.isRomAddress(targetOff) || GbaHardware.isProtectedHeaderAddress(targetOff)) {
            return false;
        }
        if (Math.abs(targetOff - dispatchAddrOff) > maxSpan) {
            return false;
        }
        Address addr = space.getAddress(targetOff);
        if (!romBlock.contains(addr)) {
            return false;
        }
        return !GbaPaddingClipper.isMemoryAddressInPaddingRun(
            mem, addr, GbaPaddingClipper.DEFAULT_MIN_PADDING_RUN
        );
    }

    private static int[] readContiguousWindow(Listing listing, Instruction endInsn, int count) {
        int[] hws = new int[count];
        Instruction cur = endInsn;
        long expectedAddr = endInsn.getAddress().getOffset();
        for (int i = count - 1; i >= 0; i--) {
            if (cur == null || cur.getLength() != 2 || cur.getAddress().getOffset() != expectedAddr) {
                return null;
            }
            int hw = readU16(cur);
            if (hw < 0) {
                return null;
            }
            hws[i] = hw;
            if (i > 0) {
                expectedAddr -= 2L;
                cur = listing.getInstructionAt(endInsn.getAddress().getNewAddress(expectedAddr));
            }
        }
        return hws;
    }

    private static int[] readPrecedingThumbHalfwords(Listing listing, Address startAddr, int maxCount) {
        List<Integer> rev = new ArrayList<>(maxCount);
        long curOff = startAddr.getOffset();
        for (int i = 0; i < maxCount; i++) {
            curOff -= 2L;
            if (curOff < GbaHardware.ROM_BASE) {
                break;
            }
            Instruction insn = listing.getInstructionAt(startAddr.getNewAddress(curOff));
            if (insn == null || insn.getLength() != 2) {
                break;
            }
            int hw = readU16(insn);
            if (hw < 0) {
                break;
            }
            rev.add(hw);
        }
        int n = rev.size();
        int[] out = new int[n];
        for (int i = 0; i < n; i++) {
            out[i] = rev.get(n - 1 - i);
        }
        return out;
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

    private static long readU32(Memory mem, AddressSpace space, long addrOff) {
        try {
            Address addr = space.getAddress(addrOff);
            if (!mem.contains(addr)) {
                return -1L;
            }
            byte[] b = new byte[4];
            if (mem.getBytes(addr, b) != 4) {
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

    private static int countComputedJumpRefs(ReferenceManager refMgr, Address addr) {
        int count = 0;
        for (Reference ref : refMgr.getReferencesFrom(addr)) {
            if (ref.getReferenceType().isComputed() && ref.getReferenceType().isJump()) {
                count++;
            }
        }
        return count;
    }

    private static void typeTableData(
        Listing listing,
        Address tableAddr,
        int count,
        int elemSize,
        DataType elemType
    ) {
        long totalBytes = (long) count * elemSize;
        Address endAddr = tableAddr.add(totalBytes - 1L);
        if (listing.getCodeUnitContaining(tableAddr) instanceof Instruction) {
            return;
        }
        if (listing.getInstructions(new AddressSet(tableAddr, endAddr), true).hasNext()) {
            return;
        }
        try {
            listing.clearCodeUnits(tableAddr, endAddr, false);
            DataType arr = new ArrayDataType(elemType, count, elemSize);
            listing.createData(tableAddr, arr);
        } catch (Exception ignored) {
        }
    }

    private static void disassembleThumbTarget(
        Program program,
        ProgramContext ctx,
        Register tmode,
        Address targetAddr,
        TaskMonitor monitor
    ) {
        try {
            if (tmode != null) {
                ctx.setRegisterValue(targetAddr, targetAddr, new RegisterValue(tmode, BigInteger.ONE));
            }
            ArmDisassembleCommand dis = new ArmDisassembleCommand(targetAddr, null, true);
            dis.applyTo(program, monitor);
        } catch (Exception ignored) {
        }
    }
}
