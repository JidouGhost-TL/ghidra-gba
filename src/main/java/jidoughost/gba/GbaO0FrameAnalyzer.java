// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Recognizes unoptimized ({@code -O0}) Thumb frame-pointer prologues
 * ({@code push {r7, lr}; mov r7, sp} = {@code 80 b5 6f 46}) in already-disassembled
 * GBA ROM code and creates clean function boundaries without re-enabling speculative
 * Function Start Search.
 *
 * <p>Strictly non-speculative: operates only on already-disassembled instructions
 * reached via validated call/branch/switch targets or lying outside existing functions.
 */
public class GbaO0FrameAnalyzer extends AbstractAnalyzer {

    public static final String NAME = "GBA -O0 Frame Prologue Recognizer";
    private static final String DESCRIPTION =
        "Creates clean function boundaries at already-disassembled Thumb -O0 frame prologues "
            + "(push {r7, lr}; mov r7, sp) without speculative raw-byte scanning.";

    /** Thumb {@code push {r7, lr}} (little-endian {@code 80 b5}). */
    public static final int THUMB_PUSH_R7_LR = 0xB580;
    /** Thumb {@code mov r7, sp} (little-endian {@code 6f 46}). */
    public static final int THUMB_MOV_R7_SP = 0x466F;

    public GbaO0FrameAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
        setPriority(AnalysisPriority.FUNCTION_ANALYSIS.before());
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
        FunctionManager funcMgr = program.getFunctionManager();
        ReferenceManager refMgr = program.getReferenceManager();

        int created = 0;
        InstructionIterator it = listing.getInstructions(set, true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction insn = it.next();
            if (insn.getLength() != 2) {
                continue;
            }
            int hw0 = readU16(insn);
            if (hw0 != THUMB_PUSH_R7_LR) {
                continue;
            }

            Address addr = insn.getAddress();
            if (!GbaHardware.isRomAddress(addr.getOffset())
                    || GbaHardware.isProtectedHeaderAddress(addr.getOffset())) {
                continue;
            }
            if (funcMgr.getFunctionAt(addr) != null) {
                continue;
            }

            Instruction next = listing.getInstructionAt(addr.add(2L));
            if (next == null || next.getLength() != 2 || readU16(next) != THUMB_MOV_R7_SP) {
                continue;
            }

            // Only create function if reached via a validated flow reference OR not inside an existing function
            boolean hasFlowRef = hasIncomingCodeReference(refMgr, addr);
            boolean outsideFunc = funcMgr.getFunctionContaining(addr) == null;
            if (!hasFlowRef && !outsideFunc) {
                continue;
            }

            CreateFunctionCmd cf = new CreateFunctionCmd(addr);
            if (cf.applyTo(program, monitor)) {
                created++;
            }
        }

        if (created > 0) {
            log.appendMsg(String.format(
                "%s: created %d -O0 frame function(s) (push {r7, lr}; mov r7, sp).",
                NAME, created
            ));
        }
        return true;
    }

    /** Pure matcher for the 4-byte Thumb {@code -O0} frame prologue ({@code 80 b5 6f 46}). */
    public static boolean isO0FramePrologue(int hw0, int hw1) {
        return hw0 == THUMB_PUSH_R7_LR && hw1 == THUMB_MOV_R7_SP;
    }

    private static boolean hasIncomingCodeReference(ReferenceManager refMgr, Address addr) {
        ReferenceIterator rit = refMgr.getReferencesTo(addr);
        while (rit.hasNext()) {
            Reference r = rit.next();
            if (r.getReferenceType().isFlow()) {
                return true;
            }
        }
        return false;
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
}
