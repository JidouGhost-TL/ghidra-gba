// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Scans decoded ARM and Thumb {@code swi} / {@code svc} instructions and annotates
 * canonical Game Boy Advance BIOS SWI calls (0x00..0x2A) with EOL comments,
 * analysis bookmarks, and optional non-primary symbols in the {@code GBA_BIOS} namespace.
 */
public class GbaBiosSwiAnalyzer extends AbstractAnalyzer {

    public static final String NAME = "GBA BIOS SWI Annotator";
    private static final String DESCRIPTION =
        "Annotates decoded ARM and Thumb SWI/SVC instructions with canonical GBA BIOS call names, "
            + "EOL comments, bookmarks, and optional labels.";
    private static final String OPT_BOOKMARKS = "Create analysis bookmarks for BIOS SWI calls";
    private static final String OPT_LABELS = "Create non-primary GBA_BIOS labels at SWI sites";
    private static final String BOOKMARK_CATEGORY = "GBA BIOS SWI";
    private static final String BIOS_NAMESPACE = "GBA_BIOS";

    private boolean createBookmarks = true;
    private boolean createLabels = true;

    public GbaBiosSwiAnalyzer() {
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
    public void registerOptions(Options options, Program program) {
        options.registerOption(OPT_BOOKMARKS, createBookmarks, null,
            "Add an Analysis bookmark at each recognized GBA BIOS SWI instruction.");
        options.registerOption(OPT_LABELS, createLabels, null,
            "Add a non-primary symbol in the GBA_BIOS namespace at each recognized SWI call site.");
    }

    @Override
    public void optionsChanged(Options options, Program program) {
        createBookmarks = options.getBoolean(OPT_BOOKMARKS, createBookmarks);
        createLabels = options.getBoolean(OPT_LABELS, createLabels);
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
            throws CancelledException {
        Listing listing = program.getListing();
        BookmarkManager bookmarks = program.getBookmarkManager();
        SymbolTable symTable = program.getSymbolTable();
        Namespace biosNs = createLabels ? getOrCreateNamespace(symTable, program) : null;

        int annotated = 0;
        InstructionIterator it = listing.getInstructions(set, true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction insn = it.next();
            String mnem = insn.getMnemonicString();
            if (mnem == null) {
                continue;
            }
            String lower = mnem.toLowerCase();
            if (!lower.startsWith("swi") && !lower.startsWith("svc")) {
                continue;
            }

            int swiNum = extractSwiNumber(insn);
            if (swiNum < 0) {
                continue;
            }

            GbaHardware.BiosSwi swi = GbaHardware.BIOS_SWIS.get(swiNum);
            if (swi == null) {
                continue;
            }

            Address addr = insn.getAddress();
            String eol = String.format("BIOS SWI 0x%02X: %s", swi.number(), swi.signature());
            String existing = listing.getComment(CommentType.EOL, addr);
            if (existing == null || existing.isBlank()) {
                listing.setComment(addr, CommentType.EOL, eol);
            } else if (!existing.contains(swi.name())) {
                listing.setComment(addr, CommentType.EOL, existing + " | " + eol);
            }

            if (createBookmarks) {
                bookmarks.setBookmark(
                    addr,
                    BookmarkType.ANALYSIS,
                    BOOKMARK_CATEGORY,
                    String.format("SWI 0x%02X %s", swi.number(), swi.name())
                );
            }

            if (createLabels && biosNs != null && program.getFunctionManager().getFunctionAt(addr) == null) {
                String symName = String.format("SWI_%02X_%s_%08x", swi.number(), swi.name(), addr.getOffset());
                try {
                    if (symTable.getSymbol(symName, addr, biosNs) == null) {
                        symTable.createLabel(addr, symName, biosNs, SourceType.ANALYSIS);
                    }
                } catch (Exception ignored) {
                }
            }
            annotated++;
        }

        if (annotated > 0) {
            log.appendMsg(NAME + ": annotated " + annotated + " GBA BIOS SWI call(s).");
        }
        return true;
    }

    /**
     * Extract the canonical GBA BIOS SWI number (0x00..0xFF) from an ARM or Thumb SWI instruction.
     *
     * <p>In Thumb mode (2-byte instruction), the immediate is encoded directly in bits 0..7.
     * In ARM mode (4-byte instruction), GBA BIOS expects {@code N << 16} (bits 16..23),
     * with a fallback for toolchains that emit raw {@code N <= 0xFF}.
     */
    public static int extractSwiNumber(Instruction insn) {
        if (insn == null) {
            return -1;
        }
        if (insn.getNumOperands() >= 1) {
            Scalar s = insn.getScalar(0);
            if (s != null) {
                return decodeSwiImmediate(s.getUnsignedValue(), insn.getLength());
            }
        }
        try {
            byte[] bytes = insn.getBytes();
            if (bytes.length == 2) {
                return bytes[0] & 0xFF;
            }
            if (bytes.length == 4) {
                long imm24 = (bytes[0] & 0xFFL)
                    | ((bytes[1] & 0xFFL) << 8)
                    | ((bytes[2] & 0xFFL) << 16);
                return decodeSwiImmediate(imm24, 4);
            }
        } catch (Exception ignored) {
        }
        return -1;
    }

    /** Pure helper for unit testing ARM vs Thumb SWI immediate decoding. */
    public static int decodeSwiImmediate(long rawImm, int insnLenBytes) {
        if (insnLenBytes == 2) {
            return (int) (rawImm & 0xFFL);
        }
        if (rawImm > 0xFFL) {
            return (int) ((rawImm >>> 16) & 0xFFL);
        }
        return (int) (rawImm & 0xFFL);
    }

    private static Namespace getOrCreateNamespace(SymbolTable symTable, Program program) {
        Namespace global = program.getGlobalNamespace();
        Namespace ns = symTable.getNamespace(BIOS_NAMESPACE, global);
        if (ns != null) {
            return ns;
        }
        try {
            return symTable.createNameSpace(global, BIOS_NAMESPACE, SourceType.ANALYSIS);
        } catch (Exception e) {
            return global;
        }
    }
}
