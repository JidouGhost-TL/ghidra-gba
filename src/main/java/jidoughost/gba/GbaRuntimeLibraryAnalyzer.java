// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import java.util.List;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Auto-labels canonical GBA standard runtime library functions and {@code libagbsyscall.a}
 * BIOS SWI wrappers on already-discovered functions.
 *
 * <p>Clean-room binary signatures derived strictly from our retail GBA ROM corpus:
 * <ul>
 *   <li>{@code libagbsyscall.a} Thumb {@code swi #N; bx lr} wrappers ({@code 0x00..0x2A})</li>
 *   <li>{@code libgcc} Thumb/ARM {@code __divsi3}, {@code __udivsi3}, {@code __modsi3}, {@code __umodsi3}</li>
 *   <li>{@code newlib} Thumb {@code memcpy}, {@code memset}</li>
 *   <li>ARM ADS / SDT {@code __rt_sdiv}, {@code __rt_udiv}, {@code __rt_udiv10},
 *       {@code __rt_memcpy}, {@code __rt_memcpy_w}, {@code __rt_memclr}, {@code __rt_memclr_w},
 *       and C++ global initializer {@code __cpp_initialize__aeabi_}</li>
 * </ul>
 *
 * <p>Strictly non-speculative: inspects only already-created functions with default names
 * ({@code SourceType.DEFAULT}) and never disassembles unanalyzed bytes.
 */
public class GbaRuntimeLibraryAnalyzer extends AbstractAnalyzer {

    public static final String NAME = "GBA Runtime & BIOS Wrapper Labeler";
    private static final String DESCRIPTION =
        "Labels canonical libagbsyscall.a BIOS SWI wrappers, libgcc div/mod helpers, newlib memcpy/memset, "
            + "and ARM ADS __rt_* runtime routines on already-discovered functions.";

    /** Masked byte-pattern signature for a standard runtime function entry. */
    public record RuntimeSignature(
        String name,
        String category,
        boolean thumb,
        byte[] bytes,
        byte[] mask,
        String comment
    ) {
        public boolean matches(byte[] buf) {
            if (buf == null || buf.length < bytes.length) {
                return false;
            }
            for (int i = 0; i < bytes.length; i++) {
                int m = (mask != null) ? (mask[i] & 0xFF) : 0xFF;
                if ((buf[i] & m) != (bytes[i] & m)) {
                    return false;
                }
            }
            return true;
        }
    }

    /** Clean-room runtime library signatures derived from our retail GBA ROM corpus. */
    public static final List<RuntimeSignature> SIGNATURES = List.of(
        // libgcc Thumb div/mod (with beq #imm8 byte masked for __div0 distance independence)
        sigMasked(
            "__divsi3", "libgcc", true,
            "002900d010b4041c4c40a44601230022",
            "ffff00ffffffffffffffffffffffffff",
            "libgcc Thumb signed 32-bit integer division"
        ),
        sigMasked(
            "__udivsi3", "libgcc", true,
            "002900d00123002210b48842",
            "ffff00ffffffffffffffffff",
            "libgcc Thumb unsigned 32-bit integer division"
        ),
        sigMasked(
            "__modsi3", "libgcc", true,
            "0123002900d000d5494210b401b40028",
            "ffffffff00ffffffffffffffffffffff",
            "libgcc Thumb signed 32-bit integer modulo"
        ),
        sigMasked(
            "__umodsi3", "libgcc", true,
            "002900d00123884200d2f74610b4",
            "ffff00ffffffffffffffffffffff",
            "libgcc Thumb unsigned 32-bit integer modulo"
        ),
        // libgcc ARM div
        sigExact(
            "__divsi3", "libgcc", false,
            "01c020e00130a0e30020a0e3000051e3",
            "libgcc ARM signed 32-bit integer division"
        ),
        // newlib Thumb memcpy / memset
        sigExact(
            "memcpy", "newlib", true,
            "30b5051c2c1c0b1c0f2a19d9181c2843",
            "newlib Thumb memcpy(dst, src, len)"
        ),
        sigExact(
            "memset", "newlib", true,
            "30b5051c0c1c2b1c032a1cd903202840",
            "newlib Thumb memset(dst, val, len)"
        ),
        // ARM ADS / SDT __rt_* helpers
        sigExact(
            "__rt_sdiv", "arm_ads", false,
            "802410e200006042413032e000106122",
            "ARM ADS signed 32-bit integer division"
        ),
        sigExact(
            "__rt_udiv", "arm_ads", false,
            "0020a0e3a1c170e02000003a21c470e0",
            "ARM ADS unsigned 32-bit integer division"
        ),
        sigExact(
            "__rt_udiv10", "arm_ads", false,
            "0a1040e2200140e0200280e0200480e0",
            "ARM ADS unsigned divide by 10"
        ),
        sigExact(
            "__rt_memclr", "arm_ads", false,
            "0020a0e3040051e30800003a03c010e2",
            "ARM ADS byte-aligned zero fill"
        ),
        sigExact(
            "__rt_memclr_w", "arm_ads", false,
            "0020a0e300402de90230a0e102c0a0e1",
            "ARM ADS word-aligned zero fill"
        ),
        sigExact(
            "__rt_memcpy", "arm_ads", false,
            "030052e33e00009a03c010e20800000a",
            "ARM ADS byte-aligned memcpy"
        ),
        sigExact(
            "__rt_memcpy_w", "arm_ads", false,
            "10402de9202052e20500003a1850b128",
            "ARM ADS word-aligned memcpy"
        ),
        sigExact(
            "__cpp_initialize__aeabi_", "arm_ads", true,
            "38b5084c7c44084d7d44ac4206d02068",
            "ARM ADS C++ static constructor initializer"
        )
    );

    public GbaRuntimeLibraryAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.FUNCTION_ANALYZER);
        setPriority(AnalysisPriority.FUNCTION_ANALYSIS.after());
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
        FunctionManager funcMgr = program.getFunctionManager();
        Memory mem = program.getMemory();
        Listing listing = program.getListing();

        int biosLabeled = 0;
        int runtimeLabeled = 0;
        byte[] buf = new byte[20];

        FunctionIterator it = funcMgr.getFunctions(set, true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Function func = it.next();
            if (func.isThunk() || func.isExternal()) {
                continue;
            }
            if (func.getSymbol().getSource() != SourceType.DEFAULT) {
                continue;
            }
            Address entry = func.getEntryPoint();
            if (!GbaHardware.isRomAddress(entry.getOffset())) {
                continue;
            }

            int got;
            try {
                got = mem.getBytes(entry, buf);
            } catch (Exception e) {
                continue;
            }
            if (got < 4) {
                continue;
            }

            // 1) Check libagbsyscall.a Thumb (`swi #N; bx lr`) or ARM (`swi #N<<16; bx lr`) BIOS SWI wrapper
            boolean wordAligned = (entry.getOffset() & 3L) == 0L;
            GbaHardware.BiosSwi swi = matchBiosSwiWrapper(buf, wordAligned);
            if (swi != null) {
                try {
                    func.setName(swi.name(), SourceType.ANALYSIS);
                    if (listing.getComment(CommentType.EOL, entry) == null) {
                        listing.setComment(
                            entry, CommentType.EOL,
                            String.format("libagbsyscall BIOS SWI 0x%02X: %s", swi.number(), swi.signature())
                        );
                    }
                    biosLabeled++;
                } catch (Exception ignored) {
                }
                continue;
            }

            // 2) Check standard runtime library signatures (direct or after 4B Thumb `bx pc` interworking header)
            if (got >= 12) {
                RuntimeSignature sig = matchRuntimeSignature(buf, got, wordAligned);
                if (sig != null) {
                    try {
                        func.setName(sig.name(), SourceType.ANALYSIS);
                        if (listing.getComment(CommentType.EOL, entry) == null) {
                            listing.setComment(entry, CommentType.EOL, sig.comment());
                        }
                        runtimeLabeled++;
                    } catch (Exception ignored) {
                    }
                }
            }
        }

        if (biosLabeled > 0 || runtimeLabeled > 0) {
            log.appendMsg(String.format(
                "%s: labeled %d BIOS SWI wrapper(s) and %d runtime library function(s).",
                NAME, biosLabeled, runtimeLabeled
            ));
        }
        return true;
    }

    /**
     * Pure matcher for a Thumb ({@code swi #N; bx lr} = {@code XX df 70 47}) or ARM
     * ({@code swi #N<<16; bx lr} = {@code 00 00 XX ef 1e ff 2f e1}) {@code libagbsyscall.a} BIOS SWI wrapper.
     */
    public static GbaHardware.BiosSwi matchBiosSwiWrapper(byte[] entryBytes) {
        return matchBiosSwiWrapper(entryBytes, true);
    }

    /**
     * Pure matcher for Thumb or ARM BIOS SWI veneer thunks, enforcing 4-byte alignment for ARM stubs
     * and supporting an optional 4-byte Thumb-to-ARM {@code bx pc; nop} interworking prefix.
     */
    public static GbaHardware.BiosSwi matchBiosSwiWrapper(byte[] entryBytes, boolean wordAligned) {
        if (entryBytes == null || entryBytes.length < 4) {
            return null;
        }
        // Thumb 4-byte stub: `swi #N; bx lr` (NN df 70 47)
        if ((entryBytes[1] & 0xFF) == 0xDF
                && (entryBytes[2] & 0xFF) == 0x70
                && (entryBytes[3] & 0xFF) == 0x47) {
            int swiNum = entryBytes[0] & 0xFF;
            return GbaHardware.BIOS_SWIS.get(swiNum);
        }
        // ARM 8-byte stub (must be 4-byte aligned): `swi #(N<<16); bx lr` or `swi #N; bx lr`
        if (wordAligned) {
            GbaHardware.BiosSwi armSwi = matchArmBiosSwiWrapper(entryBytes, 0);
            if (armSwi != null) {
                return armSwi;
            }
            // Optional 4-byte Thumb-to-ARM `bx pc; nop` (`78 47 00 00` or `78 47 c0 46`) prefix
            if (entryBytes.length >= 12
                    && (entryBytes[0] & 0xFF) == 0x78
                    && (entryBytes[1] & 0xFF) == 0x47) {
                return matchArmBiosSwiWrapper(entryBytes, 4);
            }
        }
        return null;
    }

    /**
     * Match an 8-byte ARM BIOS SWI veneer thunk at {@code offset}:
     * {@code swi #(N << 16); bx lr} ({@code 00 00 NN EF 1E FF 2F E1}) or
     * {@code swi #N; bx lr} ({@code NN 00 00 EF 1E FF 2F E1}).
     */
    public static GbaHardware.BiosSwi matchArmBiosSwiWrapper(byte[] buf, int offset) {
        if (buf == null || offset < 0 || offset + 8 > buf.length) {
            return null;
        }
        // First word: unconditional ARM SWI (0xEFxxxxxx)
        if ((buf[offset + 3] & 0xFF) != 0xEF) {
            return null;
        }
        // Second word: ARM `bx lr` (0xE12FFF1E -> 1E FF 2F E1)
        if ((buf[offset + 4] & 0xFF) != 0x1E
                || (buf[offset + 5] & 0xFF) != 0xFF
                || (buf[offset + 6] & 0xFF) != 0x2F
                || (buf[offset + 7] & 0xFF) != 0xE1) {
            return null;
        }
        int b0 = buf[offset] & 0xFF;
        int b1 = buf[offset + 1] & 0xFF;
        int b2 = buf[offset + 2] & 0xFF;
        int swiNum;
        if (b0 == 0 && b1 == 0) {
            // Canonical GBA ARM encoding: swi #(N << 16)
            swiNum = b2;
        } else if (b1 == 0 && b2 == 0) {
            // Fallback raw encoding: swi #N
            swiNum = b0;
        } else {
            return null;
        }
        return GbaHardware.BIOS_SWIS.get(swiNum);
    }

    /** Pure matcher for standard runtime library signatures. */
    public static RuntimeSignature matchRuntimeSignature(byte[] entryBytes, boolean wordAligned) {
        return matchRuntimeSignature(entryBytes, entryBytes != null ? entryBytes.length : 0, wordAligned);
    }

    /**
     * Pure matcher for standard runtime library signatures, supporting both direct entries
     * and ARM ADS/GCC 4-byte Thumb-to-ARM {@code bx pc; nop} ({@code 78 47 00 00} / {@code 78 47 c0 46})
     * interworking prefixes.
     */
    public static RuntimeSignature matchRuntimeSignature(byte[] entryBytes, int len, boolean wordAligned) {
        if (entryBytes == null || len < 12) {
            return null;
        }
        for (RuntimeSignature sig : SIGNATURES) {
            if (!sig.thumb() && !wordAligned) {
                continue;
            }
            if (len >= sig.bytes().length && sig.matches(entryBytes)) {
                return sig;
            }
        }
        // Check 4-byte Thumb-to-ARM `bx pc` interworking prefix (`78 47 00 00` or `78 47 c0 46`)
        if (wordAligned && len >= 20
                && (entryBytes[0] & 0xFF) == 0x78 && (entryBytes[1] & 0xFF) == 0x47) {
            byte[] shifted = new byte[16];
            System.arraycopy(entryBytes, 4, shifted, 0, 16);
            for (RuntimeSignature sig : SIGNATURES) {
                if (sig.thumb()) {
                    continue;
                }
                if (sig.matches(shifted)) {
                    return sig;
                }
            }
        }
        return null;
    }

    private static RuntimeSignature sigExact(String name, String category, boolean thumb, String hex, String comment) {
        return new RuntimeSignature(name, category, thumb, hexToBytes(hex), null, comment);
    }

    private static RuntimeSignature sigMasked(
        String name,
        String category,
        boolean thumb,
        String hex,
        String maskHex,
        String comment
    ) {
        return new RuntimeSignature(name, category, thumb, hexToBytes(hex), hexToBytes(maskHex), comment);
    }

    public static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }
}
