// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPInputStream;

import ghidra.app.cmd.disassemble.ArmDisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

/**
 * Shared two-pass ARM/Thumb execution-evidence seeder for GBA ROMs.
 *
 * <p>Supports:
 * <ul>
 *   <li>TSV PC lists ({@code address_hex \t arm|thumb [\t optional_label]})</li>
 *   <li>Unified {@code .cdl} and {@code .cdl.gz} code/data log bitmasks
 *       ({@code CDL_CODE = 0x01}, stripping an optional 9-byte {@code CDLv2} header)</li>
 *   <li>Bank-aligned multi-cart secondary {@code crt0} header detection</li>
 * </ul>
 *
 * <p>Uses a two-pass {@code TMode} strategy so all mode context values are applied
 * before disassembly begins, preventing {@code ContextChangeException} when linear
 * flow crosses an ARM/Thumb boundary.
 */
public final class GbaCdlSeeder {

    public static final int CDL_CODE_BIT = 0x01;

    private GbaCdlSeeder() {
    }

    /** A single code seed address with ARM/Thumb mode and optional function label. */
    public record Seed(Address addr, boolean thumb, String label) {
    }

    /** Summary statistics returned by {@link #seedProgram}. */
    public record SeedStats(
        int totalSeeds,
        int multicartEntries,
        int tsvSeeds,
        int cdlRuns,
        int modeSet,
        int disOk,
        int funcOk,
        int conflictsCleared
    ) {
        public String formatSummary() {
            return String.format(
                "total_seeds=%d multicart=%d trace_tsv=%d cdl_runs=%d mode_set=%d dis_ok=%d func_ok=%d conflicts_cleared=%d",
                totalSeeds, multicartEntries, tsvSeeds, cdlRuns, modeSet, disOk, funcOk, conflictsCleared
            );
        }
    }

    /**
     * Scan 64 KiB bank-aligned offsets ({@code >= 0x10000}) in the ROM block for
     * secondary GBA cartridge headers (exact 156-byte boot logo + {@code 0x96} +
     * valid complement checksum + ARM branch instruction at {@code +0x00}).
     */
    public static int detectMultiCartEntries(
        Program program,
        Map<Address, Seed> seeds,
        TaskMonitor monitor
    ) {
        Memory mem = program.getMemory();
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        Address base = space.getAddress(GbaHardware.ROM_BASE);
        MemoryBlock romBlock = mem.getBlock(base);
        if (romBlock == null || romBlock.getSize() < 0x20000L) {
            return 0;
        }

        long romSize = romBlock.getSize();
        byte[] hdrBuf = new byte[GbaHardware.HEADER_SIZE];
        int found = 0;

        for (long off = GbaHardware.MULTICART_BANK_STEP;
                off + GbaHardware.HEADER_SIZE <= romSize && !monitor.isCancelled();
                off += GbaHardware.MULTICART_BANK_STEP) {
            try {
                if (mem.getBytes(space.getAddress(GbaHardware.ROM_BASE + off), hdrBuf) != GbaHardware.HEADER_SIZE) {
                    continue;
                }
            } catch (Exception e) {
                continue;
            }

            if ((hdrBuf[GbaHardware.FIXED_VALUE_OFFSET] & 0xFF) != GbaHardware.FIXED_VALUE_EXPECTED) {
                continue;
            }
            if ((hdrBuf[3] & 0x0F) != 0x0A) {
                continue;
            }
            GbaHardware.Header hdr = GbaHardware.parseHeader(hdrBuf);
            if (!hdr.isValidGbaHeader() || !hdr.hasArmBranchEntry()) {
                continue;
            }

            Address subEntry = space.getAddress(GbaHardware.ROM_BASE + off);
            if (mem.contains(subEntry) && !seeds.containsKey(subEntry)) {
                String label = String.format("gba_multicart_entry_%08x", off);
                seeds.put(subEntry, new Seed(subEntry, false, label));
                found++;
            }
        }
        return found;
    }

    /** Strip optional 9-byte CDLv2 header ("CDLv2" + 4-byte CRC32) and return payload start offset. */
    public static int cdlPayloadOffset(byte[] raw) {
        if (raw != null && raw.length >= 9
                && raw[0] == 'C' && raw[1] == 'D' && raw[2] == 'L'
                && raw[3] == 'v' && raw[4] == '2') {
            return 9;
        }
        return 0;
    }

    /** Load code-run seeds from a raw or gzipped unified CDL bitmask file. */
    public static int loadCdlSeeds(
        Program program,
        File file,
        Map<Address, Seed> seeds,
        TaskMonitor monitor
    ) throws IOException {
        byte[] raw = readAllBytes(file);
        int startIdx = cdlPayloadOffset(raw);
        int len = raw.length - startIdx;
        if (len <= 0) {
            return 0;
        }

        Memory mem = program.getMemory();
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        int added = 0;
        int i = 0;
        while (i < len && !monitor.isCancelled()) {
            if ((raw[startIdx + i] & CDL_CODE_BIT) == 0) {
                i++;
                continue;
            }
            int runStart = i;
            while (i < len && (raw[startIdx + i] & CDL_CODE_BIT) != 0) {
                i++;
            }
            int runEnd = i;
            int alignedStart = runStart & ~1;
            int runLen = runEnd - alignedStart;
            if (runLen < 2) {
                continue;
            }
            Address addr = space.getAddress(GbaHardware.ROM_BASE + alignedStart);
            if (!mem.contains(addr) || seeds.containsKey(addr)) {
                continue;
            }
            if (GbaPaddingClipper.isMemoryAddressInPaddingRun(
                    mem, addr, GbaPaddingClipper.DEFAULT_MIN_PADDING_RUN)) {
                continue;
            }
            boolean isArm = inferArmMode(mem, space, alignedStart, runLen);
            seeds.put(addr, new Seed(addr, !isArm, null));
            added++;
        }
        return added;
    }

    /** Load seeds from a TSV file ({@code address_hex \t arm|thumb [\t optional_label]}). */
    public static int loadTsvSeeds(
        Program program,
        File file,
        Map<Address, Seed> seeds,
        TaskMonitor monitor
    ) throws IOException {
        Memory mem = program.getMemory();
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        int added = 0;
        try (BufferedReader br = new BufferedReader(new FileReader(file))) {
            String line;
            while ((line = br.readLine()) != null && !monitor.isCancelled()) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String[] parts = line.split("\t");
                if (parts.length < 2) {
                    continue;
                }
                long addrVal = Long.parseLong(parts[0].replace("0x", "").replace("0X", ""), 16);
                addrVal = GbaHardware.normalizeRomAddress(addrVal);
                boolean isThumb = parts[1].trim().equalsIgnoreCase("thumb");
                String label = (parts.length >= 3 && !parts[2].trim().isEmpty()) ? parts[2].trim() : null;
                Address addr = space.getAddress(addrVal);
                if (mem.contains(addr) && !seeds.containsKey(addr)
                        && !GbaPaddingClipper.isMemoryAddressInPaddingRun(
                            mem, addr, GbaPaddingClipper.DEFAULT_MIN_PADDING_RUN)) {
                    seeds.put(addr, new Seed(addr, isThumb, label));
                    added++;
                }
            }
        }
        return added;
    }

    /**
     * Full two-pass seeding entry point: optionally seeds primary + multi-cart crt0 entries,
     * loads all provided CDL/TSV evidence files, sets {@code TMode} across all seeds, and
     * disassembles + creates functions cleanly.
     */
    public static SeedStats seedProgram(
        Program program,
        List<File> evidenceFiles,
        boolean includePrimaryAndMulticart,
        TaskMonitor monitor
    ) throws IOException {
        Map<Address, Seed> seeds = new LinkedHashMap<>();
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        int multicartCount = 0;

        if (includePrimaryAndMulticart) {
            Address entryAddr = space.getAddress(GbaHardware.ROM_BASE);
            if (program.getMemory().contains(entryAddr)) {
                seeds.put(entryAddr, new Seed(entryAddr, false, "gba_rom_entry"));
            }
            multicartCount = detectMultiCartEntries(program, seeds, monitor);
        }

        int tsvCount = 0;
        int cdlCount = 0;
        if (evidenceFiles != null) {
            for (File f : evidenceFiles) {
                if (f == null || !f.isFile() || monitor.isCancelled()) {
                    continue;
                }
                String lower = f.getName().toLowerCase();
                if (lower.endsWith(".cdl") || lower.endsWith(".cdl.gz")) {
                    cdlCount += loadCdlSeeds(program, f, seeds, monitor);
                } else {
                    tsvCount += loadTsvSeeds(program, f, seeds, monitor);
                }
            }
        }

        ProgramContext ctx = program.getProgramContext();
        Register tmode = ctx.getRegister("TMode");
        Listing listing = program.getListing();

        // Pass 1: Set TMode on ALL seed addresses BEFORE any disassembly runs
        int modeSet = 0;
        for (Seed s : seeds.values()) {
            if (monitor.isCancelled()) {
                break;
            }
            try {
                if (tmode != null) {
                    BigInteger val = s.thumb() ? BigInteger.ONE : BigInteger.ZERO;
                    ctx.setRegisterValue(s.addr(), s.addr(), new RegisterValue(tmode, val));
                    modeSet++;
                }
            } catch (Exception ignored) {
            }
        }

        // Pass 2: Disassemble each seed (clearing conflicting wrong-mode/misaligned code units)
        int disOk = 0;
        int funcOk = 0;
        int conflictsCleared = 0;
        for (Seed s : seeds.values()) {
            if (monitor.isCancelled()) {
                break;
            }
            try {
                CodeUnit cu = listing.getCodeUnitContaining(s.addr());
                if (cu instanceof Instruction) {
                    BigInteger curT = (tmode != null) ? ctx.getValue(tmode, s.addr(), false) : null;
                    boolean curThumb = (curT != null && curT.intValue() == 1);
                    if (curThumb != s.thumb() || !cu.getMinAddress().equals(s.addr())) {
                        listing.clearCodeUnits(cu.getMinAddress(), cu.getMaxAddress(), false);
                        conflictsCleared++;
                        if (tmode != null) {
                            BigInteger val = s.thumb() ? BigInteger.ONE : BigInteger.ZERO;
                            ctx.setRegisterValue(s.addr(), s.addr(), new RegisterValue(tmode, val));
                        }
                    }
                }
                ArmDisassembleCommand dis = new ArmDisassembleCommand(s.addr(), null, s.thumb());
                if (dis.applyTo(program, monitor)) {
                    disOk++;
                }
                CreateFunctionCmd cf = new CreateFunctionCmd(s.label(), s.addr(), null, SourceType.IMPORTED);
                if (cf.applyTo(program, monitor)) {
                    funcOk++;
                }
                program.getSymbolTable().addExternalEntryPoint(s.addr());
            } catch (Exception ignored) {
            }
        }

        return new SeedStats(
            seeds.size(), multicartCount, tsvCount, cdlCount,
            modeSet, disOk, funcOk, conflictsCleared
        );
    }

    private static boolean inferArmMode(Memory mem, AddressSpace space, long romOffset, int runLen) {
        if (romOffset == 0L) {
            return true;
        }
        if ((romOffset & 3L) != 0L || runLen < 4) {
            return false;
        }
        int wordsToCheck = Math.min(4, runLen / 4);
        byte[] buf = new byte[wordsToCheck * 4];
        try {
            if (mem.getBytes(space.getAddress(GbaHardware.ROM_BASE + romOffset), buf) != buf.length) {
                return false;
            }
        } catch (Exception e) {
            return false;
        }
        return inferArmModeFromBytes(buf, wordsToCheck);
    }

    /** Pure heuristic classifier for ARM vs Thumb code run starts. */
    public static boolean inferArmModeFromBytes(byte[] buf, int wordsToCheck) {
        if (buf == null || buf.length < 4 || wordsToCheck < 1) {
            return false;
        }
        int hw0 = (buf[0] & 0xFF) | ((buf[1] & 0xFF) << 8);
        // Classic Thumb PUSH {..., lr} / PUSH {...}
        if ((hw0 & 0xFE00) == 0xB400) {
            return false;
        }

        int w0 = (buf[0] & 0xFF)
            | ((buf[1] & 0xFF) << 8)
            | ((buf[2] & 0xFF) << 16)
            | ((buf[3] & 0xFF) << 24);

        // Unmistakable ARM STMFD sp!, {...} prologue or unconditional ARM branch
        if ((w0 & 0xFFFF0000) == 0xE92D0000 || (w0 & 0xFF000000) == 0xEA000000) {
            return true;
        }

        if (wordsToCheck >= 3 && (hw0 & 0xF800) != 0xE000) {
            int condE = 0;
            for (int i = 0; i < wordsToCheck; i++) {
                int topNibble = (buf[i * 4 + 3] >>> 4) & 0x0F;
                if (topNibble == 0x0E) {
                    condE++;
                }
            }
            if (condE >= 3) {
                return true;
            }
        }
        return false;
    }

    private static byte[] readAllBytes(File file) throws IOException {
        boolean isGz = file.getName().toLowerCase().endsWith(".gz");
        try (InputStream raw = new BufferedInputStream(new FileInputStream(file), 65536);
             InputStream in = isGz ? new GZIPInputStream(raw, 65536) : raw;
             ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) {
                baos.write(buf, 0, n);
            }
            return baos.toByteArray();
        }
    }
}
