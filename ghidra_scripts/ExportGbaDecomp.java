// SPDX-License-Identifier: MIT OR Apache-2.0
// Full-ROM function-range + decompilation exporter for Ghidra 12 headless mode.
// 1) Ensures canonical GBA MMIO/video memory blocks and register labels are present.
// 2) Atomically exports ALL discovered functions and their exact non-contiguous
//    func.getBody() AddressSetView ranges to functions.tsv BEFORE the time-capped
//    decompiler loop (~0.1-0.2s cost).
//    Format: entry_hex \t mode \t bytes \t start1:len1;start2:len2;... \t name
// 3) Decompiles functions into a gzipped C file:
//      // <name> @ <entry>
//      <C>
//    and writes discovery + decompilation stats atomically to a JSON metadata file.
//
// Usage:
//   -postScript ExportGbaDecomp.java <out_decompiled_c_gz> <out_decomp_meta_json> [per_func_timeout_s] [max_decomp_s] [out_functions_tsv]
//@category GBA

import java.io.BufferedOutputStream;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.OutputStreamWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.zip.GZIPOutputStream;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeIterator;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import jidoughost.gba.GbaHardware;
import jidoughost.gba.GbaPaddingClipper;
import jidoughost.gba.GbaRomLoader;

public class ExportGbaDecomp extends GhidraScript {

    private void ensureBlock(Memory mem, String name, long baseAddr, long size, boolean volatileFlag) {
        try {
            Address addr = toAddr(baseAddr);
            if (mem.getBlock(addr) == null) {
                MemoryBlock blk = mem.createUninitializedBlock(name, addr, size, false);
                blk.setRead(true);
                blk.setWrite(true);
                blk.setExecute(false);
                blk.setVolatile(volatileFlag);
            }
        } catch (Exception ignored) {
        }
    }

    private void ensureGbaMmioLabels() {
        Memory mem = currentProgram.getMemory();
        ensureBlock(mem, "IO_MMIO", GbaHardware.IO_MMIO_BASE, GbaHardware.IO_MMIO_SIZE, true);
        ensureBlock(mem, "PALETTE_RAM", GbaHardware.PALETTE_RAM_BASE, GbaHardware.PALETTE_RAM_SIZE, false);
        ensureBlock(mem, "VRAM", GbaHardware.VRAM_BASE, GbaHardware.VRAM_SIZE, false);
        ensureBlock(mem, "OAM", GbaHardware.OAM_BASE, GbaHardware.OAM_SIZE, false);
        int labeled = GbaRomLoader.labelMmioRegisters(currentProgram);
        println("ExportGbaDecomp: verified " + labeled + " GBA MMIO/video symbols.");
    }

    private static class FunctionsExportStats {
        int funcs;
        long bytes;
        int ranges;
        long clippedBytes;
        int skippedPaddingFuncs;
        long ms;
    }

    private FunctionsExportStats exportFunctionsTsv(File outTsvFile) throws Exception {
        if (outTsvFile.getParentFile() != null) {
            outTsvFile.getParentFile().mkdirs();
        }
        File tmpTsvFile = new File(outTsvFile.getAbsolutePath() + ".tmp");

        long t0 = System.currentTimeMillis();
        FunctionManager fm = currentProgram.getFunctionManager();
        ProgramContext ctx = currentProgram.getProgramContext();
        Memory mem = currentProgram.getMemory();
        Register tmodeReg = ctx.getRegister("TMode");

        FunctionsExportStats st = new FunctionsExportStats();

        try (BufferedWriter bw = new BufferedWriter(
                new OutputStreamWriter(
                    new BufferedOutputStream(new FileOutputStream(tmpTsvFile), 65536),
                    StandardCharsets.UTF_8
                ),
                65536
            )) {
            bw.write("# entry_hex\tmode\tbytes\tranges\tname\n");
            FunctionIterator it = fm.getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function func = it.next();
                Address entry = func.getEntryPoint();
                AddressSetView body = func.getBody();
                long rawBytes = body.getNumAddresses();

                String mode = "arm";
                if (tmodeReg != null) {
                    BigInteger tv = ctx.getValue(tmodeReg, entry, false);
                    if (tv != null && tv.intValue() == 1) {
                        mode = "thumb";
                    }
                }

                StringBuilder rangesSb = new StringBuilder();
                long clippedFuncBytes = 0L;
                int funcRanges = 0;
                AddressRangeIterator rit = body.getAddressRanges();
                while (rit.hasNext()) {
                    AddressRange r = rit.next();
                    List<GbaPaddingClipper.ByteRange> kept = GbaPaddingClipper.clipMemoryRange(
                        mem, r.getMinAddress(), r.getLength(), GbaPaddingClipper.DEFAULT_MIN_PADDING_RUN
                    );
                    for (GbaPaddingClipper.ByteRange seg : kept) {
                        if (rangesSb.length() > 0) {
                            rangesSb.append(';');
                        }
                        rangesSb.append(String.format("%08x:%d", seg.startOffset(), seg.length()));
                        clippedFuncBytes += seg.length();
                        funcRanges++;
                    }
                }

                st.clippedBytes += Math.max(0L, rawBytes - clippedFuncBytes);
                if (clippedFuncBytes == 0L) {
                    st.skippedPaddingFuncs++;
                    continue;
                }

                bw.write(String.format(
                    "%08x\t%s\t%d\t%s\t%s\n",
                    entry.getOffset(), mode, clippedFuncBytes, rangesSb.toString(), func.getName()
                ));
                st.funcs++;
                st.bytes += clippedFuncBytes;
                st.ranges += funcRanges;
            }
        }

        if (outTsvFile.exists()) {
            outTsvFile.delete();
        }
        if (!tmpTsvFile.renameTo(outTsvFile)) {
            throw new RuntimeException("Failed to rename " + tmpTsvFile + " to " + outTsvFile);
        }

        st.ms = System.currentTimeMillis() - t0;
        println(String.format(
            "ExportGbaDecomp: functions.tsv funcs=%d bytes=%d ranges=%d clipped_padding_bytes=%d skipped_padding_funcs=%d export_ms=%d",
            st.funcs, st.bytes, st.ranges, st.clippedBytes, st.skippedPaddingFuncs, st.ms
        ));
        return st;
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException(
                "Usage: ExportGbaDecomp.java <out_decompiled_c_gz> <out_decomp_meta_json> [per_func_timeout_s] [max_decomp_s] [out_functions_tsv]"
            );
        }

        ensureGbaMmioLabels();

        File outGzFile = new File(args[0]);
        File outMetaFile = new File(args[1]);
        int perFuncTimeoutSec = (args.length >= 3) ? Integer.parseInt(args[2]) : 15;
        int maxDecompSec = (args.length >= 4) ? Integer.parseInt(args[3]) : 240;
        File outTsvFile = (args.length >= 5 && args[4] != null && !args[4].trim().isEmpty())
            ? new File(args[4])
            : new File(outGzFile.getParentFile(), "functions.tsv");

        if (outGzFile.getParentFile() != null) {
            outGzFile.getParentFile().mkdirs();
        }
        if (outMetaFile.getParentFile() != null) {
            outMetaFile.getParentFile().mkdirs();
        }

        // Stage 1: Atomically export exact non-contiguous func.getBody() ranges BEFORE decompilation
        FunctionsExportStats fnStats = exportFunctionsTsv(outTsvFile);

        // Stage 2: Time-capped decompilation export
        DecompInterface ifc = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        ifc.setOptions(opts);
        ifc.toggleCCode(true);
        ifc.toggleSyntaxTree(false);
        ifc.setSimplificationStyle("decompile");

        if (!ifc.openProgram(currentProgram)) {
            throw new RuntimeException("DecompInterface.openProgram failed");
        }

        long t0 = System.currentTimeMillis();
        int decompAttempted = 0;
        int okFuncs = 0;
        int failFuncs = 0;
        boolean decompCapped = false;

        File tmpGzFile = new File(outGzFile.getAbsolutePath() + ".tmp");
        try (BufferedWriter bw = new BufferedWriter(
                new OutputStreamWriter(
                    new GZIPOutputStream(new BufferedOutputStream(new FileOutputStream(tmpGzFile), 65536)),
                    StandardCharsets.UTF_8
                ),
                65536
            )) {
            FunctionManager fm = currentProgram.getFunctionManager();
            FunctionIterator it = fm.getFunctions(true);
            long deadlineMs = t0 + (long) maxDecompSec * 1000L;
            while (it.hasNext() && !monitor.isCancelled()) {
                if (System.currentTimeMillis() >= deadlineMs) {
                    decompCapped = true;
                    println("ExportGbaDecomp: reached maxDecompSec=" + maxDecompSec + "s, stopping cleanly.");
                    break;
                }
                Function func = it.next();
                decompAttempted++;
                try {
                    DecompileResults res = ifc.decompileFunction(func, perFuncTimeoutSec, monitor);
                    if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                        String cCode = res.getDecompiledFunction().getC();
                        if (cCode != null && !cCode.isEmpty()) {
                            bw.write("// ");
                            bw.write(func.getName());
                            bw.write(" @ ");
                            bw.write(func.getEntryPoint().toString());
                            bw.write("\n");
                            bw.write(cCode);
                            if (!cCode.endsWith("\n")) {
                                bw.write("\n");
                            }
                            bw.write("\n");
                            okFuncs++;
                        } else {
                            failFuncs++;
                        }
                    } else {
                        failFuncs++;
                    }
                } catch (Exception e) {
                    failFuncs++;
                }
            }
        } finally {
            ifc.dispose();
        }

        if (outGzFile.exists()) {
            outGzFile.delete();
        }
        if (!tmpGzFile.renameTo(outGzFile)) {
            throw new RuntimeException("Failed to rename " + tmpGzFile + " to " + outGzFile);
        }

        long decompMs = System.currentTimeMillis() - t0;
        long gzBytes = outGzFile.length();

        String json = String.format(
            "{\n"
            + "  \"total_funcs\": %d,\n"
            + "  \"discovered_funcs\": %d,\n"
            + "  \"discovered_bytes\": %d,\n"
            + "  \"discovered_ranges\": %d,\n"
            + "  \"clipped_padding_bytes\": %d,\n"
            + "  \"skipped_padding_funcs\": %d,\n"
            + "  \"functions_tsv_ms\": %d,\n"
            + "  \"decomp_attempted\": %d,\n"
            + "  \"ok_funcs\": %d,\n"
            + "  \"fail_funcs\": %d,\n"
            + "  \"decomp_capped\": %s,\n"
            + "  \"decomp_ms\": %d,\n"
            + "  \"gz_bytes\": %d\n"
            + "}\n",
            fnStats.funcs,
            fnStats.funcs,
            fnStats.bytes,
            fnStats.ranges,
            fnStats.clippedBytes,
            fnStats.skippedPaddingFuncs,
            fnStats.ms,
            decompAttempted,
            okFuncs,
            failFuncs,
            decompCapped ? "true" : "false",
            decompMs,
            gzBytes
        );
        File tmpMetaFile = new File(outMetaFile.getAbsolutePath() + ".tmp");
        try (FileWriter fw = new FileWriter(tmpMetaFile)) {
            fw.write(json);
        }
        if (outMetaFile.exists()) {
            outMetaFile.delete();
        }
        if (!tmpMetaFile.renameTo(outMetaFile)) {
            throw new RuntimeException("Failed to rename " + tmpMetaFile + " to " + outMetaFile);
        }

        println(String.format(
            "ExportGbaDecomp: discovered=%d attempted=%d ok=%d fail=%d capped=%s decomp_ms=%d gz_bytes=%d",
            fnStats.funcs, decompAttempted, okFuncs, failFuncs, decompCapped, decompMs, gzBytes
        ));
    }
}
