// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Execution-evidence seeder analyzer for GBA ROMs.
 *
 * <p>Accepts one or more {@code .cdl}, {@code .cdl.gz}, or TSV PC seed files via
 * Analysis Options and applies two-pass ARM/Thumb {@code TMode} seeding before
 * standard block analysis runs.
 */
public class GbaCdlSeedAnalyzer extends AbstractAnalyzer {

    public static final String NAME = "GBA CDL/Trace Execution Evidence";
    private static final String DESCRIPTION =
        "Seeds ARM and Thumb code discovery from unified .cdl/.cdl.gz bitmasks and TSV PC trace lists "
            + "using two-pass TMode seeding.";
    public static final String OPT_EVIDENCE_FILES =
        "Execution evidence files (.cdl, .cdl.gz, or .tsv; semicolon-separated)";

    private String evidenceFilesSpec = "";

    public GbaCdlSeedAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
        setPriority(AnalysisPriority.BLOCK_ANALYSIS.before());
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
            OPT_EVIDENCE_FILES,
            evidenceFilesSpec,
            null,
            "Path(s) to .cdl, .cdl.gz, or TSV execution-evidence seed files (separate multiple paths with ';')."
        );
    }

    @Override
    public void optionsChanged(Options options, Program program) {
        evidenceFilesSpec = options.getString(OPT_EVIDENCE_FILES, evidenceFilesSpec);
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
            throws CancelledException {
        if (evidenceFilesSpec == null || evidenceFilesSpec.isBlank()) {
            return true;
        }
        List<File> files = new ArrayList<>();
        for (String raw : evidenceFilesSpec.split(";")) {
            String trimmed = raw.trim();
            if (trimmed.isEmpty() || trimmed.equalsIgnoreCase("none")) {
                continue;
            }
            File f = new File(trimmed);
            if (!f.isFile()) {
                log.appendMsg(NAME + ": evidence file not found, skipping: " + trimmed);
                continue;
            }
            files.add(f);
        }
        if (files.isEmpty()) {
            return true;
        }

        try {
            GbaCdlSeeder.SeedStats stats = GbaCdlSeeder.seedProgram(program, files, false, monitor);
            log.appendMsg(NAME + ": " + stats.formatSummary());
            return true;
        } catch (IOException e) {
            log.appendMsg(NAME + ": failed to load evidence: " + e.getMessage());
            return false;
        }
    }
}
