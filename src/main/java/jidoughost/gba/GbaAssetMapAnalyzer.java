// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import java.io.File;
import java.io.IOException;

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
 * Ghidra analyzer wrapper for {@link GbaAssetMapImporter}.
 *
 * <p>Accepts a {@code gbakit} {@code .asset-map.json} or {@code .asset-map.json.gz} path via
 * Analysis Options and marks mapped non-code ROM assets as data before standard block analysis
 * runs, preventing Ghidra from mis-disassembling compressed graphics, palettes, or audio banks.
 */
public class GbaAssetMapAnalyzer extends AbstractAnalyzer {

    public static final String NAME = "GBA gbakit Asset-Map Importer";
    private static final String DESCRIPTION =
        "Imports a gbakit .asset-map.json[.gz] file to bookmark, label, and define mapped "
            + "non-code ROM assets as data before disassembly.";
    public static final String OPT_ASSET_MAP_FILE =
        "gbakit asset-map file (.asset-map.json or .asset-map.json.gz)";
    public static final String OPT_CLEAR_BOGUS_CODE =
        "Clear speculative non-entry disassembly in non-code asset ranges";

    private String assetMapPath = "";
    private boolean clearBogusCode = true;

    public GbaAssetMapAnalyzer() {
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
            OPT_ASSET_MAP_FILE,
            assetMapPath,
            null,
            "Path to a gbakit .asset-map.json or .asset-map.json.gz file produced by `gbakit map generate`."
        );
        options.registerOption(
            OPT_CLEAR_BOGUS_CODE,
            clearBogusCode,
            null,
            "Safely clear non-entry speculative instructions inside mapped non-code asset ranges."
        );
    }

    @Override
    public void optionsChanged(Options options, Program program) {
        assetMapPath = options.getString(OPT_ASSET_MAP_FILE, assetMapPath);
        clearBogusCode = options.getBoolean(OPT_CLEAR_BOGUS_CODE, clearBogusCode);
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
            throws CancelledException {
        if (assetMapPath == null || assetMapPath.isBlank() || assetMapPath.trim().equalsIgnoreCase("none")) {
            return true;
        }
        File f = new File(assetMapPath.trim());
        if (!f.isFile()) {
            log.appendMsg(NAME + ": asset-map file not found, skipping: " + assetMapPath.trim());
            return true;
        }
        try {
            GbaAssetMapImporter.ImportStats stats =
                GbaAssetMapImporter.importAssetMap(program, f, clearBogusCode, monitor);
            log.appendMsg(NAME + ": " + stats.formatSummary());
            return true;
        } catch (IOException e) {
            log.appendMsg(NAME + ": failed to import asset map: " + e.getMessage());
            return false;
        }
    }
}
