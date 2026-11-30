// SPDX-License-Identifier: MIT OR Apache-2.0
// Pre-analysis Ghidra script for GBA ROMs:
// 1) Seeds primary 0x08000000 ARM crt0 and bank-aligned multi-cart secondary crt0 entries.
// 2) Loads optional TSV PC lists and/or unified .cdl / .cdl.gz execution-evidence bitmasks.
// 3) Applies two-pass TMode ARM/Thumb seeding without ContextChangeException.
//
// Usage:
//   -preScript SeedGbaCdlScript.java [none | <seeds.tsv|file.cdl|file.cdl.gz> ...]
//@category GBA

import java.io.File;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import jidoughost.gba.GbaCdlSeeder;
import jidoughost.gba.GbaRomLoader;

public class SeedGbaCdlScript extends GhidraScript {

    @Override
    protected void run() throws Exception {
        int hdrProtected = GbaRomLoader.protectHeaderData(currentProgram);
        int disabledSpec = GbaRomLoader.disableSpeculativeAnalyzers(currentProgram);

        String[] args = getScriptArgs();
        List<File> files = new ArrayList<>();

        for (String arg : args) {
            if (arg == null) {
                continue;
            }
            String p = arg.trim();
            if (p.isEmpty() || p.equalsIgnoreCase("none")) {
                continue;
            }
            File f = new File(p);
            if (!f.isFile()) {
                println("SeedGbaCdlScript: seed file not found, skipping: " + p);
                continue;
            }
            files.add(f);
        }

        GbaCdlSeeder.SeedStats stats = GbaCdlSeeder.seedProgram(currentProgram, files, true, monitor);
        println(String.format(
            "SeedGbaCdlScript: hdr_spans=%d disabled_speculative=%d %s",
            hdrProtected, disabledSpec, stats.formatSummary()
        ));
    }
}
