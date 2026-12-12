// SPDX-License-Identifier: MIT OR Apache-2.0
// Pre-analysis or interactive Ghidra script to import a gbakit .asset-map.json[.gz]:
// - Maps ROM offsets (0x00000000..) to 0x08000000 + offset
// - Creates bookmarks, plate comments, and asset_<format>_<offset> symbols
// - Defines non-code asset ranges as typed byte arrays (clearing bogus speculative code)
//
// Usage:
//   -preScript ImportGbaAssetMapScript.java <game.asset-map.json[.gz]> [keep-code]
//@category GBA

import java.io.File;

import ghidra.app.script.GhidraScript;
import jidoughost.gba.GbaAssetMapImporter;

public class ImportGbaAssetMapScript extends GhidraScript {

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        File assetMapFile = null;
        boolean clearBogusCode = true;

        if (args != null && args.length >= 1 && args[0] != null && !args[0].isBlank()) {
            String path = args[0].trim();
            if (path.equalsIgnoreCase("none")) {
                println("ImportGbaAssetMapScript: 'none' specified, skipping.");
                return;
            }
            assetMapFile = new File(path);
            if (args.length >= 2 && "keep-code".equalsIgnoreCase(args[1].trim())) {
                clearBogusCode = false;
            }
        } else if (!isRunningHeadless()) {
            assetMapFile = askFile("Select gbakit .asset-map.json or .asset-map.json.gz", "Import");
        }

        if (assetMapFile == null || !assetMapFile.isFile()) {
            println("ImportGbaAssetMapScript: asset-map file not found, skipping: " + assetMapFile);
            return;
        }

        GbaAssetMapImporter.ImportStats stats =
            GbaAssetMapImporter.importAssetMap(currentProgram, assetMapFile, clearBogusCode, monitor);
        println("ImportGbaAssetMapScript: " + stats.formatSummary());
    }
}
