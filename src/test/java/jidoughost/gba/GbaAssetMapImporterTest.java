// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import static org.junit.Assert.*;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPOutputStream;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public class GbaAssetMapImporterTest {

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    private static final String SAMPLE_V1_JSON = """
        {
          "schema": "formatkit.asset-map.v1",
          "schema_version": 1,
          "kit": "gbakit",
          "media": {
            "kind": "flat-rom",
            "fingerprint": { "rom_sha256": "deadbeef" },
            "total_bytes": 4194304
          },
          "entries": [
            {
              "id": "rom_header",
              "offset": 0,
              "size": 192,
              "status": "identified",
              "format_id": "rom.header",
              "verified": true
            },
            {
              "id": "tiles_001000",
              "offset": 4096,
              "size": 2048,
              "status": "mapped",
              "format_id": "compress.lz77",
              "mapping": {
                "kind": "compressed",
                "inner_format": "gfx.tiles.4bpp"
              },
              "verified": true
            },
            {
              "id": "m4a_sample_002000",
              "offset": 8192,
              "size": 512,
              "status": "identified",
              "format_id": "sound.m4a.wavedata"
            },
            {
              "id": "ptr_tbl_003000",
              "offset": 12288,
              "size": 64,
              "status": "identified",
              "format_id": "rom.pointer-table"
            },
            {
              "id": "subrom_010000",
              "offset": 65536,
              "size": 65536,
              "status": "identified",
              "format_id": "rom.multicart.subrom"
            },
            {
              "id": "unk_020000",
              "offset": 131072,
              "size": 1024,
              "status": "unknown"
            }
          ]
        }
        """;

    @Test
    public void testParseCanonicalFormatkitV1Json() throws Exception {
        GbaAssetMapImporter.ParsedAssetMap map = GbaAssetMapImporter.parseJson(SAMPLE_V1_JSON);
        assertEquals("formatkit.asset-map.v1", map.schema());
        assertEquals("gbakit", map.kit());
        assertEquals(6, map.entries().size());

        GbaAssetMapImporter.AssetEntry hdr = map.entries().get(0);
        assertTrue(hdr.isCodeBearing());
        assertFalse(hdr.isNonCodeAsset());

        GbaAssetMapImporter.AssetEntry lz = map.entries().get(1);
        assertEquals("tiles_001000", lz.id());
        assertEquals(0x1000L, lz.offset());
        assertEquals(2048L, lz.length());
        assertEquals(0x08001000L, lz.romAddress());
        assertEquals("compress.lz77", lz.format());
        assertEquals("asset_compress_lz77_00001000", lz.symbolName());
        assertTrue(lz.isNonCodeAsset());
        assertFalse(lz.isPointerTable());
        assertTrue(lz.verified());

        GbaAssetMapImporter.AssetEntry ptrTbl = map.entries().get(3);
        assertTrue(ptrTbl.isPointerTable());
        assertTrue(ptrTbl.isNonCodeAsset());

        GbaAssetMapImporter.AssetEntry subrom = map.entries().get(4);
        assertTrue(subrom.isCodeBearing());
        assertFalse(subrom.isNonCodeAsset());

        GbaAssetMapImporter.AssetEntry unk = map.entries().get(5);
        assertFalse(unk.isNonCodeAsset());
    }

    @Test
    public void testParseGzippedAssetMapFile() throws Exception {
        File gzFile = tmp.newFile("test.asset-map.json.gz");
        try (GZIPOutputStream gz = new GZIPOutputStream(new FileOutputStream(gzFile))) {
            gz.write(SAMPLE_V1_JSON.getBytes(StandardCharsets.UTF_8));
        }

        GbaAssetMapImporter.ParsedAssetMap map = GbaAssetMapImporter.parse(gzFile);
        assertEquals("formatkit.asset-map.v1", map.schema());
        assertEquals(6, map.entries().size());
        assertEquals("asset_sound_m4a_wavedata_00002000", map.entries().get(2).symbolName());
    }

    @Test
    public void testParseSimplifiedFallbackFields() throws Exception {
        String simpleJson = """
            [
              { "name": "bg_pal", "offset": "0x400", "length": 32, "format": "palette-rgb555" }
            ]
            """;
        GbaAssetMapImporter.ParsedAssetMap map = GbaAssetMapImporter.parseJson(simpleJson);
        assertEquals(1, map.entries().size());
        GbaAssetMapImporter.AssetEntry e = map.entries().get(0);
        assertEquals("bg_pal", e.id());
        assertEquals(0x400L, e.offset());
        assertEquals(32L, e.length());
        assertEquals(0x08000400L, e.romAddress());
        assertEquals("asset_palette_rgb555_00000400", e.symbolName());
        assertTrue(e.isNonCodeAsset());
    }

    @Test
    public void testSanitizeIdentifierAndBookmarkSizeParsing() {
        assertEquals("compress_lz77", GbaAssetMapImporter.sanitizeIdentifier("compress.lz77"));
        assertEquals("gfx_tiles_4bpp", GbaAssetMapImporter.sanitizeIdentifier("  GFX/Tiles-4BPP!! "));
        assertEquals("data", GbaAssetMapImporter.sanitizeIdentifier("___"));

        assertEquals(0x800L, GbaAssetMapImporter.parseBookmarkSize(
            "id=tiles_001000 format=compress.lz77 size=0x800 status=mapped"
        ));
        assertEquals(-1L, GbaAssetMapImporter.parseBookmarkSize("no size here"));
    }
}
