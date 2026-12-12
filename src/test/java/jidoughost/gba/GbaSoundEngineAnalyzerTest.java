// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import static org.junit.Assert.*;

import java.util.List;

import org.junit.Test;

public class GbaSoundEngineAnalyzerTest {

    @Test
    public void testFindSmshOffsetsSkipsHeaderAndUnaligned() {
        byte[] rom = new byte[0x1000];
        // Inside header (< 0xC0) -> must be ignored
        rom[0x40] = 'S';
        rom[0x41] = 'm';
        rom[0x42] = 's';
        rom[0x43] = 'h';

        // Unaligned past header (0x202) -> must be ignored
        rom[0x202] = 'S';
        rom[0x203] = 'm';
        rom[0x204] = 's';
        rom[0x205] = 'h';

        // Valid 4-byte-aligned "Smsh" literal pool constants
        rom[0x400] = 'S';
        rom[0x401] = 'm';
        rom[0x402] = 's';
        rom[0x403] = 'h';

        rom[0x804] = 'S';
        rom[0x805] = 'm';
        rom[0x806] = 's';
        rom[0x807] = 'h';

        List<Integer> offsets = GbaSoundEngineAnalyzer.findSmshOffsets(rom);
        assertEquals(List.of(0x400, 0x804), offsets);
    }

    @Test
    public void testClassifyM4aFunctionRoles() {
        assertEquals(
            GbaSoundEngineAnalyzer.M4aFunctionRole.SOUND_VSYNC,
            GbaSoundEngineAnalyzer.classifyM4aFunction(false, true, false, false, false, false, false, true, 0x40)
        );
        assertEquals(
            GbaSoundEngineAnalyzer.M4aFunctionRole.SOUND_VSYNC,
            GbaSoundEngineAnalyzer.classifyM4aFunction(false, false, false, false, false, true, false, true, 0x40)
        );
        assertEquals(
            GbaSoundEngineAnalyzer.M4aFunctionRole.SOUND_MAIN,
            GbaSoundEngineAnalyzer.classifyM4aFunction(true, false, false, false, false, false, false, true, 0x80)
        );
        assertEquals(
            GbaSoundEngineAnalyzer.M4aFunctionRole.SOUND_MAIN,
            GbaSoundEngineAnalyzer.classifyM4aFunction(false, false, false, false, false, false, true, true, 0x50)
        );
        assertEquals(
            GbaSoundEngineAnalyzer.M4aFunctionRole.SOUND_MAIN,
            GbaSoundEngineAnalyzer.classifyM4aFunction(false, false, false, false, false, false, false, true, 0x100)
        );
        assertEquals(
            GbaSoundEngineAnalyzer.M4aFunctionRole.SOUND_INIT,
            GbaSoundEngineAnalyzer.classifyM4aFunction(false, false, true, false, false, false, false, true, 0x120)
        );
        assertEquals(
            GbaSoundEngineAnalyzer.M4aFunctionRole.SOUND_VSYNC_OFF,
            GbaSoundEngineAnalyzer.classifyM4aFunction(false, false, false, true, false, false, false, true, 0x30)
        );
        assertEquals(
            GbaSoundEngineAnalyzer.M4aFunctionRole.SOUND_VSYNC_ON,
            GbaSoundEngineAnalyzer.classifyM4aFunction(false, false, false, false, true, false, false, true, 0x30)
        );
        assertEquals(
            GbaSoundEngineAnalyzer.M4aFunctionRole.SOUND_ROUTINE,
            GbaSoundEngineAnalyzer.classifyM4aFunction(false, false, false, false, false, false, false, false, 0x30)
        );
    }
}
