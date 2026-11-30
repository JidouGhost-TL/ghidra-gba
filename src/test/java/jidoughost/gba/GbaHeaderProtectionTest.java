// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import static org.junit.Assert.*;

import ghidra.framework.options.ToolOptions;
import org.junit.Test;

public class GbaHeaderProtectionTest {

    @Test
    public void testHeaderDataSpansCover0x04To0xBFContiguously() {
        int cursor = GbaRomLoader.HEADER_DATA_OFFSET;
        assertEquals(0x04, cursor);
        int totalBytes = 0;

        for (GbaRomLoader.HeaderFieldSpan span : GbaRomLoader.HEADER_DATA_SPANS) {
            assertEquals("Gap or overlap at " + span.label(), cursor, span.offset());
            assertTrue("Positive span length required for " + span.label(), span.length() > 0);
            cursor += span.length();
            totalBytes += span.length();
        }

        assertEquals(GbaHardware.HEADER_SIZE, cursor);
        assertEquals(GbaRomLoader.HEADER_DATA_LENGTH, totalBytes);
        assertEquals(0xBC, totalBytes);
    }

    @Test
    public void testDisableSpeculativeAnalyzersDefaults() {
        ToolOptions opts = new ToolOptions("Analyzers");
        opts.setBoolean("Function Start Pre Search", true);
        opts.setBoolean("Function Start Search", true);
        opts.setBoolean("Function Start Search After Code", true);
        opts.setBoolean("Function Start Search After Data", true);
        opts.setBoolean("ARM Constant Reference Analyzer", true);
        opts.setBoolean("Aggressive Instruction Finder", true);
        opts.setBoolean("ARM Aggressive Instruction Finder", true);
        opts.setBoolean("Disassemble Entry Points", true);
        opts.setBoolean("Stack", true);

        int count = GbaRomLoader.disableSpeculativeAnalyzers(opts);
        assertEquals(GbaRomLoader.SPECULATIVE_ANALYZERS.size(), count);
        assertTrue(count >= 7);

        for (String name : GbaRomLoader.SPECULATIVE_ANALYZERS) {
            assertFalse("Expected disabled: " + name, opts.getBoolean(name, true));
        }

        // Unrelated analyzers must remain enabled
        assertTrue(opts.getBoolean("Disassemble Entry Points", false));
        assertTrue(opts.getBoolean("Stack", false));
    }
}
