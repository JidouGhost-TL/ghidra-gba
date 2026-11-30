// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import static org.junit.Assert.*;

import org.junit.Test;

public class GbaRuntimeLibraryAnalyzerTest {

    @Test
    public void testMatchBiosSwiWrappers() {
        GbaHardware.BiosSwi vblank = GbaRuntimeLibraryAnalyzer.matchBiosSwiWrapper(
            GbaRuntimeLibraryAnalyzer.hexToBytes("05df7047")
        );
        assertNotNull(vblank);
        assertEquals("VBlankIntrWait", vblank.name());

        GbaHardware.BiosSwi lz77 = GbaRuntimeLibraryAnalyzer.matchBiosSwiWrapper(
            GbaRuntimeLibraryAnalyzer.hexToBytes("12df7047")
        );
        assertNotNull(lz77);
        assertEquals("LZ77UnCompVram", lz77.name());

        // Non-BIOS SWI number
        assertNull(GbaRuntimeLibraryAnalyzer.matchBiosSwiWrapper(
            GbaRuntimeLibraryAnalyzer.hexToBytes("ffdf7047")
        ));
    }

    @Test
    public void testMatchLibgccAndNewlibSignatures() {
        assertEquals("__divsi3", GbaRuntimeLibraryAnalyzer.matchRuntimeSignature(
            GbaRuntimeLibraryAnalyzer.hexToBytes("002941d010b4041c4c40a44601230022"), true
        ).name());

        assertEquals("__udivsi3", GbaRuntimeLibraryAnalyzer.matchRuntimeSignature(
            GbaRuntimeLibraryAnalyzer.hexToBytes("002934d00123002210b48842"), true
        ).name());

        assertEquals("__modsi3", GbaRuntimeLibraryAnalyzer.matchRuntimeSignature(
            GbaRuntimeLibraryAnalyzer.hexToBytes("012300295ed000d5494210b401b40028"), true
        ).name());

        assertEquals("__umodsi3", GbaRuntimeLibraryAnalyzer.matchRuntimeSignature(
            GbaRuntimeLibraryAnalyzer.hexToBytes("002958d00123884200d2f74610b4"), true
        ).name());

        assertEquals("memcpy", GbaRuntimeLibraryAnalyzer.matchRuntimeSignature(
            GbaRuntimeLibraryAnalyzer.hexToBytes("30b5051c2c1c0b1c0f2a19d9181c2843"), true
        ).name());

        assertEquals("memset", GbaRuntimeLibraryAnalyzer.matchRuntimeSignature(
            GbaRuntimeLibraryAnalyzer.hexToBytes("30b5051c0c1c2b1c032a1cd903202840"), true
        ).name());
    }

    @Test
    public void testMatchArmAdsRuntimeSignatures() {
        assertEquals("__rt_sdiv", GbaRuntimeLibraryAnalyzer.matchRuntimeSignature(
            GbaRuntimeLibraryAnalyzer.hexToBytes("802410e200006042413032e000106122"), true
        ).name());

        // ARM signatures must NOT match on non-4-byte-aligned addresses
        assertNull(GbaRuntimeLibraryAnalyzer.matchRuntimeSignature(
            GbaRuntimeLibraryAnalyzer.hexToBytes("802410e200006042413032e000106122"), false
        ));

        assertEquals("__rt_udiv", GbaRuntimeLibraryAnalyzer.matchRuntimeSignature(
            GbaRuntimeLibraryAnalyzer.hexToBytes("0020a0e3a1c170e02000003a21c470e0"), true
        ).name());

        assertEquals("__rt_memcpy_w", GbaRuntimeLibraryAnalyzer.matchRuntimeSignature(
            GbaRuntimeLibraryAnalyzer.hexToBytes("10402de9202052e20500003a1850b128"), true
        ).name());

        assertEquals("__rt_memclr", GbaRuntimeLibraryAnalyzer.matchRuntimeSignature(
            GbaRuntimeLibraryAnalyzer.hexToBytes("0020a0e3040051e30800003a03c010e2"), true
        ).name());

        // ARM ADS Thumb-to-ARM `bx pc; nop` (78 47 00 00) interworking prefix before __rt_sdiv
        assertEquals("__rt_sdiv", GbaRuntimeLibraryAnalyzer.matchRuntimeSignature(
            GbaRuntimeLibraryAnalyzer.hexToBytes("78470000802410e200006042413032e000106122"), true
        ).name());
    }

    @Test
    public void testO0FramePrologueMatcher() {
        assertTrue(GbaO0FrameAnalyzer.isO0FramePrologue(0xB580, 0x466F));
        assertFalse(GbaO0FrameAnalyzer.isO0FramePrologue(0xB510, 0x466F));
        assertFalse(GbaO0FrameAnalyzer.isO0FramePrologue(0xB580, 0x1C04));
    }
}
