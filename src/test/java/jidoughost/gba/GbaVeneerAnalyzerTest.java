// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import static org.junit.Assert.*;

import org.junit.Test;

public class GbaVeneerAnalyzerTest {

    @Test
    public void testDetectGcc4BNopCallViaTable() {
        byte[] buf = GbaRuntimeLibraryAnalyzer.hexToBytes(
            "0047c046" + "0847c046" + "1047c046" + "1847c046"
                + "2047c046" + "2847c046" + "3047c046" + "3847c046"
        );
        assertEquals(8, GbaVeneerAnalyzer.detectCallViaTableEntries(buf, GbaVeneerAnalyzer.CallViaKind.GCC_THUMB_4B_NOP));
        assertEquals(0, GbaVeneerAnalyzer.detectCallViaTableEntries(buf, GbaVeneerAnalyzer.CallViaKind.PACKED_THUMB_2B));
    }

    @Test
    public void testDetectPacked2BCallViaTable() {
        byte[] buf = GbaRuntimeLibraryAnalyzer.hexToBytes("00470847104718472047284730473847");
        assertEquals(8, GbaVeneerAnalyzer.detectCallViaTableEntries(buf, GbaVeneerAnalyzer.CallViaKind.PACKED_THUMB_2B));
        assertEquals(0, GbaVeneerAnalyzer.detectCallViaTableEntries(buf, GbaVeneerAnalyzer.CallViaKind.GCC_THUMB_4B_NOP));
    }

    @Test
    public void testDetectArmCallViaTable() {
        byte[] buf = GbaRuntimeLibraryAnalyzer.hexToBytes("10ff2fe111ff2fe112ff2fe113ff2fe1");
        assertEquals(4, GbaVeneerAnalyzer.detectCallViaTableEntries(buf, GbaVeneerAnalyzer.CallViaKind.ARM_4B));
    }

    @Test
    public void testDecodeProdGVeneer() {
        // ProDG Thumb long-branch veneer @ 0x08012904 -> pool @ 0x08012910 -> target 0x03000369 (Thumb 0x03000368)
        GbaVeneerAnalyzer.ProdGTarget t = GbaVeneerAnalyzer.decodeProdGVeneer(0x08012904L, 0x03000369L);
        assertNotNull(t);
        assertEquals(0x08012910L, t.poolAddr());
        assertEquals(0x03000368L, t.targetAddr());
        assertTrue(t.thumb());

        // ARM ROM target (bit 0 = 0, 4-byte aligned, mirror normalized)
        GbaVeneerAnalyzer.ProdGTarget t2 = GbaVeneerAnalyzer.decodeProdGVeneer(0x08012904L, 0x0A010000L);
        assertNotNull(t2);
        assertEquals(0x08010000L, t2.targetAddr());
        assertFalse(t2.thumb());

        // Unaligned ARM target (bit 0 = 0, bit 1 = 1 -> 2-byte aligned only) must be rejected
        assertNull(GbaVeneerAnalyzer.decodeProdGVeneer(0x08012904L, 0x08010002L));
        assertNull(GbaVeneerAnalyzer.decodeProdGVeneer(0x08012904L, 0x0300036AL));

        // 2-byte aligned Thumb target (bit 0 = 1, bit 1 = 1 -> 0x08010002 Thumb) is valid
        GbaVeneerAnalyzer.ProdGTarget t3 = GbaVeneerAnalyzer.decodeProdGVeneer(0x08012904L, 0x08010003L);
        assertNotNull(t3);
        assertEquals(0x08010002L, t3.targetAddr());
        assertTrue(t3.thumb());
    }
}
