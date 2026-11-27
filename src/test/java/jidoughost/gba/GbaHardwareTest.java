// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import static org.junit.Assert.*;

import java.nio.charset.StandardCharsets;
import org.junit.Test;

public class GbaHardwareTest {

    private static byte[] buildSyntheticHeader(String title, String gameCode, String makerCode) {
        byte[] hdr = new byte[GbaHardware.HEADER_SIZE];
        // Unconditional ARM branch at 0x00: B +0xC0 (0xEA00002E)
        hdr[0] = (byte) 0x2E;
        hdr[1] = (byte) 0x00;
        hdr[2] = (byte) 0x00;
        hdr[3] = (byte) 0xEA;
        System.arraycopy(GbaHardware.BOOT_LOGO, 0, hdr, GbaHardware.LOGO_OFFSET, GbaHardware.LOGO_LENGTH);
        byte[] t = title.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(t, 0, hdr, GbaHardware.TITLE_OFFSET, Math.min(t.length, GbaHardware.TITLE_LENGTH));
        byte[] gc = gameCode.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(gc, 0, hdr, GbaHardware.GAME_CODE_OFFSET, Math.min(gc.length, GbaHardware.GAME_CODE_LENGTH));
        byte[] mc = makerCode.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(mc, 0, hdr, GbaHardware.MAKER_CODE_OFFSET, Math.min(mc.length, GbaHardware.MAKER_CODE_LENGTH));
        hdr[GbaHardware.FIXED_VALUE_OFFSET] = (byte) GbaHardware.FIXED_VALUE_EXPECTED;
        hdr[GbaHardware.HEADER_CHECKSUM_OFFSET] = (byte) GbaHardware.computeHeaderChecksum(hdr);
        return hdr;
    }

    @Test
    public void testSyntheticHeaderValidation() {
        byte[] hdrBytes = buildSyntheticHeader("TESTROM", "TEST", "00");
        GbaHardware.Header hdr = GbaHardware.parseHeader(hdrBytes);
        assertTrue(hdr.logoValid());
        assertTrue(hdr.checksumValid());
        assertTrue(hdr.isValidGbaHeader());
        assertTrue(hdr.hasArmBranchEntry());
        assertEquals("TESTROM", hdr.title());
        assertEquals("TEST", hdr.gameCode());
        assertEquals("00", hdr.makerCode());

        // Corrupt checksum
        hdrBytes[GbaHardware.HEADER_CHECKSUM_OFFSET] ^= 0x01;
        assertFalse(GbaHardware.parseHeader(hdrBytes).isValidGbaHeader());
    }

    @Test
    public void testMmioAndSwiTables() {
        assertTrue("Expected >= 65 canonical MMIO registers", GbaHardware.MMIO_REGISTERS.size() >= 65);
        assertEquals(43, GbaHardware.BIOS_SWIS.size());
        assertEquals("SoftReset", GbaHardware.BIOS_SWIS.get(0x00).name());
        assertEquals("VBlankIntrWait", GbaHardware.BIOS_SWIS.get(0x05).name());
        assertEquals("Div", GbaHardware.BIOS_SWIS.get(0x06).name());
        assertEquals("CpuSet", GbaHardware.BIOS_SWIS.get(0x0B).name());
        assertEquals("CpuFastSet", GbaHardware.BIOS_SWIS.get(0x0C).name());
        assertEquals("LZ77UnCompWram", GbaHardware.BIOS_SWIS.get(0x11).name());
        assertEquals("LZ77UnCompVram", GbaHardware.BIOS_SWIS.get(0x12).name());
        assertEquals("HuffUnComp", GbaHardware.BIOS_SWIS.get(0x13).name());
        assertEquals("RLUnCompWram", GbaHardware.BIOS_SWIS.get(0x14).name());
        assertEquals("RLUnCompVram", GbaHardware.BIOS_SWIS.get(0x15).name());
        assertEquals("SoundGetJumpList", GbaHardware.BIOS_SWIS.get(0x2A).name());
    }

    @Test
    public void testSwiImmediateDecoding() {
        assertEquals(0x05, GbaBiosSwiAnalyzer.decodeSwiImmediate(0x05, 2));
        assertEquals(0x05, GbaBiosSwiAnalyzer.decodeSwiImmediate(0x050000L, 4));
        assertEquals(0x11, GbaBiosSwiAnalyzer.decodeSwiImmediate(0x110000L, 4));
        assertEquals(0x0B, GbaBiosSwiAnalyzer.decodeSwiImmediate(0x0B, 4));
    }

    @Test
    public void testCdlHeaderAndModeInference() {
        byte[] cdlv2 = new byte[] {'C', 'D', 'L', 'v', '2', 1, 2, 3, 4, 0x01, 0x01};
        assertEquals(9, GbaCdlSeeder.cdlPayloadOffset(cdlv2));
        byte[] raw = new byte[] {0x01, 0x01, 0x00};
        assertEquals(0, GbaCdlSeeder.cdlPayloadOffset(raw));

        // ARM STMFD sp!, {r4-r7, lr} -> 0xE92D40F0
        byte[] armPrologue = new byte[] {(byte) 0xF0, 0x40, 0x2D, (byte) 0xE9};
        assertTrue(GbaCdlSeeder.inferArmModeFromBytes(armPrologue, 1));

        // Thumb PUSH {r4-r7, lr} -> 0xB5F0
        byte[] thumbPrologue = new byte[] {(byte) 0xF0, (byte) 0xB5, 0x00, 0x00};
        assertFalse(GbaCdlSeeder.inferArmModeFromBytes(thumbPrologue, 1));

        assertEquals(0x08001234L, GbaHardware.normalizeRomAddress(0x0A001234L));
        assertEquals(0x08001234L, GbaHardware.normalizeRomAddress(0x0C001234L));
        assertEquals(0x03000100L, GbaHardware.normalizeRomAddress(0x03000100L));
    }
}
