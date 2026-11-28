// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import static org.junit.Assert.*;

import java.util.Arrays;
import java.util.List;
import org.junit.Test;

public class GbaPaddingClipperTest {

    @Test
    public void testAndeqZeroRunClipped() {
        // 16 B code + 64 B zero-slide (andeq r0, r0, r0) + 20 B code
        byte[] buf = new byte[16 + 64 + 20];
        Arrays.fill(buf, 0, 16, (byte) 0xE1);
        // [16..80) is 0x00
        Arrays.fill(buf, 80, 100, (byte) 0xB5);

        List<GbaPaddingClipper.ByteRange> kept = GbaPaddingClipper.clipRange(buf, 0x08001000L);
        assertEquals(
            List.of(
                new GbaPaddingClipper.ByteRange(0x08001000L, 16L),
                new GbaPaddingClipper.ByteRange(0x08001050L, 20L)
            ),
            kept
        );
    }

    @Test
    public void testTrailingAndeqZeroRunClipped() {
        // 24 B code + 128 B zero-slide at tail
        byte[] buf = new byte[24 + 128];
        Arrays.fill(buf, 0, 24, (byte) 0x42);

        List<GbaPaddingClipper.ByteRange> kept = GbaPaddingClipper.clipRange(buf, 0x08002000L);
        assertEquals(
            List.of(new GbaPaddingClipper.ByteRange(0x08002000L, 24L)),
            kept
        );
    }

    @Test
    public void testAllZeroRunProducesEmptyList() {
        byte[] buf = new byte[256];
        assertTrue(GbaPaddingClipper.clipRange(buf, 0x08010000L).isEmpty());
    }

    @Test
    public void testFfPaddingClipped() {
        // 80 B 0xFF leading padding + 32 B code + 64 B 0xFF trailing padding
        byte[] buf = new byte[80 + 32 + 64];
        Arrays.fill(buf, 0, 80, (byte) 0xFF);
        Arrays.fill(buf, 80, 112, (byte) 0x70);
        Arrays.fill(buf, 112, 176, (byte) 0xFF);

        List<GbaPaddingClipper.ByteRange> kept = GbaPaddingClipper.clipRange(buf, 0x08004000L);
        assertEquals(
            List.of(new GbaPaddingClipper.ByteRange(0x08004050L, 32L)),
            kept
        );
    }

    @Test
    public void testPreservesSmallZeroAndFfLiteralPools() {
        // 16 B code + 63 B zero literal pool (< 64 B) + 16 B code + 63 B 0xFF pool + 8 B code
        byte[] buf = new byte[16 + 63 + 16 + 63 + 8];
        Arrays.fill(buf, 0, 16, (byte) 0xE9);
        // [16..79) is 63 bytes of 0x00
        Arrays.fill(buf, 79, 95, (byte) 0x47);
        Arrays.fill(buf, 95, 158, (byte) 0xFF);
        Arrays.fill(buf, 158, 166, (byte) 0x01);

        List<GbaPaddingClipper.ByteRange> kept = GbaPaddingClipper.clipRange(buf, 0x08008000L);
        assertEquals(
            List.of(new GbaPaddingClipper.ByteRange(0x08008000L, buf.length)),
            kept
        );
    }

    @Test
    public void testMixedZeroAndFfBelowThresholdNotMerged() {
        // 32 B of 0x00 + 32 B of 0xFF is NOT a 64 B uniform run
        byte[] buf = new byte[64];
        Arrays.fill(buf, 32, 64, (byte) 0xFF);

        List<GbaPaddingClipper.ByteRange> kept = GbaPaddingClipper.clipRange(buf, 0x08009000L);
        assertEquals(
            List.of(new GbaPaddingClipper.ByteRange(0x08009000L, 64L)),
            kept
        );
    }

    @Test
    public void testAdjacentZeroAndFfPaddingRunsBothClipped() {
        // 16 B 0x00 (kept) + 64 B 0xFF (clipped) + 64 B 0x00 (clipped) + 12 B 0xFF (kept)
        byte[] buf = new byte[16 + 64 + 64 + 12];
        Arrays.fill(buf, 16, 80, (byte) 0xFF);
        Arrays.fill(buf, 144, 156, (byte) 0xFF);

        List<GbaPaddingClipper.ByteRange> kept = GbaPaddingClipper.clipRange(buf, 0x0800A000L);
        assertEquals(
            List.of(
                new GbaPaddingClipper.ByteRange(0x0800A000L, 16L),
                new GbaPaddingClipper.ByteRange(0x0800A090L, 12L)
            ),
            kept
        );
    }

    @Test
    public void testStreamingChunkBoundaryMatchesSinglePass() {
        byte[] buf = new byte[200];
        Arrays.fill(buf, 0, 20, (byte) 0x11);
        // [20..100) is 80 bytes of 0x00
        Arrays.fill(buf, 100, 130, (byte) 0x22);
        Arrays.fill(buf, 130, 194, (byte) 0xFF); // 64 bytes of 0xFF
        Arrays.fill(buf, 194, 200, (byte) 0x33);

        List<GbaPaddingClipper.ByteRange> expected = GbaPaddingClipper.clipRange(buf, 0x08000000L);
        GbaPaddingClipper.StreamClipper sc = new GbaPaddingClipper.StreamClipper(0x08000000L, 64);
        // Feed in tiny 7-byte chunks crossing every boundary
        for (int off = 0; off < buf.length; off += 7) {
            sc.feed(buf, off, Math.min(7, buf.length - off));
        }
        assertEquals(expected, sc.finish());
    }

    @Test
    public void testIsInsidePaddingRun() {
        byte[] buf = new byte[16 + 64 + 16];
        Arrays.fill(buf, 0, 16, (byte) 0xAA);
        // [16..80) is 64 B of 0x00
        Arrays.fill(buf, 80, 96, (byte) 0xBB);

        assertFalse(GbaPaddingClipper.isInsidePaddingRun(buf, 15, 64));
        assertTrue(GbaPaddingClipper.isInsidePaddingRun(buf, 16, 64));
        assertTrue(GbaPaddingClipper.isInsidePaddingRun(buf, 48, 64));
        assertTrue(GbaPaddingClipper.isInsidePaddingRun(buf, 79, 64));
        assertFalse(GbaPaddingClipper.isInsidePaddingRun(buf, 80, 64));

        // 63-byte run is below threshold
        byte[] shortZero = new byte[63];
        assertFalse(GbaPaddingClipper.isInsidePaddingRun(shortZero, 0, 64));
        assertFalse(GbaPaddingClipper.isInsidePaddingRun(shortZero, 31, 64));
    }
}
