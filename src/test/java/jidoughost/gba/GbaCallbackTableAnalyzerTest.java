// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import static org.junit.Assert.*;

import java.util.List;

import org.junit.Test;

public class GbaCallbackTableAnalyzerTest {

    private static void writeU16(byte[] rom, int off, int val) {
        rom[off] = (byte) (val & 0xFF);
        rom[off + 1] = (byte) ((val >>> 8) & 0xFF);
    }

    private static void writeU32(byte[] rom, int off, long val) {
        rom[off] = (byte) (val & 0xFF);
        rom[off + 1] = (byte) ((val >>> 8) & 0xFF);
        rom[off + 2] = (byte) ((val >>> 16) & 0xFF);
        rom[off + 3] = (byte) ((val >>> 24) & 0xFF);
    }

    @Test
    public void testDetectsThumbCallbackPointerTableWithStubEntry() {
        byte[] rom = new byte[0x2000];
        // Fill with non-padding pattern so padding guard doesn't interfere
        for (int i = 0; i < rom.length; i++) {
            rom[i] = (byte) 0x55;
        }

        // Place 3 Thumb PUSH {..., lr} functions and 1 `bx lr` stub
        writeU16(rom, 0x0400, 0xB510); // push {r4, lr}
        writeU16(rom, 0x0402, 0x1C04); // movs r4, r0
        writeU16(rom, 0x0420, 0xB5F0); // push {r4-r7, lr}
        writeU16(rom, 0x0422, 0xB082); // sub sp, #8
        writeU16(rom, 0x0440, 0xB500); // push {lr}
        writeU16(rom, 0x0442, 0x2001); // movs r0, #1
        writeU16(rom, 0x0460, 0x4770); // bx lr (no-op callback stub)
        writeU16(rom, 0x0462, 0x46C0); // nop

        // Write 4-entry callback pointer table at ROM offset 0x1000
        writeU32(rom, 0x1000, 0x08000401L);
        writeU32(rom, 0x1004, 0x08000421L);
        writeU32(rom, 0x1008, 0x08000441L);
        writeU32(rom, 0x100C, 0x08000461L);

        List<GbaCallbackTableAnalyzer.CallbackTable> tables =
            GbaCallbackTableAnalyzer.scanCallbackTables(rom, 4, 2);
        assertEquals(1, tables.size());
        GbaCallbackTableAnalyzer.CallbackTable tbl = tables.get(0);
        assertEquals(0x1000L, tbl.tableRomOffset());
        assertEquals(0x08001000L, tbl.tableAddress());
        assertEquals(4, tbl.entries().size());
        assertEquals(4, tbl.distinctTargets());
        assertTrue(tbl.entries().get(0).thumb());
        assertEquals(0x08000400L, tbl.entries().get(0).targetAddr());
        assertTrue(tbl.entries().get(0).strongPrologue());
        assertFalse(tbl.entries().get(3).strongPrologue());
    }

    @Test
    public void testDetectsArmCallbackPointerTable() {
        byte[] rom = new byte[0x2000];
        for (int i = 0; i < rom.length; i++) {
            rom[i] = (byte) 0x55;
        }

        // Place 4 ARM functions with STMFD sp!, {..., lr} or STR lr, [sp, #-4]!
        writeU32(rom, 0x0500, 0xE92D4010L); // stmdb sp!, {r4, lr}
        writeU32(rom, 0x0520, 0xE92D40F0L); // stmdb sp!, {r4-r7, lr}
        writeU32(rom, 0x0540, 0xE52DE004L); // str lr, [sp, #-4]!
        writeU32(rom, 0x0560, 0xE92D4000L); // stmdb sp!, {lr}

        writeU32(rom, 0x1200, 0x08000500L);
        writeU32(rom, 0x1204, 0x08000520L);
        writeU32(rom, 0x1208, 0x08000540L);
        writeU32(rom, 0x120C, 0x08000560L);

        List<GbaCallbackTableAnalyzer.CallbackTable> tables =
            GbaCallbackTableAnalyzer.scanCallbackTables(rom, 4, 2);
        assertEquals(1, tables.size());
        assertEquals(0x08001200L, tables.get(0).tableAddress());
        assertFalse(tables.get(0).entries().get(0).thumb());
        assertEquals(0x08000500L, tables.get(0).entries().get(0).targetAddr());
    }

    @Test
    public void testRejectsFalsePositives() {
        byte[] rom = new byte[0x2000];
        for (int i = 0; i < rom.length; i++) {
            rom[i] = (byte) 0x55;
        }

        // Valid Thumb prologue at 0x0400
        writeU16(rom, 0x0400, 0xB510);
        writeU16(rom, 0x0402, 0x1C04);
        // Valid Thumb prologue at 0x0420
        writeU16(rom, 0x0420, 0xB530);
        writeU16(rom, 0x0422, 0x1C05);

        // 1) Only 3 consecutive entries (< 4) -> rejected
        writeU32(rom, 0x0800, 0x08000401L);
        writeU32(rom, 0x0804, 0x08000421L);
        writeU32(rom, 0x0808, 0x08000401L);

        // 2) 4 identical entries (only 1 distinct target) -> rejected
        writeU32(rom, 0x0900, 0x08000401L);
        writeU32(rom, 0x0904, 0x08000401L);
        writeU32(rom, 0x0908, 0x08000401L);
        writeU32(rom, 0x090C, 0x08000401L);

        // 3) Unaligned ARM pointer (addr & 3 == 2) -> rejected
        assertNull(GbaCallbackTableAnalyzer.classifyCallbackTarget(0x08000402L, rom));

        // 4) Pointer into header (< 0xC0) -> rejected
        writeU16(rom, 0x0040, 0xB510);
        assertNull(GbaCallbackTableAnalyzer.classifyCallbackTarget(0x08000041L, rom));

        // 5) 4 pointers to `bx lr` stubs with 0 strong prologues -> rejected
        writeU16(rom, 0x0600, 0x4770);
        writeU16(rom, 0x0610, 0x4770);
        writeU32(rom, 0x0A00, 0x08000601L);
        writeU32(rom, 0x0A04, 0x08000611L);
        writeU32(rom, 0x0A08, 0x08000601L);
        writeU32(rom, 0x0A0C, 0x08000611L);

        List<GbaCallbackTableAnalyzer.CallbackTable> tables =
            GbaCallbackTableAnalyzer.scanCallbackTables(rom, 4, 2);
        assertTrue(tables.isEmpty());
    }
}
