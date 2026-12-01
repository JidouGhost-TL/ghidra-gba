// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import static org.junit.Assert.*;

import org.junit.Test;

public class GbaThumbSwitchAnalyzerTest {

    @Test
    public void testMatchGcc5InsnSwitch() {
        // GCC/agbcc 5-instruction pattern @ 0x0800025c..0x08000264:
        // lsls r0, r0, #2 (0080); ldr r1, [pc, #0x14] (4905); adds r0, r0, r1 (1840);
        // ldr r0, [r0] (6800); mov pc, r0 (4687)
        int[] hws = new int[] { 0x0080, 0x4905, 0x1840, 0x6800, 0x4687 };
        GbaThumbSwitchAnalyzer.SwitchMatch m = GbaThumbSwitchAnalyzer.matchGcc5Insn(hws, 0x08000264L);
        assertNotNull(m);
        assertEquals(GbaThumbSwitchAnalyzer.SwitchKind.GCC_32BIT_5INSN, m.kind());
        assertEquals(0x0800025CL, m.startAddr());
        assertEquals(0x08000264L, m.dispatchAddr());
        assertEquals(0, m.indexReg());
        // ldr at 0x0800025e -> Align(0x0800025e + 4, 4) + 5*4 = 0x08000260 + 0x14 = 0x08000274
        assertEquals(0x08000274L, m.literalPoolAddr());
    }

    @Test
    public void testMatchGcc3Fused4InsnSwitch() {
        // GCC 3.x fused pattern @ 0x08001200..0x08001206:
        // ldr r3, [pc, #0x48] (4b12); lsls r1, r2, #2 (0091); ldr r0, [r1, r3] (58c8); mov pc, r0 (4687)
        int[] hwsDiffReg = new int[] { 0x4B12, 0x0091, 0x58C8, 0x4687 };
        GbaThumbSwitchAnalyzer.SwitchMatch m1 = GbaThumbSwitchAnalyzer.matchGcc3Fused4Insn(hwsDiffReg, 0x08001206L);
        assertNotNull(m1);
        assertEquals(GbaThumbSwitchAnalyzer.SwitchKind.GCC3_32BIT_4INSN, m1.kind());
        assertEquals(2, m1.indexReg());
        assertEquals(0x0800124CL, m1.literalPoolAddr());

        // GCC 3.x fused pattern @ 0x0800080c..0x08000812:
        // ldr r3, [pc, #0xac] (4b2b); lsls r0, r2, #2 (0090); ldr r1, [r0, r3] (58c1); mov pc, r1 (468f)
        int[] hws2 = new int[] { 0x4B2B, 0x0090, 0x58C1, 0x468F };
        GbaThumbSwitchAnalyzer.SwitchMatch m2 = GbaThumbSwitchAnalyzer.matchGcc3Fused4Insn(hws2, 0x08000812L);
        assertNotNull(m2);
        assertEquals(2, m2.indexReg());
        assertEquals(0x080008BCL, m2.literalPoolAddr());
    }

    @Test
    public void testMatchAds8BitSwitch() {
        // ARM ADS 8-bit PC-relative pattern @ 0x0801458e..0x08014594:
        // adr r3, [pc, #8] (a302); ldrb r3, [r3, r2] (5c9b); lsls r3, r3, #1 (005b); add pc, r3 (449f)
        int[] hws = new int[] { 0xA302, 0x5C9B, 0x005B, 0x449F };
        GbaThumbSwitchAnalyzer.SwitchMatch m = GbaThumbSwitchAnalyzer.matchAds8Bit(hws, 0x08014594L);
        assertNotNull(m);
        assertEquals(GbaThumbSwitchAnalyzer.SwitchKind.ADS_8BIT_PCREL, m.kind());
        assertEquals(0x0801458EL, m.startAddr());
        assertEquals(2, m.indexReg());
        assertEquals(0x08014598L, m.directTableAddr());
    }

    @Test
    public void testRejectSelfOverwritingRegisterMatches() {
        // GCC5: rZ == rX (ldr r0 clobbers lsls r0, r2, #2)
        // lsls r0, r2, #2 (0090); ldr r0, [pc, #0x14] (4805); adds r0, r0, r0 (1800); ldr r0, [r0] (6800); mov pc, r0 (4687)
        assertNull(GbaThumbSwitchAnalyzer.matchGcc5Insn(
            new int[] { 0x0090, 0x4805, 0x1800, 0x6800, 0x4687 }, 0x08000264L
        ));

        // GCC3 fused: rS == rZ (lsls r3, r2, #2 clobbers ldr r3, [pc, #0x48])
        // ldr r3, [pc, #0x48] (4b12); lsls r3, r2, #2 (0093); ldr r0, [r3, r3] (58d8); mov pc, r0 (4687)
        assertNull(GbaThumbSwitchAnalyzer.matchGcc3Fused4Insn(
            new int[] { 0x4B12, 0x0093, 0x58D8, 0x4687 }, 0x08001206L
        ));

        // ADS 8-bit: rY == rD (adr r3 clobbers index register r3)
        // adr r3, [pc, #8] (a302); ldrb r3, [r3, r3] (5cdb); lsls r3, r3, #1 (005b); add pc, r3 (449f)
        assertNull(GbaThumbSwitchAnalyzer.matchAds8Bit(
            new int[] { 0xA302, 0x5CDB, 0x005B, 0x449F }, 0x08014594L
        ));
    }

    @Test
    public void testInferCaseCountFromGuards() {
        // 1) cmp r0, #5 (2805); bhi +0x54 (d828) -> 6 cases
        assertEquals(6, GbaThumbSwitchAnalyzer.inferCaseCountFromGuard(new int[] { 0x2805, 0xD828 }, 2, 0));

        // 2) cmp r0, #0xe (280e); bls +0 (d900); b default (e277) -> 15 cases
        assertEquals(15, GbaThumbSwitchAnalyzer.inferCaseCountFromGuard(new int[] { 0x280E, 0xD900, 0xE277 }, 3, 0));

        // 3) cmp r2, #8 (2a08); bcs default (d26b) -> 8 cases
        assertEquals(8, GbaThumbSwitchAnalyzer.inferCaseCountFromGuard(new int[] { 0x2A08, 0xD26B }, 2, 2));

        // 4) cmp r2, #5 (2a05); sub sp, #8 (b082); bcs default (d245) -> 5 cases
        assertEquals(5, GbaThumbSwitchAnalyzer.inferCaseCountFromGuard(new int[] { 0x2A05, 0xB082, 0xD245 }, 3, 2));

        // 5) Non-flag-setting ldr/push/high-reg mov between cmp and guard -> allowed
        assertEquals(6, GbaThumbSwitchAnalyzer.inferCaseCountFromGuard(
            new int[] { 0x2805, 0x4904, 0x46C0, 0xB401, 0xD828 }, 5, 0
        ));

        // 6) Wrong register -> -1
        assertEquals(-1, GbaThumbSwitchAnalyzer.inferCaseCountFromGuard(new int[] { 0x2805, 0xD828 }, 2, 1));
    }

    @Test
    public void testInferCaseCountRejectsFlagClobberingAndBadCount() {
        // Intervening cmp r1, #3 (2903) clobbers flags from earlier cmp r0, #5 (2805)
        assertEquals(-1, GbaThumbSwitchAnalyzer.inferCaseCountFromGuard(
            new int[] { 0x2805, 0x2903, 0xD828 }, 3, 0
        ));

        // Intervening adds r1, #1 (3101) clobbers flags
        assertEquals(-1, GbaThumbSwitchAnalyzer.inferCaseCountFromGuard(
            new int[] { 0x2805, 0x3101, 0xD828 }, 3, 0
        ));

        // Intervening movs r1, #0 (2100) clobbers flags
        assertEquals(-1, GbaThumbSwitchAnalyzer.inferCaseCountFromGuard(
            new int[] { 0x2805, 0x2100, 0xD828 }, 3, 0
        ));

        // Intervening lsls r1, r2, #1 (0051) clobbers flags
        assertEquals(-1, GbaThumbSwitchAnalyzer.inferCaseCountFromGuard(
            new int[] { 0x2805, 0x0051, 0xD828 }, 3, 0
        ));

        // Intervening pop {r4, pc} (bd10) returns / breaks control flow
        assertEquals(-1, GbaThumbSwitchAnalyzer.inferCaseCountFromGuard(
            new int[] { 0x2805, 0xBD10, 0xD828 }, 3, 0
        ));

        // count > preHws.length must safely return -1 without throwing ArrayIndexOutOfBoundsException
        assertEquals(-1, GbaThumbSwitchAnalyzer.inferCaseCountFromGuard(
            new int[] { 0x2805, 0xD828 }, 5, 0
        ));
    }
}
