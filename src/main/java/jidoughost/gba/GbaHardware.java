// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Canonical Game Boy Advance (ARM7TDMI) hardware constants: memory map,
 * 192-byte cartridge header format, MMIO register map, and BIOS SWI table.
 */
public final class GbaHardware {

    private GbaHardware() {
    }

    // Memory map bases and sizes
    public static final long EWRAM_BASE = 0x02000000L;
    public static final long EWRAM_SIZE = 0x00040000L; // 256 KiB

    public static final long IWRAM_BASE = 0x03000000L;
    public static final long IWRAM_SIZE = 0x00008000L; // 32 KiB

    public static final long IO_MMIO_BASE = 0x04000000L;
    public static final long IO_MMIO_SIZE = 0x00000400L; // 1 KiB

    public static final long PALETTE_RAM_BASE = 0x05000000L;
    public static final long PALETTE_RAM_SIZE = 0x00000400L; // 1 KiB

    public static final long VRAM_BASE = 0x06000000L;
    public static final long VRAM_SIZE = 0x00018000L; // 96 KiB

    public static final long OAM_BASE = 0x07000000L;
    public static final long OAM_SIZE = 0x00000400L; // 1 KiB

    public static final long ROM_BASE = 0x08000000L;
    public static final long ROM_MAX_SIZE = 0x02000000L; // 32 MiB (Wait State 0)
    public static final long ROM_MIRROR_LIMIT = 0x0E000000L;

    public static final long SRAM_BASE = 0x0E000000L;
    public static final long SRAM_SIZE = 0x00010000L; // 64 KiB

    // Cartridge header geometry
    public static final int HEADER_SIZE = 0xC0; // 192 bytes
    public static final int LOGO_OFFSET = 0x04;
    public static final int LOGO_LENGTH = 156;
    public static final int TITLE_OFFSET = 0xA0;
    public static final int TITLE_LENGTH = 12;
    public static final int GAME_CODE_OFFSET = 0xAC;
    public static final int GAME_CODE_LENGTH = 4;
    public static final int MAKER_CODE_OFFSET = 0xB0;
    public static final int MAKER_CODE_LENGTH = 2;
    public static final int FIXED_VALUE_OFFSET = 0xB2;
    public static final int FIXED_VALUE_EXPECTED = 0x96;
    public static final int UNIT_CODE_OFFSET = 0xB3;
    public static final int DEVICE_TYPE_OFFSET = 0xB4;
    public static final int SOFTWARE_VERSION_OFFSET = 0xBC;
    public static final int HEADER_CHECKSUM_OFFSET = 0xBD;

    /** 64 KiB bank alignment step used by multi-cart sub-ROM headers. */
    public static final int MULTICART_BANK_STEP = 0x10000;

    /**
     * Canonical 156-byte GBA boot logo bitmap stored at ROM offsets 0x04..0x9F.
     */
    public static final byte[] BOOT_LOGO = new byte[] {
        (byte) 0x24, (byte) 0xFF, (byte) 0xAE, (byte) 0x51, (byte) 0x69, (byte) 0x9A, (byte) 0xA2, (byte) 0x21, (byte) 0x3D, (byte) 0x84, (byte) 0x82, (byte) 0x0A,
        (byte) 0x84, (byte) 0xE4, (byte) 0x09, (byte) 0xAD, (byte) 0x11, (byte) 0x24, (byte) 0x8B, (byte) 0x98, (byte) 0xC0, (byte) 0x81, (byte) 0x7F, (byte) 0x21,
        (byte) 0xA3, (byte) 0x52, (byte) 0xBE, (byte) 0x19, (byte) 0x93, (byte) 0x09, (byte) 0xCE, (byte) 0x20, (byte) 0x10, (byte) 0x46, (byte) 0x4A, (byte) 0x4A,
        (byte) 0xF8, (byte) 0x27, (byte) 0x31, (byte) 0xEC, (byte) 0x58, (byte) 0xC7, (byte) 0xE8, (byte) 0x33, (byte) 0x82, (byte) 0xE3, (byte) 0xCE, (byte) 0xBF,
        (byte) 0x85, (byte) 0xF4, (byte) 0xDF, (byte) 0x94, (byte) 0xCE, (byte) 0x4B, (byte) 0x09, (byte) 0xC1, (byte) 0x94, (byte) 0x56, (byte) 0x8A, (byte) 0xC0,
        (byte) 0x13, (byte) 0x72, (byte) 0xA7, (byte) 0xFC, (byte) 0x9F, (byte) 0x84, (byte) 0x4D, (byte) 0x73, (byte) 0xA3, (byte) 0xCA, (byte) 0x9A, (byte) 0x61,
        (byte) 0x58, (byte) 0x97, (byte) 0xA3, (byte) 0x27, (byte) 0xFC, (byte) 0x03, (byte) 0x98, (byte) 0x76, (byte) 0x23, (byte) 0x1D, (byte) 0xC7, (byte) 0x61,
        (byte) 0x03, (byte) 0x04, (byte) 0xAE, (byte) 0x56, (byte) 0xBF, (byte) 0x38, (byte) 0x84, (byte) 0x00, (byte) 0x40, (byte) 0xA7, (byte) 0x0E, (byte) 0xFD,
        (byte) 0xFF, (byte) 0x52, (byte) 0xFE, (byte) 0x03, (byte) 0x6F, (byte) 0x95, (byte) 0x30, (byte) 0xF1, (byte) 0x97, (byte) 0xFB, (byte) 0xC0, (byte) 0x85,
        (byte) 0x60, (byte) 0xD6, (byte) 0x80, (byte) 0x25, (byte) 0xA9, (byte) 0x63, (byte) 0xBE, (byte) 0x03, (byte) 0x01, (byte) 0x4E, (byte) 0x38, (byte) 0xE2,
        (byte) 0xF9, (byte) 0xA2, (byte) 0x34, (byte) 0xFF, (byte) 0xBB, (byte) 0x3E, (byte) 0x03, (byte) 0x44, (byte) 0x78, (byte) 0x00, (byte) 0x90, (byte) 0xCB,
        (byte) 0x88, (byte) 0x11, (byte) 0x3A, (byte) 0x94, (byte) 0x65, (byte) 0xC0, (byte) 0x7C, (byte) 0x63, (byte) 0x87, (byte) 0xF0, (byte) 0x3C, (byte) 0xAF,
        (byte) 0xD6, (byte) 0x25, (byte) 0xE4, (byte) 0x8B, (byte) 0x38, (byte) 0x0A, (byte) 0xAC, (byte) 0x72, (byte) 0x21, (byte) 0xD4, (byte) 0xF8, (byte) 0x07
    };

    /** Parsed 192-byte GBA cartridge header. */
    public record Header(
        int entryWord,
        boolean logoValid,
        String title,
        String gameCode,
        String makerCode,
        int fixedValue,
        int unitCode,
        int deviceType,
        int softwareVersion,
        int storedChecksum,
        int computedChecksum
    ) {
        public boolean checksumValid() {
            return storedChecksum == computedChecksum;
        }

        public boolean isValidGbaHeader() {
            return logoValid && fixedValue == FIXED_VALUE_EXPECTED && checksumValid();
        }

        public boolean hasArmBranchEntry() {
            return ((entryWord >>> 24) & 0x0F) == 0x0A;
        }
    }

    /** Compute the GBA header complement checksum over bytes 0xA0..0xBC. */
    public static int computeHeaderChecksum(byte[] hdr) {
        if (hdr == null || hdr.length < HEADER_SIZE) {
            return -1;
        }
        int sum = 0;
        for (int i = TITLE_OFFSET; i <= SOFTWARE_VERSION_OFFSET; i++) {
            sum += (hdr[i] & 0xFF);
        }
        return (-(sum + 0x19)) & 0xFF;
    }

    /** Verify the exact 156-byte GBA boot logo at offsets 0x04..0x9F. */
    public static boolean matchesBootLogo(byte[] hdr) {
        if (hdr == null || hdr.length < LOGO_OFFSET + LOGO_LENGTH) {
            return false;
        }
        for (int i = 0; i < LOGO_LENGTH; i++) {
            if (hdr[LOGO_OFFSET + i] != BOOT_LOGO[i]) {
                return false;
            }
        }
        return true;
    }

    /** Parse a 192-byte GBA cartridge header buffer. */
    public static Header parseHeader(byte[] hdr) {
        if (hdr == null || hdr.length < HEADER_SIZE) {
            throw new IllegalArgumentException("GBA header requires at least " + HEADER_SIZE + " bytes");
        }
        int entryWord = (hdr[0] & 0xFF)
            | ((hdr[1] & 0xFF) << 8)
            | ((hdr[2] & 0xFF) << 16)
            | ((hdr[3] & 0xFF) << 24);
        boolean logoOk = matchesBootLogo(hdr);
        String title = readAsciiTrimmed(hdr, TITLE_OFFSET, TITLE_LENGTH);
        String gameCode = readAsciiTrimmed(hdr, GAME_CODE_OFFSET, GAME_CODE_LENGTH);
        String makerCode = readAsciiTrimmed(hdr, MAKER_CODE_OFFSET, MAKER_CODE_LENGTH);
        int fixedVal = hdr[FIXED_VALUE_OFFSET] & 0xFF;
        int unitCode = hdr[UNIT_CODE_OFFSET] & 0xFF;
        int deviceType = hdr[DEVICE_TYPE_OFFSET] & 0xFF;
        int version = hdr[SOFTWARE_VERSION_OFFSET] & 0xFF;
        int storedChk = hdr[HEADER_CHECKSUM_OFFSET] & 0xFF;
        int computedChk = computeHeaderChecksum(hdr);
        return new Header(
            entryWord, logoOk, title, gameCode, makerCode,
            fixedVal, unitCode, deviceType, version, storedChk, computedChk
        );
    }

    private static String readAsciiTrimmed(byte[] buf, int off, int len) {
        int end = off;
        int limit = off + len;
        while (end < limit && buf[end] != 0) {
            end++;
        }
        String raw = new String(buf, off, end - off, StandardCharsets.US_ASCII);
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c >= 0x20 && c <= 0x7E) {
                sb.append(c);
            }
        }
        return sb.toString().trim();
    }

    /** Normalize any GBA ROM mirror address (0x08000000..0x0DFFFFFF) into Wait State 0 (0x08000000..0x09FFFFFF). */
    public static long normalizeRomAddress(long addrVal) {
        if (addrVal >= ROM_BASE && addrVal < ROM_MIRROR_LIMIT) {
            return ROM_BASE | (addrVal & 0x01FFFFFFL);
        }
        return addrVal;
    }

    /** True if {@code addrVal} lies in the GBA cartridge ROM Wait State 0..2 window. */
    public static boolean isRomAddress(long addrVal) {
        return addrVal >= ROM_BASE && addrVal < ROM_MIRROR_LIMIT;
    }

    /** True if {@code addrVal} lies in GBA EWRAM or IWRAM (executable RAM). */
    public static boolean isExecRamAddress(long addrVal) {
        return (addrVal >= EWRAM_BASE && addrVal < EWRAM_BASE + EWRAM_SIZE)
            || (addrVal >= IWRAM_BASE && addrVal < IWRAM_BASE + IWRAM_SIZE);
    }

    /** True if {@code addrVal} falls inside the primary protected GBA header data range (0x08000004..0x080000BF). */
    public static boolean isProtectedHeaderAddress(long addrVal) {
        long norm = normalizeRomAddress(addrVal);
        return norm >= (ROM_BASE + LOGO_OFFSET) && norm < (ROM_BASE + HEADER_SIZE);
    }

    /** Canonical GBA MMIO / video hardware register definition. */
    public record MmioRegister(long address, String name, String description) {
    }

    /** Complete table of canonical GBA MMIO and video RAM symbols. */
    public static final List<MmioRegister> MMIO_REGISTERS = List.of(
        // LCD / Video
        new MmioRegister(0x04000000L, "REG_DISPCNT", "LCD Control"),
        new MmioRegister(0x04000002L, "REG_GREENSWAP", "Undocumented Green Swap"),
        new MmioRegister(0x04000004L, "REG_DISPSTAT", "General LCD Status (VBlank/HBlank/VCount IRQ)"),
        new MmioRegister(0x04000006L, "REG_VCOUNT", "Vertical Counter (LY)"),
        new MmioRegister(0x04000008L, "REG_BG0CNT", "BG0 Control"),
        new MmioRegister(0x0400000AL, "REG_BG1CNT", "BG1 Control"),
        new MmioRegister(0x0400000CL, "REG_BG2CNT", "BG2 Control"),
        new MmioRegister(0x0400000EL, "REG_BG3CNT", "BG3 Control"),
        new MmioRegister(0x04000010L, "REG_BG0HOFS", "BG0 X-Offset"),
        new MmioRegister(0x04000012L, "REG_BG0VOFS", "BG0 Y-Offset"),
        new MmioRegister(0x04000014L, "REG_BG1HOFS", "BG1 X-Offset"),
        new MmioRegister(0x04000016L, "REG_BG1VOFS", "BG1 Y-Offset"),
        new MmioRegister(0x04000018L, "REG_BG2HOFS", "BG2 X-Offset"),
        new MmioRegister(0x0400001AL, "REG_BG2VOFS", "BG2 Y-Offset"),
        new MmioRegister(0x0400001CL, "REG_BG3HOFS", "BG3 X-Offset"),
        new MmioRegister(0x0400001EL, "REG_BG3VOFS", "BG3 Y-Offset"),
        new MmioRegister(0x04000020L, "REG_BG2PA", "BG2 Rotation/Scaling Parameter A (dx)"),
        new MmioRegister(0x04000022L, "REG_BG2PB", "BG2 Rotation/Scaling Parameter B (dmx)"),
        new MmioRegister(0x04000024L, "REG_BG2PC", "BG2 Rotation/Scaling Parameter C (dy)"),
        new MmioRegister(0x04000026L, "REG_BG2PD", "BG2 Rotation/Scaling Parameter D (dmy)"),
        new MmioRegister(0x04000028L, "REG_BG2X", "BG2 Reference Point X-Coordinate"),
        new MmioRegister(0x0400002CL, "REG_BG2Y", "BG2 Reference Point Y-Coordinate"),
        new MmioRegister(0x04000030L, "REG_BG3PA", "BG3 Rotation/Scaling Parameter A (dx)"),
        new MmioRegister(0x04000032L, "REG_BG3PB", "BG3 Rotation/Scaling Parameter B (dmx)"),
        new MmioRegister(0x04000034L, "REG_BG3PC", "BG3 Rotation/Scaling Parameter C (dy)"),
        new MmioRegister(0x04000036L, "REG_BG3PD", "BG3 Rotation/Scaling Parameter D (dmy)"),
        new MmioRegister(0x04000038L, "REG_BG3X", "BG3 Reference Point X-Coordinate"),
        new MmioRegister(0x0400003CL, "REG_BG3Y", "BG3 Reference Point Y-Coordinate"),
        new MmioRegister(0x04000040L, "REG_WIN0H", "Window 0 Horizontal Dimensions"),
        new MmioRegister(0x04000042L, "REG_WIN1H", "Window 1 Horizontal Dimensions"),
        new MmioRegister(0x04000044L, "REG_WIN0V", "Window 0 Vertical Dimensions"),
        new MmioRegister(0x04000046L, "REG_WIN1V", "Window 1 Vertical Dimensions"),
        new MmioRegister(0x04000048L, "REG_WININ", "Inside of Window 0 and 1"),
        new MmioRegister(0x0400004AL, "REG_WINOUT", "Inside of OBJ Window & Outside of Windows"),
        new MmioRegister(0x0400004CL, "REG_MOSAIC", "Mosaic Size"),
        new MmioRegister(0x04000050L, "REG_BLDCNT", "Color Special Effects Selection"),
        new MmioRegister(0x04000052L, "REG_BLDALPHA", "Alpha Blending Coefficients"),
        new MmioRegister(0x04000054L, "REG_BLDY", "Brightness (Fade-In/Out) Coefficient"),

        // Sound / Audio
        new MmioRegister(0x04000060L, "REG_SOUND1CNT_L", "Channel 1 Sweep"),
        new MmioRegister(0x04000062L, "REG_SOUND1CNT_H", "Channel 1 Duty/Length/Envelope"),
        new MmioRegister(0x04000064L, "REG_SOUND1CNT_X", "Channel 1 Frequency/Control"),
        new MmioRegister(0x04000068L, "REG_SOUND2CNT_L", "Channel 2 Duty/Length/Envelope"),
        new MmioRegister(0x0400006CL, "REG_SOUND2CNT_H", "Channel 2 Frequency/Control"),
        new MmioRegister(0x04000070L, "REG_SOUND3CNT_L", "Channel 3 Stop/Wave RAM Select"),
        new MmioRegister(0x04000072L, "REG_SOUND3CNT_H", "Channel 3 Length/Volume"),
        new MmioRegister(0x04000074L, "REG_SOUND3CNT_X", "Channel 3 Frequency/Control"),
        new MmioRegister(0x04000078L, "REG_SOUND4CNT_L", "Channel 4 Length/Envelope"),
        new MmioRegister(0x0400007CL, "REG_SOUND4CNT_H", "Channel 4 Frequency/Control"),
        new MmioRegister(0x04000080L, "REG_SOUNDCNT_L", "Control Stereo/Volume/Enable"),
        new MmioRegister(0x04000082L, "REG_SOUNDCNT_H", "Control Mixing/DMA Control"),
        new MmioRegister(0x04000084L, "REG_SOUNDCNT_X", "Control Sound On/Off"),
        new MmioRegister(0x04000088L, "REG_SOUNDBIAS", "Sound PWM Control"),
        new MmioRegister(0x04000090L, "REG_WAVE_RAM0", "Channel 3 Wave Pattern RAM 0"),
        new MmioRegister(0x04000094L, "REG_WAVE_RAM1", "Channel 3 Wave Pattern RAM 1"),
        new MmioRegister(0x04000098L, "REG_WAVE_RAM2", "Channel 3 Wave Pattern RAM 2"),
        new MmioRegister(0x0400009CL, "REG_WAVE_RAM3", "Channel 3 Wave Pattern RAM 3"),
        new MmioRegister(0x040000A0L, "REG_FIFO_A", "Channel A FIFO (Data 0-3)"),
        new MmioRegister(0x040000A4L, "REG_FIFO_B", "Channel B FIFO (Data 0-3)"),

        // DMA Transfer Channels
        new MmioRegister(0x040000B0L, "REG_DMA0SAD", "DMA 0 Source Address"),
        new MmioRegister(0x040000B4L, "REG_DMA0DAD", "DMA 0 Destination Address"),
        new MmioRegister(0x040000B8L, "REG_DMA0CNT_L", "DMA 0 Word Count"),
        new MmioRegister(0x040000BAL, "REG_DMA0CNT_H", "DMA 0 Control"),
        new MmioRegister(0x040000BCL, "REG_DMA1SAD", "DMA 1 Source Address"),
        new MmioRegister(0x040000C0L, "REG_DMA1DAD", "DMA 1 Destination Address"),
        new MmioRegister(0x040000C4L, "REG_DMA1CNT_L", "DMA 1 Word Count"),
        new MmioRegister(0x040000C6L, "REG_DMA1CNT_H", "DMA 1 Control"),
        new MmioRegister(0x040000C8L, "REG_DMA2SAD", "DMA 2 Source Address"),
        new MmioRegister(0x040000CCL, "REG_DMA2DAD", "DMA 2 Destination Address"),
        new MmioRegister(0x040000D0L, "REG_DMA2CNT_L", "DMA 2 Word Count"),
        new MmioRegister(0x040000D2L, "REG_DMA2CNT_H", "DMA 2 Control"),
        new MmioRegister(0x040000D4L, "REG_DMA3SAD", "DMA 3 Source Address"),
        new MmioRegister(0x040000D8L, "REG_DMA3DAD", "DMA 3 Destination Address"),
        new MmioRegister(0x040000DCL, "REG_DMA3CNT_L", "DMA 3 Word Count"),
        new MmioRegister(0x040000DEL, "REG_DMA3CNT_H", "DMA 3 Control"),

        // Timers
        new MmioRegister(0x04000100L, "REG_TM0CNT_L", "Timer 0 Counter/Reload"),
        new MmioRegister(0x04000102L, "REG_TM0CNT_H", "Timer 0 Control"),
        new MmioRegister(0x04000104L, "REG_TM1CNT_L", "Timer 1 Counter/Reload"),
        new MmioRegister(0x04000106L, "REG_TM1CNT_H", "Timer 1 Control"),
        new MmioRegister(0x04000108L, "REG_TM2CNT_L", "Timer 2 Counter/Reload"),
        new MmioRegister(0x0400010AL, "REG_TM2CNT_H", "Timer 2 Control"),
        new MmioRegister(0x0400010CL, "REG_TM3CNT_L", "Timer 3 Counter/Reload"),
        new MmioRegister(0x0400010EL, "REG_TM3CNT_H", "Timer 3 Control"),

        // Serial Communication (1)
        new MmioRegister(0x04000120L, "REG_SIODATA32", "SIO Data (Normal-32bit Mode) / SIOMULTI0"),
        new MmioRegister(0x04000122L, "REG_SIOMULTI1", "SIO Data 1 (Multi-Player Mode)"),
        new MmioRegister(0x04000124L, "REG_SIOMULTI2", "SIO Data 2 (Multi-Player Mode)"),
        new MmioRegister(0x04000126L, "REG_SIOMULTI3", "SIO Data 3 (Multi-Player Mode)"),
        new MmioRegister(0x04000128L, "REG_SIOCNT", "SIO Control Register"),
        new MmioRegister(0x0400012AL, "REG_SIODATA8", "SIO Data (Normal-8bit / Multi-Player Send)"),

        // Keypad Input
        new MmioRegister(0x04000130L, "REG_KEYINPUT", "Key Status"),
        new MmioRegister(0x04000132L, "REG_KEYCNT", "Key Interrupt Control"),

        // Serial Communication (2) / JOY Bus
        new MmioRegister(0x04000134L, "REG_RCNT", "SIO Mode Select / General Purpose Data"),
        new MmioRegister(0x04000140L, "REG_JOYCNT", "SIO JOY Bus Control"),
        new MmioRegister(0x04000150L, "REG_JOY_RECV", "SIO JOY Bus Receive Data"),
        new MmioRegister(0x04000154L, "REG_JOY_TRANS", "SIO JOY Bus Transmit Data"),
        new MmioRegister(0x04000158L, "REG_JOYSTAT", "SIO JOY Bus Receive Status"),

        // Interrupts, Waitstate & Power-Down Control
        new MmioRegister(0x04000200L, "REG_IE", "Interrupt Enable Register"),
        new MmioRegister(0x04000202L, "REG_IF", "Interrupt Request Flags / IRQ Acknowledge"),
        new MmioRegister(0x04000204L, "REG_WAITCNT", "Game Pak Waitstate Control"),
        new MmioRegister(0x04000208L, "REG_IME", "Interrupt Master Enable Register"),
        new MmioRegister(0x04000300L, "REG_POSTFLG", "Post Boot Flag"),
        new MmioRegister(0x04000301L, "REG_HALTCNT", "Power Down Control"),

        // Video RAM bases
        new MmioRegister(0x05000000L, "GBA_PALETTE_RAM", "BG/OBJ Palette RAM (1 KiB)"),
        new MmioRegister(0x06000000L, "GBA_VRAM", "Video RAM (96 KiB)"),
        new MmioRegister(0x07000000L, "GBA_OAM", "Object Attribute Memory (1 KiB)")
    );

    /** Canonical GBA BIOS SWI entry. */
    public record BiosSwi(int number, String name, String signature) {
    }

    /** Complete table of canonical GBA BIOS SWI calls (0x00..0x2A). */
    public static final Map<Integer, BiosSwi> BIOS_SWIS;

    static {
        Map<Integer, BiosSwi> m = new LinkedHashMap<>();
        registerSwi(m, 0x00, "SoftReset", "SoftReset()");
        registerSwi(m, 0x01, "RegisterRamReset", "RegisterRamReset(flags)");
        registerSwi(m, 0x02, "Halt", "Halt()");
        registerSwi(m, 0x03, "Stop", "Stop()");
        registerSwi(m, 0x04, "IntrWait", "IntrWait(discardOldFlags, irqMask)");
        registerSwi(m, 0x05, "VBlankIntrWait", "VBlankIntrWait()");
        registerSwi(m, 0x06, "Div", "Div(num, denom) -> r0=quot, r1=rem, r3=abs(quot)");
        registerSwi(m, 0x07, "DivArm", "DivArm(denom, num) -> r0=quot, r1=rem, r3=abs(quot)");
        registerSwi(m, 0x08, "Sqrt", "Sqrt(val) -> r0=sqrt");
        registerSwi(m, 0x09, "ArcTan", "ArcTan(tan) -> r0=atan");
        registerSwi(m, 0x0A, "ArcTan2", "ArcTan2(x, y) -> r0=atan2");
        registerSwi(m, 0x0B, "CpuSet", "CpuSet(src, dst, lenMode)");
        registerSwi(m, 0x0C, "CpuFastSet", "CpuFastSet(src, dst, lenMode)");
        registerSwi(m, 0x0D, "GetBiosChecksum", "GetBiosChecksum() -> r0=checksum");
        registerSwi(m, 0x0E, "BgAffineSet", "BgAffineSet(src, dst, count)");
        registerSwi(m, 0x0F, "ObjAffineSet", "ObjAffineSet(src, dst, count, offset)");
        registerSwi(m, 0x10, "BitUnPack", "BitUnPack(src, dst, info)");
        registerSwi(m, 0x11, "LZ77UnCompWram", "LZ77UnCompWram(src, dst)");
        registerSwi(m, 0x12, "LZ77UnCompVram", "LZ77UnCompVram(src, dst)");
        registerSwi(m, 0x13, "HuffUnComp", "HuffUnComp(src, dst)");
        registerSwi(m, 0x14, "RLUnCompWram", "RLUnCompWram(src, dst)");
        registerSwi(m, 0x15, "RLUnCompVram", "RLUnCompVram(src, dst)");
        registerSwi(m, 0x16, "Diff8bitUnFilterWram", "Diff8bitUnFilterWram(src, dst)");
        registerSwi(m, 0x17, "Diff8bitUnFilterVram", "Diff8bitUnFilterVram(src, dst)");
        registerSwi(m, 0x18, "Diff16bitUnFilter", "Diff16bitUnFilter(src, dst)");
        registerSwi(m, 0x19, "SoundBias", "SoundBias(level)");
        registerSwi(m, 0x1A, "SoundDriverInit", "SoundDriverInit(soundArea)");
        registerSwi(m, 0x1B, "SoundDriverMode", "SoundDriverMode(mode)");
        registerSwi(m, 0x1C, "SoundDriverMain", "SoundDriverMain()");
        registerSwi(m, 0x1D, "SoundDriverVSync", "SoundDriverVSync()");
        registerSwi(m, 0x1E, "SoundChannelClear", "SoundChannelClear()");
        registerSwi(m, 0x1F, "MidiKey2Freq", "MidiKey2Freq(waveData, mk, fp) -> r0=freq");
        registerSwi(m, 0x20, "SoundWhatever0", "SoundWhatever0()");
        registerSwi(m, 0x21, "SoundWhatever1", "SoundWhatever1()");
        registerSwi(m, 0x22, "SoundWhatever2", "SoundWhatever2()");
        registerSwi(m, 0x23, "SoundWhatever3", "SoundWhatever3()");
        registerSwi(m, 0x24, "SoundWhatever4", "SoundWhatever4()");
        registerSwi(m, 0x25, "MultiBoot", "MultiBoot(param, mode)");
        registerSwi(m, 0x26, "HardReset", "HardReset()");
        registerSwi(m, 0x27, "CustomHalt", "CustomHalt(r0, r1, param)");
        registerSwi(m, 0x28, "SoundDriverVSyncOff", "SoundDriverVSyncOff()");
        registerSwi(m, 0x29, "SoundDriverVSyncOn", "SoundDriverVSyncOn()");
        registerSwi(m, 0x2A, "SoundGetJumpList", "SoundGetJumpList(dst)");
        BIOS_SWIS = Collections.unmodifiableMap(m);
    }

    private static void registerSwi(Map<Integer, BiosSwi> map, int num, String name, String sig) {
        map.put(num, new BiosSwi(num, name, sig));
    }
}
