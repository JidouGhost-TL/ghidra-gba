// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import java.util.ArrayList;
import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

/**
 * Guard against ARM {@code andeq r0, r0, r0} ({@code 0x00000000}) slides and
 * {@code 0xFF} flash/ROM padding over-disassembly.
 *
 * <p>Because {@code 0x00000000} decodes as a valid ARM instruction
 * ({@code andeq r0, r0, r0}), recursive disassembly can fall through into
 * zero-filled or {@code 0xFF}-filled ROM padding. This helper clips out any
 * contiguous uniform run of {@code 0x00} or {@code 0xFF} of length
 * {@code >= minRunBytes} (default: {@value #DEFAULT_MIN_PADDING_RUN} bytes),
 * while preserving normal functions containing short literal pools
 * ({@code < 64 B}).
 */
public final class GbaPaddingClipper {

    /** Default minimum contiguous {@code 0x00} or {@code 0xFF} run length (bytes) treated as padding. */
    public static final int DEFAULT_MIN_PADDING_RUN = 64;

    private static final int CHUNK_SIZE = 65536;

    private GbaPaddingClipper() {
    }

    /** A clipped non-padding byte range {@code [startOffset, startOffset + length)}. */
    public record ByteRange(long startOffset, long length) {
    }

    /**
     * Streaming state machine that splits/clips a contiguous byte span around any
     * uniform {@code 0x00} or {@code 0xFF} run of length {@code >= minRunBytes}.
     */
    public static final class StreamClipper {
        private final int minRunBytes;
        private final List<ByteRange> out = new ArrayList<>();
        private long pos;
        private long curSegStart = -1L;
        private int runByte = -1; // -1 = none, 0x00 or 0xFF
        private long runStart = -1L;
        private long runLen = 0L;

        public StreamClipper(long baseOffset, int minRunBytes) {
            this.pos = baseOffset;
            this.minRunBytes = minRunBytes;
        }

        public void feed(byte[] buf, int off, int len) {
            if (buf == null || len <= 0) {
                return;
            }
            if (minRunBytes <= 0) {
                if (curSegStart == -1L) {
                    curSegStart = pos;
                }
                pos += len;
                return;
            }
            int end = off + len;
            for (int i = off; i < end; i++) {
                int b = buf[i] & 0xFF;
                if (b == 0x00 || b == 0xFF) {
                    if (b == runByte) {
                        runLen++;
                        if (runLen == minRunBytes) {
                            if (curSegStart != -1L && runStart > curSegStart) {
                                out.add(new ByteRange(curSegStart, runStart - curSegStart));
                            }
                            curSegStart = -1L;
                        }
                    } else {
                        if (runByte != -1 && runLen < minRunBytes) {
                            if (curSegStart == -1L) {
                                curSegStart = runStart;
                            }
                        }
                        runByte = b;
                        runStart = pos;
                        runLen = 1L;
                        if (minRunBytes == 1) {
                            if (curSegStart != -1L && runStart > curSegStart) {
                                out.add(new ByteRange(curSegStart, runStart - curSegStart));
                            }
                            curSegStart = -1L;
                        } else if (curSegStart == -1L) {
                            curSegStart = pos;
                        }
                    }
                } else {
                    if (runByte != -1 && runLen >= minRunBytes) {
                        curSegStart = pos;
                    } else if (curSegStart == -1L) {
                        curSegStart = pos;
                    }
                    runByte = -1;
                    runLen = 0L;
                }
                pos++;
            }
        }

        public List<ByteRange> finish() {
            if (runByte != -1 && runLen >= minRunBytes) {
                return out;
            }
            if (curSegStart != -1L && pos > curSegStart) {
                out.add(new ByteRange(curSegStart, pos - curSegStart));
            }
            return out;
        }
    }

    /**
     * Clip any contiguous uniform {@code 0x00} or {@code 0xFF} run of length
     * {@code >= minRunBytes} out of {@code buf}.
     */
    public static List<ByteRange> clipRange(byte[] buf, long baseOffset, int minRunBytes) {
        if (buf == null || buf.length == 0) {
            return List.of();
        }
        StreamClipper clipper = new StreamClipper(baseOffset, minRunBytes);
        clipper.feed(buf, 0, buf.length);
        return clipper.finish();
    }

    /** Clip using {@link #DEFAULT_MIN_PADDING_RUN}. */
    public static List<ByteRange> clipRange(byte[] buf, long baseOffset) {
        return clipRange(buf, baseOffset, DEFAULT_MIN_PADDING_RUN);
    }

    /**
     * Check whether {@code buf[index]} is {@code 0x00} or {@code 0xFF} and sits inside
     * a contiguous uniform run of that byte of length {@code >= minRunBytes}.
     */
    public static boolean isInsidePaddingRun(byte[] buf, int index, int minRunBytes) {
        if (buf == null || index < 0 || index >= buf.length || minRunBytes <= 0) {
            return false;
        }
        int target = buf[index] & 0xFF;
        if (target != 0x00 && target != 0xFF) {
            return false;
        }
        int count = 1;
        for (int i = index - 1; i >= 0 && count < minRunBytes; i--) {
            if ((buf[i] & 0xFF) != target) {
                break;
            }
            count++;
        }
        for (int i = index + 1; i < buf.length && count < minRunBytes; i++) {
            if ((buf[i] & 0xFF) != target) {
                break;
            }
            count++;
        }
        return count >= minRunBytes;
    }

    /**
     * Clip a Ghidra {@link Memory} address range {@code [minAddr, minAddr + length)}
     * around any contiguous {@code >= minRunBytes} run of {@code 0x00} or {@code 0xFF}.
     *
     * <p>If the memory block is uninitialized or unreadable, returns the original
     * range unmodified so non-ROM / RAM ranges are never falsely dropped.
     */
    public static List<ByteRange> clipMemoryRange(
        Memory mem,
        Address minAddr,
        long length,
        int minRunBytes
    ) {
        if (minAddr == null || length <= 0L) {
            return List.of();
        }
        long baseOffset = minAddr.getOffset();
        if (mem == null || minRunBytes <= 0) {
            return List.of(new ByteRange(baseOffset, length));
        }
        MemoryBlock blk = mem.getBlock(minAddr);
        if (blk == null || !blk.isInitialized()) {
            return List.of(new ByteRange(baseOffset, length));
        }

        StreamClipper clipper = new StreamClipper(baseOffset, minRunBytes);
        byte[] chunk = new byte[(int) Math.min(length, CHUNK_SIZE)];
        long remaining = length;
        long curOff = 0L;
        try {
            while (remaining > 0L) {
                int toRead = (int) Math.min(remaining, chunk.length);
                int got = mem.getBytes(minAddr.add(curOff), chunk, 0, toRead);
                if (got <= 0) {
                    return List.of(new ByteRange(baseOffset, length));
                }
                clipper.feed(chunk, 0, got);
                curOff += got;
                remaining -= got;
            }
        } catch (Exception e) {
            return List.of(new ByteRange(baseOffset, length));
        }
        return clipper.finish();
    }

    /**
     * Check whether {@code addr} in initialized Ghidra {@link Memory} sits inside a
     * contiguous uniform {@code 0x00} or {@code 0xFF} run of length {@code >= minRunBytes}.
     */
    public static boolean isMemoryAddressInPaddingRun(Memory mem, Address addr, int minRunBytes) {
        if (mem == null || addr == null || minRunBytes <= 0) {
            return false;
        }
        MemoryBlock blk = mem.getBlock(addr);
        if (blk == null || !blk.isInitialized()) {
            return false;
        }
        try {
            int b = mem.getByte(addr) & 0xFF;
            if (b != 0x00 && b != 0xFF) {
                return false;
            }
            if (minRunBytes == 1) {
                return true;
            }
            long addrOff = addr.getOffset();
            long blkStart = blk.getStart().getOffset();
            long blkEnd = blk.getEnd().getOffset();
            long winStart = Math.max(blkStart, addrOff - (minRunBytes - 1L));
            long winEnd = Math.min(blkEnd, addrOff + (minRunBytes - 1L));
            int winLen = (int) (winEnd - winStart + 1L);
            if (winLen < minRunBytes) {
                return false;
            }
            byte[] buf = new byte[winLen];
            Address startAddr = addr.getNewAddress(winStart);
            if (mem.getBytes(startAddr, buf) != winLen) {
                return false;
            }
            int idx = (int) (addrOff - winStart);
            return isInsidePaddingRun(buf, idx, minRunBytes);
        } catch (Exception e) {
            return false;
        }
    }
}
