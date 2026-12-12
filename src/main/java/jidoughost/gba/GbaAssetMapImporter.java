// SPDX-License-Identifier: MIT OR Apache-2.0
package jidoughost.gba;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.zip.GZIPInputStream;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.task.TaskMonitor;

/**
 * Importer for {@code gbakit} declarative ROM asset maps ({@code formatkit.asset-map.v1},
 * {@code .asset-map.json} and {@code .asset-map.json.gz}).
 *
 * <p>Maps each ROM offset ({@code 0x00000000..}) to GBA Wait State 0 ROM space
 * ({@code 0x08000000 + offset}), annotates entries with bookmarks, plate comments, and
 * {@code asset_<format>_<offset>} symbols, and marks non-code asset ranges as typed byte
 * arrays (optionally clearing bogus speculative disassembly in non-entry regions) so
 * Ghidra does not mis-disassemble compressed graphics, palettes, or audio banks as code.
 */
public final class GbaAssetMapImporter {

    public static final String BOOKMARK_CATEGORY = "gbakit Asset Map";
    public static final String NON_CODE_BOOKMARK_CATEGORY = "gbakit Non-Code Asset";
    public static final String ASSET_NAMESPACE = "gbakit_Assets";

    /** Maximum single byte-array chunk defined per {@code createData} call (1 MiB). */
    private static final int MAX_DATA_CHUNK_BYTES = 1024 * 1024;

    private GbaAssetMapImporter() {
    }

    /** Single parsed asset entry from a {@code gbakit} asset map. */
    public record AssetEntry(
        String id,
        long offset,
        long length,
        String format,
        String status,
        String mappingKind,
        String opaqueClass,
        boolean verified
    ) {
        /** Mapped GBA Wait State 0 ROM address ({@code 0x08000000 + offset}). */
        public long romAddress() {
            return GbaHardware.ROM_BASE + offset;
        }

        /** True if this format may legitimately contain executable ARM/Thumb code. */
        public boolean isCodeBearing() {
            if (format == null) {
                return false;
            }
            String lower = format.toLowerCase(Locale.ROOT);
            return lower.equals("rom.multicart.subrom")
                || lower.equals("rom.multiboot")
                || lower.equals("rom.header")
                || lower.startsWith("code.");
        }

        /** True if this entry is a ROM pointer table ({@code rom.pointer-table}). */
        public boolean isPointerTable() {
            return format != null && format.equalsIgnoreCase("rom.pointer-table");
        }

        /** True if this entry represents a classified non-code asset safe to mark as data. */
        public boolean isNonCodeAsset() {
            if (isCodeBearing()) {
                return false;
            }
            return status == null || !status.equalsIgnoreCase("unknown");
        }

        /** Canonical sanitized symbol name {@code asset_<format>_<offsetHex>}. */
        public String symbolName() {
            return String.format("asset_%s_%08x", sanitizeIdentifier(format), offset);
        }
    }

    /** Parsed {@code gbakit} asset-map document. */
    public record ParsedAssetMap(String schema, String kit, List<AssetEntry> entries) {
    }

    /** Summary statistics returned by {@link #applyAssetMap}. */
    public record ImportStats(
        int totalEntries,
        int imported,
        int skippedOutOfBounds,
        int skippedUnknownOrCode,
        int bogusCodeCleared,
        int dataDefined,
        int bookmarksCreated,
        int symbolsCreated
    ) {
        public String formatSummary() {
            return String.format(
                "total=%d imported=%d skipped_oob=%d skipped_code_or_unknown=%d "
                    + "bogus_code_cleared=%d data_defined=%d bookmarks=%d symbols=%d",
                totalEntries, imported, skippedOutOfBounds, skippedUnknownOrCode,
                bogusCodeCleared, dataDefined, bookmarksCreated, symbolsCreated
            );
        }
    }

    /** Parse a {@code .asset-map.json} or gzipped {@code .asset-map.json.gz} file. */
    public static ParsedAssetMap parse(File file) throws IOException {
        if (file == null || !file.isFile()) {
            throw new IOException("Asset map file not found: " + file);
        }
        boolean isGz = file.getName().toLowerCase(Locale.ROOT).endsWith(".gz");
        try (InputStream raw = new BufferedInputStream(new FileInputStream(file), 65536);
             InputStream in = isGz ? new GZIPInputStream(raw, 65536) : raw) {
            return parse(in);
        }
    }

    /** Parse a JSON asset-map document from an {@link InputStream} (UTF-8). */
    public static ParsedAssetMap parse(InputStream in) throws IOException {
        try (InputStreamReader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            JsonElement root = JsonParser.parseReader(reader);
            return parseElement(root);
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Failed to parse gbakit asset-map JSON: " + e.getMessage(), e);
        }
    }

    /** Pure JSON string parser for unit testing and direct programmatic use. */
    public static ParsedAssetMap parseJson(String json) throws IOException {
        if (json == null || json.isBlank()) {
            throw new IOException("Empty asset-map JSON");
        }
        try {
            JsonElement root = JsonParser.parseString(json);
            return parseElement(root);
        } catch (Exception e) {
            throw new IOException("Failed to parse gbakit asset-map JSON: " + e.getMessage(), e);
        }
    }

    private static ParsedAssetMap parseElement(JsonElement root) throws IOException {
        String schema = "";
        String kit = "";
        JsonArray entriesArr;

        if (root != null && root.isJsonObject()) {
            JsonObject obj = root.getAsJsonObject();
            schema = getString(obj, "schema", "");
            kit = getString(obj, "kit", "");
            JsonElement entriesEl = obj.get("entries");
            if (entriesEl == null || !entriesEl.isJsonArray()) {
                throw new IOException("Asset-map JSON object is missing an 'entries' array");
            }
            entriesArr = entriesEl.getAsJsonArray();
        } else if (root != null && root.isJsonArray()) {
            entriesArr = root.getAsJsonArray();
        } else {
            throw new IOException("Asset-map JSON root must be an object or array");
        }

        List<AssetEntry> entries = new ArrayList<>(entriesArr.size());
        for (JsonElement el : entriesArr) {
            if (!el.isJsonObject()) {
                continue;
            }
            JsonObject e = el.getAsJsonObject();
            long offset = getLong(e, "offset", -1L);
            long length = getLong(e, "size", -1L);
            if (length <= 0L) {
                length = getLong(e, "length", -1L);
            }
            if (offset < 0L || length <= 0L) {
                continue;
            }

            String status = getString(e, "status", "identified");
            String mappingKind = null;
            String innerFormat = null;
            String opaqueClass = null;
            JsonElement mappingEl = e.get("mapping");
            if (mappingEl != null && mappingEl.isJsonObject()) {
                JsonObject mObj = mappingEl.getAsJsonObject();
                mappingKind = getString(mObj, "kind", null);
                innerFormat = getString(mObj, "inner_format", null);
                opaqueClass = getString(mObj, "opaque_class", null);
            }

            String format = getString(e, "format_id", null);
            if (format == null || format.isBlank()) {
                format = getString(e, "format", null);
            }
            if (format == null || format.isBlank()) {
                format = (innerFormat != null && !innerFormat.isBlank()) ? innerFormat : mappingKind;
            }
            if (format == null || format.isBlank()) {
                format = "data";
            }

            String id = getString(e, "id", null);
            if (id == null || id.isBlank()) {
                id = getString(e, "name", null);
            }
            if (id == null || id.isBlank()) {
                id = String.format("%s_%08x", sanitizeIdentifier(format), offset);
            }

            boolean verified = getBoolean(e, "verified", false);
            entries.add(new AssetEntry(id, offset, length, format, status, mappingKind, opaqueClass, verified));
        }
        return new ParsedAssetMap(schema, kit, Collections.unmodifiableList(entries));
    }

    /** Load and apply a {@code gbakit} asset-map file to a Ghidra {@link Program}. */
    public static ImportStats importAssetMap(
        Program program,
        File file,
        boolean clearBogusCode,
        TaskMonitor monitor
    ) throws IOException {
        ParsedAssetMap map = parse(file);
        return applyAssetMap(program, map, clearBogusCode, monitor);
    }

    /** Apply a parsed {@code gbakit} asset map to a Ghidra {@link Program}. */
    public static ImportStats applyAssetMap(
        Program program,
        ParsedAssetMap map,
        boolean clearBogusCode,
        TaskMonitor monitor
    ) {
        Memory mem = program.getMemory();
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        Address romBaseAddr = space.getAddress(GbaHardware.ROM_BASE);
        MemoryBlock romBlock = mem.getBlock(romBaseAddr);
        if (romBlock == null || !romBlock.isInitialized()) {
            return new ImportStats(map.entries().size(), 0, map.entries().size(), 0, 0, 0, 0, 0);
        }

        Listing listing = program.getListing();
        BookmarkManager bookmarks = program.getBookmarkManager();
        SymbolTable symTable = program.getSymbolTable();
        FunctionManager funcMgr = program.getFunctionManager();
        Namespace assetNs = getOrCreateNamespace(symTable, program);

        long romEndOff = romBlock.getEnd().getOffset();
        int imported = 0;
        int skippedOob = 0;
        int skippedCodeOrUnknown = 0;
        int bogusCodeCleared = 0;
        int dataDefined = 0;
        int bookmarksCreated = 0;
        int symbolsCreated = 0;

        for (AssetEntry entry : map.entries()) {
            if (monitor != null && monitor.isCancelled()) {
                break;
            }
            if (!entry.isNonCodeAsset()) {
                skippedCodeOrUnknown++;
                continue;
            }
            long startOff = entry.romAddress();
            long endOff = startOff + entry.length() - 1L;
            if (startOff < GbaHardware.ROM_BASE || endOff > romEndOff || endOff < startOff) {
                skippedOob++;
                continue;
            }
            // Never touch the primary ARM entry branch at 0x08000000..0x08000003
            if (startOff < GbaHardware.ROM_BASE + GbaHardware.LOGO_OFFSET) {
                skippedCodeOrUnknown++;
                continue;
            }

            Address startAddr = space.getAddress(startOff);
            Address endAddr = space.getAddress(endOff);

            // 1) Bookmark (using NON_CODE_BOOKMARK_CATEGORY for non-pointer-table assets so
            //    subsequent analyzers can reconstruct annotated non-code asset ranges quickly)
            String bmCategory = entry.isPointerTable() ? BOOKMARK_CATEGORY : NON_CODE_BOOKMARK_CATEGORY;
            String bmComment = String.format(
                "id=%s format=%s size=0x%x status=%s",
                entry.id(), entry.format(), entry.length(), entry.status()
            );
            bookmarks.setBookmark(startAddr, BookmarkType.ANALYSIS, bmCategory, bmComment);
            bookmarksCreated++;

            // 2) Plate comment
            String plateLine = String.format(
                "gbakit Asset: %s | format=%s | offset=0x%08X | size=%d (0x%X) | status=%s%s",
                entry.id(),
                entry.format(),
                entry.offset(),
                entry.length(),
                entry.length(),
                entry.status(),
                entry.verified() ? " [verified]" : ""
            );
            String existingPlate = listing.getComment(CommentType.PLATE, startAddr);
            if (existingPlate == null || existingPlate.isBlank()) {
                listing.setComment(startAddr, CommentType.PLATE, plateLine);
            } else if (!existingPlate.contains(entry.id())) {
                listing.setComment(startAddr, CommentType.PLATE, existingPlate + "\n" + plateLine);
            }

            // 3) Symbol: asset_<format>_<offset>
            String symName = entry.symbolName();
            try {
                Symbol primary = symTable.getPrimarySymbol(startAddr);
                boolean hasCustomPrimary = (primary != null && primary.getSource() != SourceType.DEFAULT);
                if (!hasCustomPrimary) {
                    symTable.createLabel(startAddr, symName, SourceType.IMPORTED);
                    symbolsCreated++;
                } else if (assetNs != null && symTable.getSymbol(symName, startAddr, assetNs) == null) {
                    symTable.createLabel(startAddr, symName, assetNs, SourceType.IMPORTED);
                    symbolsCreated++;
                }
            } catch (Exception ignored) {
            }

            // 4) Mark non-code, non-pointer-table asset range as typed byte-array data
            //    (clearing bogus speculative non-entry disassembly if safe)
            if (!entry.isPointerTable()) {
                AddressSet range = new AddressSet(startAddr, endAddr);
                if (isSafeToMarkAsData(range, funcMgr, symTable)) {
                    boolean hadInsn = listing.getInstructions(range, true).hasNext();
                    if (hadInsn && clearBogusCode) {
                        listing.clearCodeUnits(startAddr, endAddr, false);
                        bogusCodeCleared++;
                    }
                    if (!hadInsn || clearBogusCode) {
                        if (defineByteArrayChunks(listing, space, startOff, entry.length())) {
                            dataDefined++;
                        }
                    }
                }
            }

            imported++;
        }

        return new ImportStats(
            map.entries().size(),
            imported,
            skippedOob,
            skippedCodeOrUnknown,
            bogusCodeCleared,
            dataDefined,
            bookmarksCreated,
            symbolsCreated
        );
    }

    /**
     * Reconstruct the {@link AddressSet} of all annotated non-code asset ranges imported
     * into {@code program} (used by downstream analyzers to skip mapped graphics/audio).
     */
    public static AddressSet collectNonCodeAssetRanges(Program program) {
        AddressSet ranges = new AddressSet();
        if (program == null) {
            return ranges;
        }
        BookmarkManager bookmarks = program.getBookmarkManager();
        Memory mem = program.getMemory();
        AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
        MemoryBlock romBlock = mem.getBlock(space.getAddress(GbaHardware.ROM_BASE));
        if (romBlock == null) {
            return ranges;
        }
        long romEndOff = romBlock.getEnd().getOffset();

        Iterator<Bookmark> it = bookmarks.getBookmarksIterator(BookmarkType.ANALYSIS);
        while (it.hasNext()) {
            Bookmark bm = it.next();
            if (!NON_CODE_BOOKMARK_CATEGORY.equals(bm.getCategory())) {
                continue;
            }
            long size = parseBookmarkSize(bm.getComment());
            if (size <= 0L) {
                continue;
            }
            Address start = bm.getAddress();
            long endOff = Math.min(romEndOff, start.getOffset() + size - 1L);
            if (endOff >= start.getOffset()) {
                ranges.addRange(start, space.getAddress(endOff));
            }
        }
        return ranges;
    }

    /** Pure helper to parse {@code size=0x...} from a {@link #NON_CODE_BOOKMARK_CATEGORY} bookmark comment. */
    public static long parseBookmarkSize(String comment) {
        if (comment == null) {
            return -1L;
        }
        int idx = comment.indexOf("size=0x");
        if (idx < 0) {
            return -1L;
        }
        int start = idx + "size=0x".length();
        int end = start;
        while (end < comment.length()) {
            char c = comment.charAt(end);
            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
                end++;
            } else {
                break;
            }
        }
        if (end == start) {
            return -1L;
        }
        try {
            return Long.parseLong(comment.substring(start, end), 16);
        } catch (NumberFormatException e) {
            return -1L;
        }
    }

    /** Sanitize a {@code gbakit} format ID into a valid Ghidra symbol token. */
    public static String sanitizeIdentifier(String raw) {
        if (raw == null || raw.isBlank()) {
            return "data";
        }
        StringBuilder sb = new StringBuilder(raw.length());
        boolean lastUnderscore = false;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
                sb.append(Character.toLowerCase(c));
                lastUnderscore = false;
            } else if (!lastUnderscore && sb.length() > 0) {
                sb.append('_');
                lastUnderscore = true;
            }
        }
        int len = sb.length();
        while (len > 0 && sb.charAt(len - 1) == '_') {
            len--;
        }
        return len == 0 ? "data" : sb.substring(0, len);
    }

    private static boolean isSafeToMarkAsData(
        AddressSet range,
        FunctionManager funcMgr,
        SymbolTable symTable
    ) {
        // Never overwrite an external entry point or a user/imported function
        FunctionIterator fit = funcMgr.getFunctions(range, true);
        while (fit.hasNext()) {
            Function fn = fit.next();
            SourceType src = fn.getSymbol().getSource();
            if (src == SourceType.USER_DEFINED || src == SourceType.IMPORTED) {
                return false;
            }
            if (symTable.isExternalEntryPoint(fn.getEntryPoint())) {
                return false;
            }
        }
        if (symTable.isExternalEntryPoint(range.getMinAddress())) {
            return false;
        }
        return true;
    }

    private static boolean defineByteArrayChunks(
        Listing listing,
        AddressSpace space,
        long startOff,
        long totalLen
    ) {
        long remaining = totalLen;
        long cur = startOff;
        boolean any = false;
        while (remaining > 0L) {
            int chunk = (int) Math.min(remaining, MAX_DATA_CHUNK_BYTES);
            Address addr = space.getAddress(cur);
            Address end = space.getAddress(cur + chunk - 1L);
            try {
                listing.clearCodeUnits(addr, end, false);
                DataType dt = (chunk == 1)
                    ? ByteDataType.dataType
                    : new ArrayDataType(ByteDataType.dataType, chunk, 1);
                listing.createData(addr, dt);
                any = true;
            } catch (Exception ignored) {
            }
            cur += chunk;
            remaining -= chunk;
        }
        return any;
    }

    private static Namespace getOrCreateNamespace(SymbolTable symTable, Program program) {
        Namespace global = program.getGlobalNamespace();
        Namespace ns = symTable.getNamespace(ASSET_NAMESPACE, global);
        if (ns != null) {
            return ns;
        }
        try {
            return symTable.createNameSpace(global, ASSET_NAMESPACE, SourceType.IMPORTED);
        } catch (Exception e) {
            return global;
        }
    }

    private static String getString(JsonObject obj, String key, String def) {
        JsonElement el = obj.get(key);
        if (el == null || el.isJsonNull() || !el.isJsonPrimitive()) {
            return def;
        }
        return el.getAsString();
    }

    private static boolean getBoolean(JsonObject obj, String key, boolean def) {
        JsonElement el = obj.get(key);
        if (el == null || el.isJsonNull() || !el.isJsonPrimitive()) {
            return def;
        }
        JsonPrimitive p = el.getAsJsonPrimitive();
        if (p.isBoolean()) {
            return p.getAsBoolean();
        }
        return def;
    }

    private static long getLong(JsonObject obj, String key, long def) {
        JsonElement el = obj.get(key);
        if (el == null || el.isJsonNull() || !el.isJsonPrimitive()) {
            return def;
        }
        JsonPrimitive p = el.getAsJsonPrimitive();
        if (p.isNumber()) {
            return p.getAsLong();
        }
        if (p.isString()) {
            String s = p.getAsString().trim();
            try {
                if (s.startsWith("0x") || s.startsWith("0X")) {
                    return Long.parseLong(s.substring(2), 16);
                }
                return Long.parseLong(s);
            } catch (NumberFormatException ignored) {
            }
        }
        return def;
    }
}
