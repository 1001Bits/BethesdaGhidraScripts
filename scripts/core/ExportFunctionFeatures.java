// Fast in-JVM feature exporter for port_names_fuzzy.py (bgs-function-features v1).
// Eliminates Python/JPype per-instruction and per-reference overhead (~50x speedup).
//@category BethesdaGhidraScripts

import java.io.BufferedOutputStream;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.zip.GZIPOutputStream;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;

public class ExportFunctionFeatures extends GhidraScript {

    private static final String FORMAT = "bgs-function-features v1";
    private static final long MIN_CONST = 0x1000L;
    private static final int MIN_RAW_STRING = 4;
    private static final int MAX_STRING = 512;
    private static final String FID_PLATE_PREFIX = "Library Function - ";

    private Address imageBaseAddr;
    private long imageBase;
    private long imageSize;
    private FunctionManager fm;
    private ReferenceManager rm;
    private Listing listing;
    private Memory memory;
    private BookmarkManager bookmarks;

    // Caches keyed by target address offset
    private Map<Long, Object[]> codeCache;
    private Map<Long, Object[]> dataCache;
    private static final Object[] NONE_SENTINEL = new Object[0];

    private static String importName(String label) {
        if (label == null) return "";
        return label.startsWith("__imp_") ? label.substring(6) : label;
    }

    private static String sourceName(SourceType st) {
        if (st == null) return "DEFAULT";
        return st.toString();
    }

    private static boolean isPrintableAscii(int b) {
        return (b >= 32 && b < 127) || b == 9 || b == 10 || b == 13;
    }

    private byte[] readBytesAtRva(long rva, int size) {
        if (rva < 0 || size <= 0 || rva >= imageSize) return null;
        int actual = (int) Math.min(size, imageSize - rva);
        if (actual < size) return null;
        byte[] buf = new byte[size];
        try {
            int got = memory.getBytes(imageBaseAddr.add(rva), buf, 0, size);
            return got == size ? buf : null;
        } catch (Exception e) {
            return null;
        }
    }

    private byte[] readCStringBytes(long rva, int limit) {
        if (rva < 0 || rva >= imageSize) return null;
        byte[] out = new byte[limit];
        int total = 0;
        byte[] chunk = new byte[64];
        while (total < limit) {
            long cur = rva + total;
            if (cur >= imageSize) return null;
            int want = (int) Math.min(chunk.length, Math.min(limit - total, imageSize - cur));
            int got;
            try {
                got = memory.getBytes(imageBaseAddr.add(cur), chunk, 0, want);
            } catch (Exception e) {
                return null;
            }
            if (got <= 0) return null;
            for (int i = 0; i < got; i++) {
                if (chunk[i] == 0) {
                    return Arrays.copyOf(out, total + i);
                }
                out[total + i] = chunk[i];
            }
            total += got;
        }
        return null;
    }

    private String readRawString(long rva) {
        byte[] raw = readCStringBytes(rva, MAX_STRING + 1);
        if (raw == null) return null;
        if (raw.length >= MIN_RAW_STRING) {
            if (raw.length > MAX_STRING) return null;
            for (byte b : raw) {
                if (!isPrintableAscii(b & 0xFF)) return null;
            }
            return new String(raw, StandardCharsets.US_ASCII);
        }
        if (raw.length != 1 || !isPrintableAscii(raw[0] & 0xFF)) return null;
        StringBuilder sb = new StringBuilder();
        byte[] pair = new byte[2];
        for (int idx = 0; idx <= MAX_STRING; idx++) {
            long pos = rva + 2L * idx;
            if (pos + 2 > imageSize) return null;
            try {
                if (memory.getBytes(imageBaseAddr.add(pos), pair, 0, 2) != 2) return null;
            } catch (Exception e) {
                return null;
            }
            if (pair[1] != 0) return null;
            int lo = pair[0] & 0xFF;
            if (lo == 0) {
                return sb.length() >= MIN_RAW_STRING ? sb.toString() : null;
            }
            if (!isPrintableAscii(lo)) return null;
            sb.append((char) lo);
        }
        return null;
    }

    private String readVtableCol(long vtableRva) {
        byte[] ptrRaw = readBytesAtRva(vtableRva - 8, 8);
        if (ptrRaw == null) return null;
        long colVa = ByteBuffer.wrap(ptrRaw).order(ByteOrder.LITTLE_ENDIAN).getLong();
        long locatorRva = colVa - imageBase;
        if (locatorRva <= 0 || locatorRva + 24 > imageSize) return null;
        byte[] colRaw = readBytesAtRva(locatorRva, 24);
        if (colRaw == null) return null;
        ByteBuffer bb = ByteBuffer.wrap(colRaw).order(ByteOrder.LITTLE_ENDIAN);
        int signature = bb.getInt();
        bb.getInt(); // subobject
        bb.getInt(); // cd_offset
        long typeRva = bb.getInt() & 0xFFFFFFFFL;
        long classRva = bb.getInt() & 0xFFFFFFFFL;
        long selfRva = bb.getInt() & 0xFFFFFFFFL;
        if (signature != 1) return null;
        if (selfRva != locatorRva) return null;
        if (typeRva <= 0 || typeRva >= imageSize || classRva <= 0 || classRva >= imageSize) return null;
        byte[] name = readCStringBytes(typeRva + 16, 4096);
        if (name == null || name.length < 3 || name[0] != '.' || name[1] != '?' || name[2] != 'A') {
            return null;
        }
        return new String(name, StandardCharsets.ISO_8859_1);
    }

    private String readTypeDescriptor(long rva) {
        byte[] raw = readBytesAtRva(rva, 16);
        if (raw == null) return null;
        ByteBuffer bb = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
        long vfptr = bb.getLong();
        long spare = bb.getLong();
        if (spare != 0) return null;
        // Unsigned comparison for image range
        long rel = vfptr - imageBase;
        if (rel < 0 || rel >= imageSize) return null;
        byte[] name = readCStringBytes(rva + 16, 1024);
        if (name == null || name.length < 3 || name[0] != '.' || name[1] != '?' || name[2] != 'A') {
            return null;
        }
        return new String(name, StandardCharsets.ISO_8859_1);
    }

    private Object[] codeTarget(Address to) {
        long off = to.getOffset();
        Object[] cached = codeCache.get(off);
        if (cached != null) return cached == NONE_SENTINEL ? null : cached;
        Function f = fm.getFunctionAt(to);
        Object[] res = NONE_SENTINEL;
        if (f != null) {
            if (f.isThunk()) {
                Function thunked = f.getThunkedFunction(true);
                if (thunked != null) f = thunked;
            }
            if (f.isExternal()) {
                res = new Object[] { "imports", importName(f.getName()) };
            } else {
                res = new Object[] { "calls", Long.valueOf(f.getEntryPoint().getOffset() - imageBase) };
            }
        }
        codeCache.put(off, res);
        return res == NONE_SENTINEL ? null : res;
    }

    private Object[] dataTarget(Address to) {
        long off = to.getOffset();
        Object[] cached = dataCache.get(off);
        if (cached != null) return cached == NONE_SENTINEL ? null : cached;
        Object[] res = classifyData(to, off - imageBase);
        dataCache.put(off, res == null ? NONE_SENTINEL : res);
        return res;
    }

    private Object[] classifyData(Address to, long rva) {
        for (Reference slot : rm.getReferencesFrom(to)) {
            if (slot.isExternalReference()) {
                ExternalLocation ext = rm.getReferencedVariable(slot) == null
                        ? ((ghidra.program.model.symbol.ExternalReference) slot).getExternalLocation()
                        : null;
                if (ext != null) {
                    return new Object[] { "imports", importName(ext.getLabel()) };
                }
            }
        }
        MemoryBlock block = memory.getBlock(to);
        if (block == null || !block.isInitialized()) return null;
        if (block.isExecute()) {
            Object[] code = codeTarget(to);
            if (code != null && "calls".equals(code[0])) {
                return new Object[] { "fnrefs", code[1] };
            }
            return code;
        }
        Data data = listing.getDataAt(to);
        if (data != null && data.hasStringValue()) {
            Object val = data.getValue();
            if (val != null) {
                String text = val.toString();
                if (!text.isEmpty()) return new Object[] { "strings", text };
            }
            return null;
        }
        String vt = readVtableCol(rva);
        if (vt != null) return new Object[] { "vtables", vt };
        String td = readTypeDescriptor(rva);
        if (td != null) return new Object[] { "types", td };
        if ((data == null || !data.isDefined()) && !block.isWrite()) {
            String text = readRawString(rva);
            if (text != null) return new Object[] { "strings", text };
        }
        return null;
    }

    private Object[] classifyRef(Reference ref, AddressSetView body) {
        if (ref.isExternalReference()) {
            ExternalLocation ext = ((ghidra.program.model.symbol.ExternalReference) ref).getExternalLocation();
            if (ext != null) {
                return new Object[] { "imports", importName(ext.getLabel()) };
            }
            return null;
        }
        Address to = ref.getToAddress();
        if (to == null || !to.isMemoryAddress() || body.contains(to)) return null;
        RefType kind = ref.getReferenceType();
        if (kind.isCall() || kind.isJump()) {
            Object[] code = codeTarget(to);
            if (code != null) return code;
            return kind.isCall() ? dataTarget(to) : null;
        }
        if (kind.isFlow()) return null;
        return dataTarget(to);
    }

    private boolean isFidGuess(Function func, String name, String source) {
        if (!"ANALYSIS".equals(source)) return false;
        if (name.startsWith("FID_conflict:")) return true;
        Address entry = func.getEntryPoint();
        Bookmark[] bms = bookmarks.getBookmarks(entry);
        if (bms != null) {
            for (Bookmark bm : bms) {
                String cat = bm.getCategory();
                if ("Function ID Analyzer".equals(cat) || "Function ID Conflict".equals(cat)) {
                    return true;
                }
            }
        }
        String plate = func.getComment();
        return plate != null && plate.contains(FID_PLATE_PREFIX);
    }

    private static void appendJsonString(StringBuilder sb, String s) {
        sb.append('"');
        if (s != null) {
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"': sb.append("\\\""); break;
                    case '\\': sb.append("\\\\"); break;
                    case '\b': sb.append("\\b"); break;
                    case '\f': sb.append("\\f"); break;
                    case '\n': sb.append("\\n"); break;
                    case '\r': sb.append("\\r"); break;
                    case '\t': sb.append("\\t"); break;
                    default:
                        if (c < 0x20 || c >= 0x7F) {
                            sb.append(String.format("\\u%04x", (int) c));
                        } else {
                            sb.append(c);
                        }
                }
            }
        }
        sb.append('"');
    }

    private static void appendLongArray(StringBuilder sb, Iterable<Long> vals) {
        sb.append('[');
        boolean first = true;
        for (Long v : vals) {
            if (!first) sb.append(',');
            first = false;
            sb.append(Long.toUnsignedString(v));
        }
        sb.append(']');
    }

    private static void appendStringArray(StringBuilder sb, Iterable<String> vals) {
        sb.append('[');
        boolean first = true;
        for (String v : vals) {
            if (!first) sb.append(',');
            first = false;
            appendJsonString(sb, v);
        }
        sb.append(']');
    }

    private static String param(String prop, String env) {
        String v = System.getProperty(prop);
        if (v != null && !v.isEmpty()) return v;
        return System.getenv(env);
    }

    @Override
    public void run() throws Exception {
        String outPath = param("bgs.features.out", "BGS_FEATURES_OUT");
        String sha = param("bgs.features.sha256", "BGS_FEATURES_SHA256");
        String progPath = param("bgs.features.program", "BGS_FEATURES_PROGRAM");
        String executable = param("bgs.features.executable", "BGS_FEATURES_EXECUTABLE");
        String limitStr = param("bgs.features.limit", "BGS_FEATURES_LIMIT");
        int limit = (limitStr != null && !limitStr.isEmpty()) ? Integer.parseInt(limitStr) : 0;

        if (outPath == null || outPath.isEmpty()) {
            throw new IllegalArgumentException("BGS_FEATURES_OUT is required");
        }
        if (sha == null || sha.isEmpty()) {
            sha = currentProgram.getExecutableSHA256();
            if (sha != null) sha = sha.toLowerCase();
        }
        if (progPath == null) progPath = currentProgram.getDomainFile().getPathname();
        if (executable == null) executable = currentProgram.getExecutablePath();

        this.imageBaseAddr = currentProgram.getImageBase();
        this.imageBase = imageBaseAddr.getOffset();
        this.memory = currentProgram.getMemory();
        AddressSetView loaded = memory.getLoadedAndInitializedAddressSet();
        this.imageSize = loaded.getMaxAddress().getOffset() - imageBase + 1L;
        this.fm = currentProgram.getFunctionManager();
        this.rm = currentProgram.getReferenceManager();
        this.listing = currentProgram.getListing();
        this.bookmarks = currentProgram.getBookmarkManager();
        this.codeCache = new HashMap<>(262144);
        this.dataCache = new HashMap<>(262144);

        long t0 = System.currentTimeMillis();
        long top = imageBase + imageSize;

        // First collect records sorted by rva (getFunctions(true) is already entry-address sorted)
        List<String> lines = new ArrayList<>(Math.max(1024, fm.getFunctionCount()));
        FunctionIterator fit = fm.getFunctions(true);
        int count = 0;

        while (fit.hasNext()) {
            Function func = fit.next();
            if (func.isExternal()) continue;

            Address entry = func.getEntryPoint();
            AddressSetView body = func.getBody();
            String name = func.getName(true);
            String source = sourceName(func.getSymbol().getSource());
            int thunk = func.isThunk() ? 1 : 0;
            int fid = isFidGuess(func, name, source) ? 1 : 0;
            long size = body.getNumAddresses();
            long rva = entry.getOffset() - imageBase;

            LinkedHashSet<Long> calls = new LinkedHashSet<>();
            LinkedHashSet<Long> fnrefs = new LinkedHashSet<>();
            LinkedHashSet<String> strings = new LinkedHashSet<>();
            TreeSet<String> vtables = new TreeSet<>();
            TreeSet<String> types = new TreeSet<>();
            TreeSet<String> imports = new TreeSet<>();

            AddressIterator srcIt = rm.getReferenceSourceIterator(body, true);
            while (srcIt.hasNext()) {
                Address site = srcIt.next();
                for (Reference ref : rm.getReferencesFrom(site)) {
                    Object[] hit = classifyRef(ref, body);
                    if (hit == null) continue;
                    String field = (String) hit[0];
                    switch (field) {
                        case "calls": calls.add((Long) hit[1]); break;
                        case "fnrefs": fnrefs.add((Long) hit[1]); break;
                        case "strings": strings.add((String) hit[1]); break;
                        case "vtables": vtables.add((String) hit[1]); break;
                        case "types": types.add((String) hit[1]); break;
                        case "imports": imports.add((String) hit[1]); break;
                    }
                }
            }

            int insns = 0;
            List<Long> constsList = new ArrayList<>();
            Set<Long> constsSet = new HashSet<>();
            InstructionIterator iit = listing.getInstructions(body, true);
            while (iit.hasNext()) {
                Instruction insn = iit.next();
                insns++;
                int nOps = insn.getNumOperands();
                for (int idx = 0; idx < nOps; idx++) {
                    Scalar sc = insn.getScalar(idx);
                    if (sc == null) continue;
                    long signed = sc.getSignedValue();
                    long val;
                    if (signed >= -(1L << 31) && signed < (1L << 32)) {
                        val = signed & 0xFFFFFFFFL;
                    } else {
                        val = signed;
                    }
                    // Compare unsigned: val >= MIN_CONST and not (imageBase <= val < top)
                    if (Long.compareUnsigned(val, MIN_CONST) >= 0) {
                        boolean inImage = Long.compareUnsigned(val, imageBase) >= 0
                                && Long.compareUnsigned(val, top) < 0;
                        if (!inImage && constsSet.add(val)) {
                            constsList.add(val);
                        }
                    }
                }
            }
            constsList.sort(Long::compareUnsigned);

            StringBuilder sb = new StringBuilder(256);
            sb.append("{\"rva\":").append(rva);
            sb.append(",\"name\":"); appendJsonString(sb, name);
            sb.append(",\"source\":"); appendJsonString(sb, source);
            sb.append(",\"thunk\":").append(thunk);
            sb.append(",\"fid\":").append(fid);
            sb.append(",\"size\":").append(size);
            sb.append(",\"insns\":").append(insns);
            sb.append(",\"calls\":"); appendLongArray(sb, calls);
            sb.append(",\"fnrefs\":"); appendLongArray(sb, fnrefs);
            sb.append(",\"strings\":"); appendStringArray(sb, strings);
            sb.append(",\"vtables\":"); appendStringArray(sb, vtables);
            sb.append(",\"types\":"); appendStringArray(sb, types);
            sb.append(",\"imports\":"); appendStringArray(sb, imports);
            sb.append(",\"consts\":"); appendLongArray(sb, constsList);
            sb.append('}');
            lines.add(sb.toString());

            count++;
            if (count % 50000 == 0) {
                println(String.format("  [java] %d functions (%.1fs)",
                        count, (System.currentTimeMillis() - t0) / 1000.0));
            }
            if (limit > 0 && count >= limit) break;
        }

        File outFile = new File(outPath).getAbsoluteFile();
        File parent = outFile.getParentFile();
        if (parent != null) parent.mkdirs();
        File tmpFile = new File(parent, outFile.getName() + ".tmp");

        StringBuilder hdr = new StringBuilder(256);
        hdr.append("{\"exe_sha256\":"); appendJsonString(hdr, sha);
        hdr.append(",\"executable\":"); appendJsonString(hdr, executable);
        hdr.append(",\"format\":"); appendJsonString(hdr, FORMAT);
        hdr.append(",\"functions\":").append(count);
        hdr.append(",\"generator\":"); appendJsonString(hdr, "export_function_features.py (java)");
        hdr.append(",\"image_base\":"); appendJsonString(hdr, String.format("0x%X", imageBase));
        hdr.append(",\"partial\":").append(limit > 0 ? "true" : "false");
        hdr.append(",\"program\":"); appendJsonString(hdr, progPath);
        hdr.append('}');

        try (BufferedWriter bw = new BufferedWriter(
                new OutputStreamWriter(
                        new GZIPOutputStream(new BufferedOutputStream(new FileOutputStream(tmpFile), 65536)),
                        StandardCharsets.UTF_8), 65536)) {
            bw.write(hdr.toString());
            bw.write('\n');
            for (String ln : lines) {
                bw.write(ln);
                bw.write('\n');
            }
        } catch (Exception e) {
            tmpFile.delete();
            throw e;
        }
        Files.move(tmpFile.toPath(), outFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
        double secs = (System.currentTimeMillis() - t0) / 1000.0;
        println(String.format("BGS-FEATURES-DONE %d %.1fs -> %s", count, secs, outFile.getAbsolutePath()));
    }
}
