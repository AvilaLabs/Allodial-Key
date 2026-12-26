package org.avilalabs.allodialkey.core;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Minimal CBOR for the device's messages, as host/authority/cbor.py: null, Boolean, Long, Double, byte[], String,
 * List, and
 * Map with texts for keys. */
public final class Cbor {
    /** Not CBOR, or none that a device sends. */
    public static final class Bad extends Exception {
        Bad(String what) { super(what); }
    }

    /** Only the beginning of an item. */
    static final class Short extends Exception { }

    private static final int LENGTH_MAX = 1 << 16;      // a device's reply is at most 3 KB

    private Cbor() { }

    public static byte[] encode(Object o) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        encode(o, out);
        return out.toByteArray();
    }

    private static void head(int major, long n, ByteArrayOutputStream out) {
        int size = n < 24 ? 0 : n < 1 << 8 ? 1 : n < 1 << 16 ? 2 : n < 1L << 32 ? 4 : 8;
        out.write(major << 5 | (size == 0 ? (int) n : size == 1 ? 24 : size == 2 ? 25 : size == 4 ? 26 : 27));
        for (int i = size - 1; i >= 0; i--) out.write((int) (n >> 8 * i));
    }

    private static void encode(Object o, ByteArrayOutputStream out) {
        if (o == null) {
            out.write(0xf6);
        } else if (o instanceof Boolean) {
            out.write((Boolean) o ? 0xf5 : 0xf4);
        } else if (o instanceof Long || o instanceof Integer) {
            long n = ((Number) o).longValue();
            head(n < 0 ? 1 : 0, n < 0 ? -1 - n : n, out);
        } else if (o instanceof byte[] || o instanceof String) {
            byte[] b = o instanceof String ? ((String) o).getBytes(StandardCharsets.UTF_8) : (byte[]) o;
            head(o instanceof String ? 3 : 2, b.length, out);
            out.write(b, 0, b.length);
        } else if (o instanceof List) {
            head(4, ((List<?>) o).size(), out);
            for (Object x : (List<?>) o) encode(x, out);
        } else if (o instanceof Map) {
            // by their encoded keys
            Map<byte[], Object> sorted = new TreeMap<>(Comparator.comparing(Bytes::hex));
            for (Map.Entry<?, ?> e : ((Map<?, ?>) o).entrySet()) sorted.put(encode((String) e.getKey()), e.getValue());
            head(5, sorted.size(), out);
            for (Map.Entry<byte[], Object> e : sorted.entrySet()) {
                out.write(e.getKey(), 0, e.getKey().length);
                encode(e.getValue(), out);
            }
        } else {
            throw new IllegalArgumentException(o.getClass().getName());
        }
    }

    public static Object decode(byte[] data) throws Bad {
        Reader r = new Reader(data);
        try {
            Object o = r.item(0);
            if (r.at != data.length) throw new Bad("trailing bytes");
            return o;
        } catch (Short e) {
            throw new Bad("truncated");
        }
    }

    static final class Reader {
        private final byte[] data;
        int at;

        Reader(byte[] data) { this.data = data; }

        private byte[] take(long n) throws Bad, Short {
            if (n < 0 || n > LENGTH_MAX) throw new Bad("too long");
            if (n > data.length - at) throw new Short();
            at += (int) n;
            return Arrays.copyOfRange(data, at - (int) n, at);
        }

        private long number(int size) throws Bad, Short {
            long n = 0;
            for (byte b : take(size)) n = n << 8 | (b & 0xff);
            return n;
        }

        Object item(int depth) throws Bad, Short {
            if (depth > 16) throw new Bad("too deep");
            int first = take(1)[0] & 0xff, major = first >> 5, more = first & 31;
            if (major == 7) {
                switch (more) {
                    case 20: return false;
                    case 21: return true;
                    case 22: case 23: return null;
                    case 26: return (double) Float.intBitsToFloat((int) number(4));
                    case 27: return Double.longBitsToDouble(number(8));
                    default: throw new Bad("unsupported simple value");
                }
            }
            if (more > 27) throw new Bad("indefinite or reserved length");
            long n = more < 24 ? more : number(1 << more - 24);
            if (n < 0) throw new Bad("integer too large");
            switch (major) {
                case 0: return n;
                case 1: return -1 - n;
                case 2: return take(n);
                case 3: return text(take(n));
                case 4: {
                    if (n > LENGTH_MAX) throw new Bad("too long");
                    List<Object> out = new ArrayList<>();
                    for (long i = 0; i < n; i++) out.add(item(depth + 1));
                    return out;
                }
                case 5: {
                    if (n > LENGTH_MAX) throw new Bad("too long");
                    Map<String, Object> out = new LinkedHashMap<>();
                    for (long i = 0; i < n; i++) {
                        Object key = item(depth + 1);
                        if (!(key instanceof String)) throw new Bad("a key that is no text");
                        out.put((String) key, item(depth + 1));
                    }
                    return out;
                }
                default: return item(depth + 1);        // a tag says nothing here
            }
        }

        private static String text(byte[] b) throws Bad {
            try {
                return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(b)).toString();
            } catch (CharacterCodingException e) {
                throw new Bad("not UTF-8");
            }
        }
    }
}
