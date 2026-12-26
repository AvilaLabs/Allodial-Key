package org.avilalabs.allodialkey.core;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** JSON as the computer's files have it: Python's json, without fractions, which none of them holds. */
final class Json {
    static final class Bad extends Exception {
        Bad(String what) { super(what); }
    }

    private static final int DEPTH_MAX = 20;
    private final String s;
    private int at;

    private Json(String s) { this.s = s; }

    static Object read(byte[] raw) throws Bad {
        Json j;
        try {
            j = new Json(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString());
        } catch (CharacterCodingException e) {
            throw new Bad("not UTF-8");
        }
        Object o = j.value(0);
        if (j.next() != 0) throw new Bad("something follows");
        return o;
    }

    /** The next character that is no space, not taken; 0 at the end. */
    private char next() {
        while (at < s.length() && " \t\n\r".indexOf(s.charAt(at)) >= 0) at++;
        return at < s.length() ? s.charAt(at) : 0;
    }

    private void expect(char c) throws Bad {
        if (next() != c) throw new Bad("no " + c);
        at++;
    }

    private Object value(int depth) throws Bad {
        if (depth > DEPTH_MAX) throw new Bad("too deep");
        char c = next();
        if (c == '{') {
            Map<String, Object> out = new LinkedHashMap<>();
            at++;
            for (boolean first = true; next() != '}'; first = false) {
                if (!first) expect(',');
                next();
                String key = text();
                expect(':');
                out.put(key, value(depth + 1));
            }
            at++;
            return out;
        }
        if (c == '[') {
            List<Object> out = new ArrayList<>();
            at++;
            for (boolean first = true; next() != ']'; first = false) {
                if (!first) expect(',');
                out.add(value(depth + 1));
            }
            at++;
            return out;
        }
        if (c == '"') return text();
        for (String word : new String[] {"true", "false", "null"}) {
            if (s.startsWith(word, at)) {
                at += word.length();
                return word.equals("null") ? null : (Object) word.equals("true");
            }
        }
        int from = at;
        if (c == '-') at++;
        while (at < s.length() && s.charAt(at) >= '0' && s.charAt(at) <= '9') at++;
        String n = s.substring(from, at);
        if (!n.matches("-?(0|[1-9][0-9]{0,17})")) throw new Bad("no value");
        return Long.parseLong(n);
    }

    private String text() throws Bad {
        if (at >= s.length() || s.charAt(at++) != '"') throw new Bad("no text");
        StringBuilder out = new StringBuilder();
        while (at < s.length()) {
            char c = s.charAt(at++);
            if (c == '"') return out.toString();
            if (c < ' ') throw new Bad("a control character");
            if (c == '\\') {
                if (at >= s.length()) break;
                c = s.charAt(at++);
                int i = "\"\\/bfnrt".indexOf(c);
                if (i >= 0) {
                    c = "\"\\/\b\f\n\r\t".charAt(i);
                } else {
                    byte[] code = c == 'u' && at + 4 <= s.length() ? Bytes.unhex(s.substring(at, at + 4), 2) : null;
                    if (code == null) throw new Bad("a bad escape");
                    c = ByteBuffer.wrap(code).getChar();
                    at += 4;
                }
            }
            out.append(c);
        }
        throw new Bad("a text without an end");
    }

    /** Without spaces, and everything outside ASCII escaped. */
    static String write(Object o) {
        StringBuilder out = new StringBuilder();
        write(o, out);
        return out.toString();
    }

    private static void write(Object o, StringBuilder out) {
        if (o instanceof Map) {
            char before = '{';
            for (Map.Entry<?, ?> e : ((Map<?, ?>) o).entrySet()) {
                out.append(before);
                write(e.getKey(), out);
                out.append(':');
                write(e.getValue(), out);
                before = ',';
            }
            out.append(before == '{' ? "{}" : "}");
        } else if (o instanceof List) {
            char before = '[';
            for (Object x : (List<?>) o) {
                out.append(before);
                write(x, out);
                before = ',';
            }
            out.append(before == '[' ? "[]" : "]");
        } else if (o instanceof String) {
            out.append('"');
            for (char c : ((String) o).toCharArray()) {
                int i = "\"\\\b\f\n\r\t".indexOf(c);
                if (i >= 0) out.append('\\').append("\"\\bfnrt".charAt(i));
                else if (c < ' ' || c > '~') out.append(String.format("\\u%04x", (int) c));
                else out.append(c);
            }
            out.append('"');
        } else {
            out.append(o);      // a number, true, false or null
        }
    }
}
