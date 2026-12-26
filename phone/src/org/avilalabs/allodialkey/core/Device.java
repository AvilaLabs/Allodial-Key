package org.avilalabs.allodialkey.core;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import org.avilalabs.allodialkey.core.Trouble.What;

/** Talks to the device: CBOR messages with a checksum, as host/authority/device.py and docs/DESIGN.md section 7 have
 * them.
 * For one thread, but for cancel(). */
public final class Device implements AutoCloseable {
    public static final int STOPPED = -32000, LOCKED = -32002;
    // ids: of its reply to bytes it could not read, and of ours
    private static final String UNREAD = "00", AGAIN = "again-";
    private static final int UNREAD_MS = 5000, QUIET_MS = 500, REPEATS_MAX = 5, WAIT_MS = 600_000, BUFFER_MAX = 1 << 17;
    private static final byte[] SUM = {0x63, 's', 'u', 'm', 0x44};

    /** What the device answered instead of a result. */
    public static final class Refusal extends Exception {
        public final long code;

        Refusal(long code, String text) {
            super(text);
            this.code = code;
        }
    }

    private static final class Silence extends Exception { }

    private final Line line;
    // The device may still answer what was asked before the cable was last opened: no id is ever used twice
    private final String ids = Bytes.hex(randomBytes(4)) + '.';
    private byte[] buffer = {};
    private int nextId, sent, repeats, repeatSent;
    private boolean hurt;           // something arrived that was no message
    private long heard;             // when anything last arrived
    private String waiting;         // the id of the request whose reply is due, and its length in `sent`
    private volatile boolean cancelled;

    public Device(Line line) { this.line = line; }

    @Override public void close() { line.close(); }

    private static byte[] randomBytes(int n) {
        byte[] b = new byte[n];
        new SecureRandom().nextBytes(b);
        return b;
    }

    private static long now() { return System.nanoTime() / 1_000_000; }

    // -- the messages on the line

    private static byte[] sum(byte[] a, byte[] b) { return Arrays.copyOf(Bytes.sha256(Bytes.sha256(a, b)), 4); }

    /** With "sum" as its first entry: the first 4 bytes of the double SHA-256 of the message without it. */
    static byte[] framed(Map<String, Object> message) {
        byte[] data = Cbor.encode(message), rest = Arrays.copyOfRange(data, 1, data.length);
        byte[] out = Bytes.join(new byte[] {(byte) (data[0] + 1)}, SUM, sum(new byte[] {data[0]}, rest), rest);
        Bytes.wipe(data, rest);
        return out;
    }

    /** False for a message that carries a checksum and is not what it was made for. */
    static boolean sumOk(byte[] raw) {
        int n = 1 + SUM.length;
        if (raw.length < n + 4 || !Arrays.equals(Arrays.copyOfRange(raw, 1, n), SUM)) return true;
        byte[] rest = Arrays.copyOfRange(raw, n + 4, raw.length);
        return Arrays.equals(Arrays.copyOfRange(raw, n, n + 4), sum(new byte[] {(byte) (raw[0] - 1)}, rest));
    }

    private void drop(int n) {
        byte[] rest = Arrays.copyOfRange(buffer, n, buffer.length);
        Bytes.wipe(buffer);
        buffer = rest;
    }

    /** The next message in what has arrived, or null.  Sets `hurt` if something there was not one. */
    private Map<?, ?> take() {
        while (buffer.length > 0) {
            int i = 0;      // every message is a map; anything else in front is noise
            while (i < buffer.length && ((buffer[i] & 0xff) < 0xa0 || (buffer[i] & 0xff) > 0xbb)) i++;
            if (i > 0) {
                drop(i);
                hurt = true;
                continue;
            }
            Cbor.Reader r = new Cbor.Reader(buffer);
            Map<?, ?> m;
            try {
                m = (Map<?, ?>) r.item(0);
            } catch (Cbor.Short e) {
                return null;
            } catch (Cbor.Bad e) {
                drop(1);
                hurt = true;
                continue;
            }
            boolean whole = m.get("id") instanceof String && sumOk(Arrays.copyOf(buffer, r.at));
            drop(r.at);
            if (whole) return m;
            if (!m.containsKey("log")) hurt = true;     // a damaged reply, or a piece of one
        }
        return null;
    }

    private static Map<String, Object> message(String id, String method, Map<String, Object> params) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("method", method);
        if (params != null) m.put("params", params);
        return m;
    }

    private static Map<String, Object> with(Object... pairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) m.put((String) pairs[i], pairs[i + 1]);
        return m;
    }

    private void write(byte[] data) throws IOException {
        synchronized (line) { line.write(data); }
    }

    /** Something arrived damaged while a reply was due.  It may have been the reply, which the device keeps for a few
     * seconds: ask for that, not for the thing itself, which must not be done twice. */
    private void askAgain() throws IOException, Trouble {
        if (waiting == null) return;
        if (++repeats > REPEATS_MAX) throw new Trouble(What.DAMAGED);
        // never as long as the request, so that a rejection says which of the two it is about
        byte[] data = framed(message(AGAIN + repeats, "repeat", with("id", waiting)));
        if (data.length == sent) data = framed(message(AGAIN + repeats + '.', "repeat", with("id", waiting)));
        repeatSent = data.length;
        write(data);
    }

    /** What the device says it could not read: how many bytes, or -1. */
    private static int rejected(Map<?, ?> m) {
        Object e = m.get("error"), n = e instanceof Map ? ((Map<?, ?>) e).get("data") : null;
        String text = n instanceof byte[] ? new String((byte[]) n, java.nio.charset.StandardCharsets.ISO_8859_1) : "";
        return UNREAD.equals(m.get("id")) && text.matches("[0-9]{1,8}") ? Integer.parseInt(text) : -1;
    }

    private Map<?, ?> readMessage(long until) throws IOException, Trouble, Silence {
        while (true) {
            if (cancelled) throw new Trouble(What.CANCELLED);
            Map<?, ?> m = take();
            if (m != null) {
                if (repeatSent > 0 && rejected(m) == repeatSent) {
                    repeatSent = 0;
                    askAgain();     // that request was damaged itself
                    continue;
                }
                if (((String) m.get("id")).startsWith(AGAIN)) {
                    repeats = repeatSent = 0;       // there was no reply yet: the noise was something else
                    continue;
                }
                return m;
            }
            long left = until - now();
            boolean unclear = buffer.length > 0 || hurt;
            if (left <= 0 && !unclear) throw new Silence();
            byte[] got = line.read(unclear ? 100 : (int) Math.min(left, 500));
            if (got.length > 0) {
                byte[] all = Bytes.join(buffer, got);
                Bytes.wipe(buffer, got);
                buffer = all;
                heard = now();
            }
            if (got.length == 0 && unclear && now() - heard >= QUIET_MS || buffer.length > BUFFER_MAX) {
                if (buffer.length > 0) {        // cut short, or a length that was damaged: look behind its first byte
                    drop(1);
                    hurt = true;
                } else {
                    hurt = false;
                    askAgain();
                }
            }
        }
    }

    // -- asking for something

    Object call(String method, Map<String, Object> params, int millis) throws IOException, Trouble, Refusal {
        String id = ids + ++nextId;
        byte[] data = framed(message(id, method, params));
        int unread = 0, again = 0;
        long until = now() + millis;
        waiting = id;
        sent = data.length;
        repeats = repeatSent = 0;
        try {
            write(data);
            while (true) {
                Map<?, ?> m;
                try {
                    m = readMessage(unread > 0 ? Math.min(until, now() + UNREAD_MS) : until);
                } catch (Silence e) {
                    throw new Trouble(unread > 0 ? What.DAMAGED : What.SILENT);
                }
                if (UNREAD.equals(m.get("id")) && m.containsKey("error")) {
                    // If what it could not read is exactly ours, nothing was done with it and it can be sent again
                    unread += Math.max(0, rejected(m));
                    if (unread == data.length && again < 2) {
                        unread = 0;
                        again++;
                        write(data);
                    } else if (unread > data.length) {
                        unread = 0;     // left over from something else
                    }
                } else if (id.equals(m.get("id"))) {
                    if (!m.containsKey("error")) return m.get("result");
                    Object e = m.get("error"), code = e instanceof Map ? ((Map<?, ?>) e).get("code") : null;
                    Object text = e instanceof Map ? ((Map<?, ?>) e).get("message") : null;
                    throw new Refusal(code instanceof Long ? (Long) code : 0, text instanceof String ? (String) text
                        : "");
                }       // else a reply to an earlier, abandoned request
            }
        } finally {
            waiting = null;
            Bytes.wipe(data);
        }
    }

    /** From another thread: stop waiting, and tell the device. */
    public void cancel() {
        cancelled = true;
        sayCancel();
    }

    private void sayCancel() {
        try {
            write(framed(message(ids + "end", "cancel", null)));
        } catch (IOException e) {       // then it knows
        }
    }

    // -- what a phone asks

    private static byte[] bytes(Object o, int n) throws Trouble {
        if (!(o instanceof byte[]) || ((byte[]) o).length != n) throw new Trouble(What.BAD_ANSWER);
        return (byte[]) o;
    }

    private static Map<?, ?> map(Object o) throws Trouble {
        if (!(o instanceof Map)) throw new Trouble(What.BAD_ANSWER);
        return (Map<?, ?>) o;
    }

    private static List<?> list(Object o) throws Trouble {
        if (!(o instanceof List)) throw new Trouble(What.BAD_ANSWER);
        return (List<?>) o;
    }

    /** Wait until it answers, which takes a moment after it was plugged in, and unlock it if need be.  `unlocking`
     * hears
     * when the person has to enter the PIN. */
    public void open(byte[] id, byte[] secret, Runnable unlocking) throws IOException, Trouble, Refusal {
        Object state = null;
        for (int tries = 0; state == null; tries++) {
            try {
                Object info = call("get_version_info", with("nonblocking", true), 1500);
                state = info instanceof Map ? ((Map<?, ?>) info).get("JADE_STATE") : null;
            } catch (Trouble e) {
                if (e.what != What.SILENT && e.what != What.DAMAGED || tries == 11) throw e;
            }
            if (tries == 11 && state == null) throw new Trouble(What.SILENT);
        }
        if (state.equals("READY")) return;
        if (!state.equals("LOCKED")) throw new Trouble(What.NOT_SET_UP);
        unlocking.run();
        Object r = call("auth_user", with("network", "mainnet", "epoch", System.currentTimeMillis() / 1000), WAIT_MS);
        if (r instanceof Map) {
            Object get = ((Map<?, ?>) r).get("holder_get"), known = get instanceof Map ? ((Map<?, ?>) get).get("ids")
                : null;
            boolean ours = false;
            if (known instanceof List) {
                for (Object x : (List<?>) known) ours |= x instanceof byte[] && Arrays.equals((byte[]) x, id);
            }
            if (!ours) {
                sayCancel();
                throw new Trouble(What.NO_SECRET);
            }
            r = call("authority_holder", with("id", id, "secret", secret), WAIT_MS);
        }
        if (!Boolean.TRUE.equals(r)) throw new Trouble(What.NOT_UNLOCKED);
    }

    /** The seeds are known again by these: a mark of each, and of each old seed by its slot, from 1. */
    static final class Marks {
        final List<byte[]> now = new ArrayList<>();
        final Map<Long, byte[]> old = new LinkedHashMap<>();
    }

    Marks marks() throws IOException, Trouble, Refusal {
        Map<?, ?> r = map(call("authority_get_keyset", null, 10_000));
        Marks out = new Marks();
        for (Object m : list(r.get("marks"))) out.now.add(bytes(m, 8));
        List<?> slots = list(r.get("old")), marks = list(r.get("old_marks"));
        if (out.now.isEmpty() || !((Object) (long) out.now.size()).equals(r.get("slots")) || slots.size()
            != marks.size()) {
            throw new Trouble(What.BAD_ANSWER);
        }
        for (int i = 0; i < slots.size(); i++) {
            if (!(slots.get(i) instanceof Long)) throw new Trouble(What.BAD_ANSWER);
            out.old.put((Long) slots.get(i), bytes(marks.get(i), 8));
        }
        return out;
    }

    /** The everyday branches of a generation, one per seed.  The person approves it. */
    List<Branch> everyday(int generation) throws IOException, Trouble, Refusal {
        Map<?, ?> r = map(call("authority_get_everyday", with("generation", generation), WAIT_MS));
        List<Branch> out = new ArrayList<>();
        if (r.containsKey("branches")) {
            for (Object b : list(r.get("branches"))) {
                List<?> pair = list(b);
                if (pair.size() != 2) throw new Trouble(What.BAD_ANSWER);
                out.add(new Branch(bytes(pair.get(0), 32), bytes(pair.get(1), 32)));
            }
        } else {
            out.add(new Branch(bytes(r.get("chain_code"), 32), bytes(r.get("privkey"), 32)));
        }
        if (out.isEmpty() || out.size() > Passwords.SEEDS_MAX) throw new Trouble(What.BAD_ANSWER);
        return out;
    }

    /** What a device-only password is written from.  The person approves it.  `old`: as before a seed was replaced. */
    byte[] passwordKey(String site, int number, boolean old) throws IOException, Trouble, Refusal {
        Map<String, Object> params = with("site", site, "number", number);
        if (old) params.put("old", true);
        return bytes(map(call("authority_get_password", params, WAIT_MS)).get("key"), 32);
    }

    /** What went wrong, for the person. */
    public static Trouble spoken(Exception e) {
        if (e instanceof Trouble) return (Trouble) e;
        if (e instanceof Refusal) {
            long code = ((Refusal) e).code;
            return code == STOPPED ? new Trouble(What.STOPPED) : code == LOCKED ? new Trouble(What.LOCKED_ITSELF)
                : new Trouble(What.REFUSED, e.getMessage());
        }
        return e instanceof IOException ? new Trouble(What.UNPLUGGED) : new Trouble(What.INSIDE,
            e.getClass().getSimpleName());
    }
}
