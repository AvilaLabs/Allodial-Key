package org.avilalabs.allodialkey.core;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

import org.avilalabs.allodialkey.core.Trouble.What;

/** Talks to the device: CBOR messages with a checksum, as host/authority/device.py and docs/DESIGN.md section 7 have
 * them.
 * For one thread, but for cancel(). */
public final class Device implements Giver, AutoCloseable {
    public static final int STOPPED = -32000, LOCKED = -32002, TOO_OFTEN = -32004, UNKNOWN_METHOD = -32601;
    static final int LIST_PART = 2048, LIST_MAX = 28608;     // of the list it carries (main/list_store.h)
    // ids: of its reply to bytes it could not read, and of ours
    private static final String UNREAD = "00", AGAIN = "again-";
    private static final int UNREAD_MS = 5000, QUIET_MS = 500, REPEATS_MAX = 5, LIST_MS = 20_000, SETUP_MS = 3_600_000,
        BUFFER_MAX = 1 << 17;
    static final int WAIT_MS = 600_000, BAD_PARAMETERS = -32602;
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
    private byte[] ourId, ourSecret;        // this phone's, once the device has shown that it knows the secret

    // their answers carry a secret, or in the case of the watch-only key what recognizes a person at every site
    private static final Set<String> SEALED = Set.of("authority_get_watchonly", "authority_get_everyday",
        "authority_get_password", "authority_get_lock");

    public Device(Line line) { this.line = line; }

    @Override public void close() {
        line.close();
        ours(null, null);
    }

    private void ours(byte[] id, byte[] secret) {
        Bytes.wipe(ourSecret);
        ourId = id;
        ourSecret = secret == null ? null : secret.clone();
    }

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
            // Behind something damaged only a checksum tells a message from a piece of one: the bytes of the damaged
            // one's own checksum can look like the head of a shorter message that has none.
            boolean whole = m.get("id") instanceof String && sumOk(Arrays.copyOf(buffer, r.at))
                && (m.containsKey("sum") || !hurt);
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
        boolean unread = UNREAD.equals(m.get("id")) || e instanceof Map && Long.valueOf(-32600).equals(((Map<?, ?>) e).get("code"));
        return unread && text.matches("[0-9]{1,8}") ? Integer.parseInt(text) : -1;
    }

    private Map<?, ?> readMessage(long until) throws IOException, Trouble, Silence {
        while (true) {
            if (cancelled) throw new Trouble(What.CANCELLED);
            Map<?, ?> m = take();
            if (m != null) {
                if (repeatSent > 0 && rejected(m) >= 0 && rejected(m) != sent) {
                    repeatSent = 0;
                    askAgain();     // that request was damaged itself, and this may be about a piece of it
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
        return ourSecret != null && SEALED.contains(method) ? sealed(method, params, millis) : plainly(method, params, millis);
    }

    /** A request whose answer carries a secret.  It comes sealed with what this phone and the device share. */
    private Object sealed(String method, Map<String, Object> params, int millis) throws IOException, Trouble, Refusal {
        byte[] id = ourId, nonce = randomBytes(32);
        Map<String, Object> all = new LinkedHashMap<>(params);
        all.put("holder", id);
        all.put("nonce", nonce);
        Map<?, ?> r = map(plainly(method, all, millis));
        Object box = r.get("sealed");
        if (!(box instanceof byte[])) throw new Trouble(What.BAD_ANSWER);
        byte[] secret = ourSecret;
        if (secret == null) throw new Trouble(What.CANCELLED);
        byte[] key = shared("answer", id, secret, bytes(r.get("nonce"), 32), nonce), plain;
        try {
            plain = Aead.open(key, new byte[12], Bytes.ascii(method), (byte[]) box);
        } finally {
            Bytes.wipe(key);
        }
        if (plain == null) throw new Trouble(What.BAD_ANSWER);
        try {
            return Cbor.decode(plain);
        } catch (Cbor.Bad e) {
            throw new Trouble(What.BAD_ANSWER);
        } finally {
            Bytes.wipe(plain);
        }
    }

    private Object plainly(String method, Map<String, Object> params, int millis) throws IOException, Trouble, Refusal {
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

    /** From another thread: stop waiting, and tell the device, which may take a while. */
    public void cancel() {
        cancelled = true;
        sayCancel();
    }

    /** From another thread: nothing that it gives is taken any more.  cancel() is still to come. */
    void stop() { cancelled = true; }

    @Override public boolean isStopped() { return cancelled; }

    private void sayCancel() {
        try {
            write(framed(message(ids + "end", "cancel", null)));
        } catch (IOException e) {       // then it knows
        }
    }

    // -- what a phone asks

    static byte[] bytes(Object o, int n) throws Trouble {
        if (!(o instanceof byte[]) || ((byte[]) o).length != n) throw new Trouble(What.BAD_ANSWER);
        return (byte[]) o;
    }

    static Map<?, ?> map(Object o) throws Trouble {
        if (!(o instanceof Map)) throw new Trouble(What.BAD_ANSWER);
        return (Map<?, ?>) o;
    }

    private static List<?> list(Object o) throws Trouble {
        if (!(o instanceof List)) throw new Trouble(What.BAD_ANSWER);
        return (List<?>) o;
    }

    /** What only this phone and the device can make: a hash over the tag of the secret, which the device keeps and
     * neither of them sends. */
    static byte[] shared(String what, byte[] id, byte[] secret, byte[] first, byte[] second) {
        byte[] tag = Bytes.tagged("authority/v0/holder/tag", secret);
        try {
            return Bytes.tagged("authority/v0/holder/" + what, tag, id, first, second);
        } finally {
            Bytes.wipe(tag);
        }
    }

    /** Have it prove that it made this phone's secret, before anybody enters a PIN on it or anything it says is
     * believed.  A look-alike cannot, whatever it claims to be. */
    private void prove(byte[] id, byte[] secret) throws IOException, Trouble {
        byte[] nonce = randomBytes(32);
        try {
            Map<?, ?> r = map(call("authority_prove", with("id", id, "nonce", nonce), 10_000));
            byte[] proof = shared("proof", id, secret, nonce, bytes(r.get("nonce"), 32));
            if (MessageDigest.isEqual(proof, bytes(r.get("proof"), 32))) return;
        } catch (Refusal e) {       // it does not know this phone, or it says so
        } catch (Trouble t) {
            if (t.what != What.BAD_ANSWER) throw t;
        }
        throw new Trouble(What.NOT_OURS);
    }

    /** What it says of itself, once it answers, which takes a moment after it was plugged in. */
    private Map<?, ?> info() throws IOException, Trouble {
        for (int tries = 0; ; tries++) {
            try {
                Object info = call("get_version_info", with("nonblocking", true), 1500);
                if (info instanceof Map && ((Map<?, ?>) info).get("JADE_STATE") != null) return (Map<?, ?>) info;
            } catch (Refusal e) {       // nobody knows yet whose device this is
                throw new Trouble(What.BAD_ANSWER);
            } catch (Trouble e) {
                if (e.what != What.SILENT && e.what != What.DAMAGED || tries == 11) throw e;
            }
            if (tries == 11) throw new Trouble(What.SILENT);
        }
    }

    /** Who hears how setUp() gets on. */
    public interface Steps {
        /** The person chooses the words, and after that the PIN. */
        void words();

        void pin();

        /** Keep this before it returns: only then the device is told that it is kept. */
        void keep(Pairing p) throws Trouble;
    }

    /** Set up one that has the software and no key: the seed and the PIN are chosen on it (first_unlock in
     * host/desktop/setup.py).  It is unlocked after that. */
    public void setUp(Steps to) throws IOException, Trouble, Refusal {
        if (!Boolean.FALSE.equals(info().get("JADE_HAS_PIN"))) throw new Trouble(What.HAS_KEY);
        String id = ids + ++nextId, look = "";
        byte[] data = framed(message(id, "auth_user", with("network", "mainnet", "epoch", System.currentTimeMillis() / 1000)));
        waiting = id;
        sent = data.length;
        repeats = repeatSent = 0;
        Object r = null;
        try {
            write(data);
            to.words();
            boolean chosen = false;
            for (long until = now() + SETUP_MS; ; ) {
                Map<?, ?> m;
                try {
                    m = readMessage(now() + 1000);
                } catch (Silence e) {
                    if (now() > until) throw new Trouble(What.NOT_UNLOCKED);
                    look = ids + ++nextId;      // answered at once, whatever the device is showing
                    write(framed(message(look, "get_version_info", with("nonblocking", true))));
                    continue;
                }
                Object result = m.get("result");
                if (id.equals(m.get("id"))) {
                    if (m.containsKey("error")) throw new Trouble(What.STOPPED);
                    r = result;
                    break;
                }
                if (!chosen && look.equals(m.get("id")) && result instanceof Map
                    && "UNSAVED".equals(((Map<?, ?>) result).get("JADE_STATE"))) {
                    chosen = true;
                    to.pin();
                }
            }
        } finally {
            waiting = null;
        }
        Object store = r instanceof Map ? ((Map<?, ?>) r).get("holder_store") : null;
        if (!(store instanceof Map)) throw new Trouble(What.STOPPED);
        try {
            byte[] mine = bytes(((Map<?, ?>) store).get("id"), 16), secret = bytes(((Map<?, ?>) store).get("secret"), 32);
            to.keep(new Pairing(mine, secret, 0));
            ours(mine, secret);
            if (!Boolean.TRUE.equals(call("authority_holder", with("id", mine, "stored", true), 30_000)))
                throw new Trouble(What.NOT_UNLOCKED);
        } catch (Trouble t) {
            sayCancel();
            throw t;
        }
    }

    /** Wait until it answers, make sure that it is ours, and unlock it if
     * need be.  `unlocking` hears when the person has to enter the PIN. */
    public void open(byte[] id, byte[] secret, Runnable unlocking) throws IOException, Trouble, Refusal {
        Object state = info().get("JADE_STATE");
        boolean ready = state.equals("READY");
        if (!ready && !state.equals("LOCKED")) throw new Trouble(What.NOT_SET_UP);
        prove(id, secret);
        ours(id, secret);
        if (ready) return;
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
            byte[] theirs = bytes(((Map<?, ?>) get).get("nonce"), 32), nonce = randomBytes(32);
            byte[] masked = shared("mask", id, secret, theirs, nonce);
            for (int i = 0; i < 32; i++) masked[i] ^= secret[i];
            r = call("authority_holder", with("id", id, "nonce", nonce, "secret", masked), WAIT_MS);
        }
        if (!Boolean.TRUE.equals(r)) throw new Trouble(What.NOT_UNLOCKED);
    }

    /** The seeds are known again by these: a mark of each, and of each old seed by its slot, from 1. */
    static final class Marks {
        final List<byte[]> now = new ArrayList<>();
        final Map<Long, byte[]> old = new LinkedHashMap<>();
        byte[] origins = {};        // where each of `now` comes from (docs/DESIGN.md section 6)
        long threshold;     // how many seeds sign, 0 if it does not say
    }

    /** Typed in, or made on the device, and 16 more if the words were typed back. */
    private static final java.util.Set<Integer> ORIGINS = java.util.Set.of(2, 3, 16, 18, 19);

    @Override public Marks marks() throws IOException, Trouble, Refusal {
        Map<?, ?> r = map(call("authority_get_keyset", null, 10_000));
        Marks out = new Marks();
        for (Object m : list(r.get("marks"))) out.now.add(bytes(m, 8));
        if (r.get("threshold") instanceof Long) out.threshold = (Long) r.get("threshold");
        List<?> slots = list(r.get("old")), marks = list(r.get("old_marks"));
        if (out.now.isEmpty() || !((Object) (long) out.now.size()).equals(r.get("slots")) || slots.size()
            != marks.size()) {
            throw new Trouble(What.BAD_ANSWER);
        }
        for (int i = 0; i < slots.size(); i++) {
            if (!(slots.get(i) instanceof Long)) throw new Trouble(What.BAD_ANSWER);
            out.old.put((Long) slots.get(i), bytes(marks.get(i), 8));
        }
        // older firmware does not say it, and what is not understood is not known either
        out.origins = new byte[out.now.size()];
        if (r.get("origins") instanceof byte[] && ((byte[]) r.get("origins")).length == out.origins.length) {
            byte[] said = (byte[]) r.get("origins");
            for (int i = 0; i < said.length; i++) if (ORIGINS.contains((int) said[i])) out.origins[i] = said[i];
        }
        return out;
    }

    /** The owner's part of a new account, by as many seeds as have to sign: the first ones. */
    SignIn.Owner owner() throws IOException, Trouble, Refusal {
        Marks seeds = marks();
        int n = seeds.now.size(), need = (int) seeds.threshold;
        if (need < 1 || need > n) throw new Trouble(What.BAD_ANSWER);
        return new SignIn.Owner() {
            @Override public int threshold() { return need; }

            @Override public SignIn.Approved sign(SignIn what, byte[] everyday, int generation) throws IOException, Trouble, Refusal {
                int[] slots = new int[need];
                List<Object> randoms = new ArrayList<>(), signers = new ArrayList<>();
                for (int i = 0; i < need; i++) {
                    slots[i] = i + 1;
                    signers.add((long) (i + 1));
                    randoms.add(Branch.random());
                }
                Map<String, Object> p = with("context", what.context, "generation", (long) generation, "challenge", what.challenge);
                if (n > 1) p.put("signers", signers);
                List<byte[][]> keys = new ArrayList<>();
                Exchange got = Exchange.run(Device.this, "authority_signup", p, randoms, slots, first -> {
                    // the device has to mean the everyday key that this phone has
                    if (!Arrays.equals(Bytes.join(bytes(first.get("everyday_pubkey"), 32), bytes(first.get("everyday_hash"), 32)), everyday))
                        throw new Trouble(What.SEED_REPLACED);
                    for (Object k : list(first.get("keys"))) {
                        List<?> pair = list(k);
                        if (pair.size() != 2) throw new Trouble(What.BAD_ANSWER);
                        keys.add(new byte[][] {bytes(pair.get(0), 32), bytes(pair.get(1), 32)});
                    }
                    if (keys.size() != n) throw new Trouble(What.BAD_ANSWER);
                    return what.statement(SignIn.keySet(need, keys), everyday, generation);
                });
                return new SignIn.Approved(keys, slots, got.signatures, got.hashSignatures);
            }
        };
    }

    /** The everyday branches of a generation, one per seed.  The person approves it. */
    @Override public List<Branch> everyday(int generation) throws IOException, Trouble, Refusal {
        return branches(call("authority_get_everyday", with("generation", generation), WAIT_MS));
    }

    static List<Branch> branches(Object answer) throws Trouble {
        Map<?, ?> r = map(answer);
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

    /** What a device-only password is written from.  The person approves it.  `old`: as before a seed was replaced.
     * `seeds`: how many the device had then, as it may have got more since. */
    byte[] passwordKey(String site, int number, boolean old, int seeds) throws IOException, Trouble, Refusal {
        Map<String, Object> params = with("site", site, "number", number);
        params.put("seeds", seeds);
        if (old) params.put("old", true);
        return bytes(map(call("authority_get_password", params, WAIT_MS)).get("key"), 32);
    }

    /** {id, public key} of a new passkey for a site.  The key is null if one of the ids in `exclude` is this device's: the
     * account has one, and no other was made. */
    byte[][] newPasskey(String site, List<byte[]> exclude) throws IOException, Trouble, Refusal {
        Map<?, ?> r = passkey("authority_new_passkey", with("site", site, "exclude", few(exclude)));
        byte[] id = bytes(r.get("id"), PasskeyRequest.ID), key = r.get("pubkey") == null ? null : bytes(r.get("pubkey"), 64);
        if (key == null && !isIn(id, exclude)) throw new Trouble(What.BAD_ANSWER);
        return new byte[][] {id, key};
    }

    /** {id, signature} by the first of these that this device made. */
    byte[][] usePasskey(String site, List<byte[]> ids, byte[] hash) throws IOException, Trouble, Refusal {
        Map<?, ?> r = passkey("authority_use_passkey", with("site", site, "ids", few(ids), "client_hash", hash));
        byte[] id = bytes(r.get("id"), PasskeyRequest.ID), told = PasskeyRequest.data(site, PasskeyRequest.FLAGS);
        Object signature = r.get("signature");
        if (!isIn(id, ids) || !Arrays.equals(bytes(r.get("data"), told.length), told) || !(signature instanceof byte[])
            || ((byte[]) signature).length < 8 || ((byte[]) signature).length > 72) throw new Trouble(What.BAD_ANSWER);
        return new byte[][] {id, (byte[]) signature};
    }

    private static boolean isIn(byte[] id, List<byte[]> ids) { return ids.stream().anyMatch(i -> Arrays.equals(i, id)); }

    private static List<Object> few(List<byte[]> ids) { return new ArrayList<>(ids.subList(0, Math.min(ids.size(), PasskeyRequest.IDS_MAX))); }

    private Map<?, ?> passkey(String method, Map<String, Object> params) throws IOException, Trouble, Refusal {
        try {
            return map(call(method, params, WAIT_MS));
        } catch (Refusal e) {
            if (e.code == UNKNOWN_METHOD) throw new Trouble(What.OLD_SOFTWARE);
            if ("No passkey of this device".equals(e.getMessage())) throw new Trouble(What.NO_PASSKEY);
            throw e;
        }
    }

    /** The sealed list of sites it carries. */
    static final class Carried {
        final byte[] hash, raw;     // hash: zeros if there is none.  raw: empty then, and null if it was not wanted

        Carried(byte[] hash, byte[] raw) {
            this.hash = hash;
            this.raw = raw;
        }
    }

    /** What it carries, but only the hash if that is `unless`. */
    Carried getList(byte[] unless) throws IOException, Trouble, Refusal {
        byte[] hash = null, raw = {};
        for (long size = 0, part = 0; part == 0 || raw.length < size; part++) {
            Map<?, ?> r;
            try {
                r = map(call("authority_get_list", with("part", part), LIST_MS));
            } catch (Refusal e) {
                if (e.code == UNKNOWN_METHOD) throw new Trouble(What.OLD_SOFTWARE);
                throw e;
            }
            byte[] h = bytes(r.get("hash"), 32);
            if (!(r.get("size") instanceof Long)
                || part > 0 && (size != (Long) r.get("size") || !Arrays.equals(h, hash))) {
                throw new Trouble(What.BAD_ANSWER);
            }
            size = (Long) r.get("size");
            hash = h;
            if (size < 0 || size > LIST_MAX) throw new Trouble(What.BAD_ANSWER);
            byte[] data = bytes(r.get("data"), (int) Math.min(LIST_PART, size - raw.length));
            if (Arrays.equals(hash, unless)) return new Carried(hash, null);
            raw = Bytes.join(raw, data);
        }
        if (!Arrays.equals(hash, raw.length == 0 ? new byte[32] : Bytes.sha256(raw))) throw new Trouble(What.DAMAGED);
        return new Carried(hash, raw);
    }

    /** Have it carry this one instead of the one with the hash `was`.  Its hash, or null if it has another by now. */
    byte[] putList(byte[] raw, byte[] was) throws IOException, Trouble, Refusal {
        byte[] hash = Bytes.sha256(raw);
        for (int at = 0; at < raw.length; at += LIST_PART) {
            try {
                call("authority_put_list", with("was", was, "size", raw.length, "hash", hash, "part", at / LIST_PART,
                    "data", Arrays.copyOfRange(raw, at, Math.min(raw.length, at + LIST_PART))), LIST_MS);
            } catch (Refusal e) {
                if (at == 0 && "The list has changed".equals(e.getMessage())) return null;
                if (e.code == TOO_OFTEN) throw new Trouble(What.LATER);
                throw e;
            }
        }
        return hash;
    }

    /** What went wrong, for the person. */
    public static Trouble spoken(Exception e) {
        if (e instanceof Trouble) return (Trouble) e;
        if (e instanceof Refusal) {
            long code = ((Refusal) e).code;
            return code == STOPPED ? new Trouble(What.STOPPED) : code == LOCKED ? new Trouble(What.LOCKED_ITSELF)
                : new Trouble(What.REFUSED, Sites.plain("" + e.getMessage(), 100));
        }
        return e instanceof IOException ? new Trouble(What.UNPLUGGED) : new Trouble(What.INSIDE,
            e.getClass().getSimpleName());
    }
}
