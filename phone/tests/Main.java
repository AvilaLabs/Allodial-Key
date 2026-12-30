package org.avilalabs.allodialkey.core;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.function.Function;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import org.avilalabs.allodialkey.core.Passwords.Style;
import org.avilalabs.allodialkey.core.Synced.State;
import org.avilalabs.allodialkey.core.Trouble.What;

/** The tests of everything that needs no phone: test.sh. */
public final class Main {
    static Path files;
    static int checks;

    interface Act { void run() throws Exception; }

    static void check(boolean ok, String what) {
        checks++;
        if (!ok) throw new AssertionError(what);
    }

    static void same(Object a, Object b, String what) { check(a == null ? b == null : a.equals(b), what + ": " + cut(a)
        + " / " + cut(b)); }

    static String cut(Object o) { return ("" + o).substring(0, Math.min(300, ("" + o).length())); }

    static void trouble(What what, Act a) throws Exception {
        try {
            a.run();
        } catch (Trouble t) {
            same(t.what, what, "trouble");
            return;
        }
        throw new AssertionError("no trouble, but " + what + " was due");
    }

    static Trouble.NeedsKey needs(Act a) throws Exception {
        try {
            a.run();
        } catch (Trouble.NeedsKey k) {
            return k;
        }
        throw new AssertionError("no key was needed");
    }

    static byte[] file(String name) throws IOException { return Files.readAllBytes(files.resolve(name)); }

    static List<String> lines(String name) throws IOException { return Files.readAllLines(files.resolve(name)); }

    static byte[] unhex(String s) { return Bytes.unhex(s, s.length() / 2); }

    static byte[] utf8(String s) { return s.getBytes(StandardCharsets.UTF_8); }

    static List<Branch> branches(String packed) {
        List<Branch> out = new ArrayList<>();
        for (String s : packed.split(" ")) out.add(new Branch(unhex(s.substring(0, 64)), unhex(s.substring(64))));
        return out;
    }

    /** m/P'/w'/... of a seed: what the device does. */
    static Branch master(String words) throws Exception {
        byte[] seed = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
            .generateSecret(new PBEKeySpec(words.toCharArray(), utf8("mnemonic"), 2048, 512)).getEncoded();
        byte[] i = Bytes.hmacSha512(utf8("Bitcoin seed"), seed);
        return new Branch(Arrays.copyOfRange(i, 32, 64), Arrays.copyOf(i, 32));
    }

    static Branch step(Branch b, int... path) {
        for (int i : path) {
            byte[] c = Bytes.hmacSha512(b.chain, ByteBuffer.allocate(37).put((byte)
                0).put(b.key).putInt(i | 0x80000000).array());
            b = new Branch(Arrays.copyOfRange(c, 32, 64), b.below(i));
        }
        return b;
    }

    static final int P = 75698983;

    /** An owner with n seeds that all sign, whose signatures are nothing but as long as real ones. */
    static SignIn.Owner signers(int n) {
        return new SignIn.Owner() {
            @Override public int threshold() { return n; }

            @Override public SignIn.Approved sign(SignIn what, byte[] everyday, int generation) {
                List<byte[][]> keys = java.util.Collections.nCopies(n, new byte[][] {new byte[32], new byte[32]});
                return new SignIn.Approved(keys, java.util.stream.IntStream.rangeClosed(1, n).toArray(),
                    java.util.Collections.nCopies(n, new byte[64]), java.util.Collections.nCopies(n, new byte[17088]));
            }
        };
    }

    // -- NIST's examples of the hash-based signature, the same file that host/tests/test_hashsig.py reads

    static native byte[] nistSign(byte[] seeds, byte[] message, byte[] r);

    static native boolean nistVerify(byte[] key, byte[] message, byte[] signature);

    static native byte[] deviceSign(byte[] secret, byte[] hash, byte[] r);

    static native void hashFault(int tree, boolean beside);

    static byte[] hex(Map<?, ?> d, String name) { return unhex((String) d.get(name)); }

    /** What the signature of an example is made over. */
    static byte[] signed(Map<?, ?> d) throws Exception {
        byte[] m = hex(d, "message");
        if ((Boolean) d.get("internal")) return m;
        byte[] context = hex(d, "context");
        return Bytes.join(new byte[] {0, (byte) context.length}, context, m);
    }

    static void nist(Path file) throws Exception {
        Map<?, ?> all;
        try (java.io.InputStream in = new java.util.zip.GZIPInputStream(Files.newInputStream(file))) {
            all = Sites.map(Json.read(in.readAllBytes()));
        }
        int keys = 0, made = 0, good = 0, bad = 0;
        for (Object o : (List<?>) all.get("keyGen")) {
            Map<?, ?> d = (Map<?, ?>) o;
            byte[] got = nistSign(Bytes.join(hex(d, "skSeed"), hex(d, "skPrf"), hex(d, "pkSeed")), new byte[0], new byte[16]);
            check(Arrays.equals(Arrays.copyOf(got, 32), hex(d, "pk")), "key " + d.get("tcId"));
            keys++;
        }
        for (Object o : (List<?>) all.get("sigGen")) {
            Map<?, ?> d = (Map<?, ?>) o;
            byte[] sk = hex(d, "sk"), m = signed(d);
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(sk, 16, 16, "HmacSHA256"));
            mac.update((Boolean) d.get("deterministic") ? Arrays.copyOfRange(sk, 32, 48) : hex(d, "additionalRandomness"));
            byte[] got = nistSign(Arrays.copyOf(sk, 48), m, Arrays.copyOf(mac.doFinal(m), 16));
            byte[] sum = java.security.MessageDigest.getInstance("SHA-256").digest(Arrays.copyOfRange(got, 32, got.length));
            same(Bytes.hex(sum), ((String) d.get("signature_sha256")), "signature " + d.get("tcId"));
            made++;
        }
        for (Object o : (List<?>) all.get("sigVer")) {
            Map<?, ?> d = (Map<?, ?>) o;
            boolean passes = (Boolean) d.get("testPassed");
            same(nistVerify(hex(d, "pk"), signed(d), hex(d, "signature")), passes, "check " + d.get("tcId") + " " + d.get("reason"));
            if (passes) good++; else bad++;
        }
        check(keys == 10 && made >= 9 && good == 4 && bad == 24, "NIST has more");
        System.out.println("NIST: " + keys + " keys, " + made + " signatures, " + (good + bad) + " checks");
    }

    // -- docs/examples.json

    static void examples(Path json) throws Exception {
        Map<?, ?> all = Sites.map(Json.read(Files.readAllBytes(json)));
        int n = 0;
        for (Object o : (List<?>) all.get("one_seed")) {
            Map<?, ?> d = (Map<?, ?>) o, b = (Map<?, ?>) d.get("everyday_branch");
            if (!"".equals(d.get("passphrase"))) continue;
            Branch got = step(master((String) d.get("words")), P, ((Long) d.get("identity")).intValue(), 1,
                ((Long) d.get("generation")).intValue());
            same(Bytes.hex(got.chain) + Bytes.hex(got.key), "" + b.get("chain_code") + b.get("private_key"),
                "everyday branch");
            n++;
        }
        for (Object o : (List<?>) all.get("everyday_secrets")) {
            Map<?, ?> d = (Map<?, ?>) o;
            List<Branch> everyday = new ArrayList<>();
            for (Object words : (List<?>) d.get("words"))
                everyday.add(step(master((String) words), P, ((Long) d.get("identity")).intValue(), 1, ((Long) d.get("generation")).intValue()));
            same(Bytes.hex(EverydayKey.of(everyday, (String) d.get("context")).secret), d.get("secret"), "everyday secret");
            n++;
        }
        for (Object o : (List<?>) all.get("everyday_passkeys")) {
            Map<?, ?> d = (Map<?, ?>) o;
            List<Branch> key = new ArrayList<>();
            for (Object words : (List<?>) d.get("words")) key.add(step(master((String) words), P, 0, 1, ((Long) d.get("generation")).intValue()));
            byte[] b = EverydayPasskeys.secret(key, (String) d.get("site")), id = EverydayPasskeys.id(b, unhex((String) d.get("salt"))),
                k = EverydayPasskeys.key(b, id);
            same(List.of(Bytes.hex(b), Bytes.hex(id), Bytes.hex(k), Bytes.hex(P256.publicKey(k))),
                List.of(d.get("secret"), d.get("id"), d.get("private_key"), d.get("public_key")), "a passkey without the device");
            check(P256.verify(P256.publicKey(k), id, P256.sign(k, id)) && !P256.verify(P256.publicKey(k), b, P256.sign(k, id)), "it signs");
            id[31] ^= 1;
            same(EverydayPasskeys.key(b, id), null, "and knows its own");
            // what the phone has leads to none of the device's kind
            for (Object other : (List<?>) all.get("passkeys"))
                for (String site : new String[] {(String) d.get("site"), (String) ((Map<?, ?>) other).get("site")})
                    same(EverydayPasskeys.key(EverydayPasskeys.secret(key, site), unhex((String) ((Map<?, ?>) other).get("id"))), null, "not the device's");
            n++;
        }
        for (Object o : (List<?>) all.get("passwords")) {
            Map<?, ?> d = (Map<?, ?>) o;
            List<Branch> everyday = new ArrayList<>();
            int[] w = Branch.words("authority/v0/password/site", (String) d.get("site"));
            int identity = ((Long) d.get("identity")).intValue(), number = ((Long) d.get("number")).intValue();
            List<byte[]> device = new ArrayList<>();
            for (Object words : (List<?>) d.get("words")) {
                Branch m = step(master((String) words), P, identity);
                everyday.add(step(m, 1, ((Long) d.get("generation")).intValue()));
                device.add(m.below(3, w[0], w[1], w[2], w[3], number));
            }
            byte[] a = Passwords.everydayKey(everyday, (String) d.get("site"), number);
            byte[] b = device.size() == 1 ? device.get(0) : Bytes.tagged("authority/v0/password/multi",
                device.toArray(new byte[0][]));
            same(Bytes.hex(a), d.get("everyday_key"), "everyday key");
            same(Bytes.hex(b), d.get("device_key"), "device key");
            for (Style s : Style.values()) {
                String more = s == Style.LONG ? "" : "_" + s.key();
                same(Passwords.write(a, s), d.get("everyday" + more), "everyday password");
                same(Passwords.write(b, s), d.get("device" + more), "device password");
            }
            n++;
        }
        for (Object o : (List<?>) all.get("phone_answers")) {
            Map<?, ?> d = (Map<?, ?>) o;
            List<Branch> key = new ArrayList<>();
            for (Object words : (List<?>) d.get("words")) key.add(step(master((String) words), P, 0, 1, ((Long) d.get("generation")).intValue()));
            List<byte[]> marks = new ArrayList<>();
            for (Object m : (List<?>) d.get("marks")) marks.add(unhex((String) m));
            java.io.ByteArrayOutputStream pairs = new java.io.ByteArrayOutputStream();
            int at = 0;
            for (Errand.Key k : Errand.keys(((Long) d.get("generation")).intValue(), key)) {
                List<?> want = (List<?>) ((List<?>) d.get("keys")).get(at++);
                same((long) k.generation + Bytes.hex(k.key), "" + want.get(0) + want.get(1), "a key for Drive");
                pairs.write(ByteBuffer.allocate(4).putInt(k.generation).array());
                pairs.write(k.key);
            }
            same(at, ((List<?>) d.get("keys")).size(), "all of them");
            Errand e = Errand.read(Errand.DRIVE, 1, "key", unhex((String) ((Map<?, ?>) d.get("asks")).get("to")), null, null);
            same(Bytes.hex(e.seal(Errand.from(unhex((String) d.get("origins")), marks), pairs.toByteArray(), unhex((String) ((Map<?, ?>) d.get("answers")).get("private_key")))), d.get("answer"), "the answer");
            n++;
        }
        check(n >= 10, "there are examples");
    }

    /** What released versions wrote, host/tests/test_kept.py. */
    static void kept(Path folder) throws Exception {
        List<Path> versions = new ArrayList<>();
        try (java.util.stream.Stream<Path> all = Files.list(folder)) { all.forEach(versions::add); }
        check(!versions.isEmpty(), "there are versions");
        for (Path v : versions) {
            Map<?, ?> expect = (Map<?, ?>) Json.read(Files.readAllBytes(v.resolve("expect.json")));
            Keep k = Keep.read(Files.readAllBytes(v.resolve("phone-secrets")));
            Pairing p = Pairing.read(Files.readAllBytes(v.resolve("pairing.json")));
            Map<?, ?> again = (Map<?, ?>) Cbor.decode(k.secrets());
            check(Arrays.equals((byte[]) again.get("id"), p.id) && Arrays.equals((byte[]) again.get("secret"), p.secret)
                && k.generation() == 0 && k.apps().equals(Map.of("org.example.shop", "shop.example")), "the phone's secrets");
            k.load(Files.readAllBytes(v.resolve("computer/sites.sealed")));
            Map<?, ?> shown = (Map<?, ?>) expect.get("shown"), passwords = (Map<?, ?>) shown.get("passwords");
            same(k.sites().shown().size(), passwords.size(), "the sites");
            for (Sites.Entry e : k.sites().shown()) {
                List<?> now = (List<?>) passwords.get(e.id);
                if (!e.now.device) same(k.password(e, false), now.get(0), "the password");
                if (e.before != null && !e.before.device) same(k.password(e, true), now.get(1), "the one before");
            }
            List<Branch> key = List.of(step(master("abandon ".repeat(11) + "about"), P, 0, 1, 0));
            same(json(Sites.carried(Files.readAllBytes(v.resolve("carried")), key)), json(k.sites()), "as the device carries it");
        }
    }

    /** The secrets as this version writes them, for the folder of a version that host/tests/test_kept.py has just made. */
    static void keep(Path v) throws Exception {
        Pairing p = Pairing.read(Files.readAllBytes(v.resolve("pairing.json")));
        Branch b = step(master("abandon ".repeat(11) + "about"), P, 0, 1, 0);
        Keep k = Keep.read(Cbor.encode(map("version", 1, "id", p.id, "secret", p.secret, "wanted", 0, "generation", 0, "keys",
            List.of(List.of(0, List.of(b.chain, b.key))), "seeds", List.of(new byte[8]), "apps",
            map("org.example.shop", "shop.example"))));
        Files.write(v.resolve("phone-secrets"), k.secrets(), java.nio.file.StandardOpenOption.CREATE_NEW);
    }

    // -- against the Python code

    static void names() throws Exception {
        int sites = 0;
        for (String line : lines("names.txt")) {
            String[] p = line.split(" ", -1);
            String typed = new String(unhex(p[0]), StandardCharsets.UTF_16BE), got;
            try {
                got = Passwords.siteName(typed);
                sites++;
            } catch (Trouble t) {
                got = "";
            }
            if (!got.equals(p[1])) System.out.println("  differs: " + Json.write(typed) + " python '" + p[1]
                + "' phone '" + got + "'");
            same(got, p[1], "site name of " + Json.write(typed));
        }
        check(sites > 1000, "enough names");
        for (int c = 0; c < 256; c++) {
            String s = "a" + (char) c + "b.example";
            try {
                check(Passwords.nameValid(Passwords.siteName(s)), s);
            } catch (Trouble t) {
                same(t.what, What.NOT_A_SITE, s);
            }
        }
    }

    static void passwords() throws Exception {
        for (String line : lines("passwords.txt")) {
            String[] p = line.split("\\|");
            Style style = Style.of(p[3]);
            same(Passwords.write(Passwords.everydayKey(branches(p[0]), p[1], Integer.parseInt(p[2])), style), p[4],
                "everyday");
            same(Passwords.write(unhex(p[5]), style), p[6], "device only");
        }
        byte[] zero = new byte[32], n = unhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"),
            one = new byte[32];
        one[31] = 1;
        byte[] last = n.clone();
        last[31]--;
        check(!Native.tweakAdd(zero.clone(), one), "a key of 0");
        check(!Native.tweakAdd(n.clone(), one), "a key as large as the order");
        check(!Native.tweakAdd(one.clone(), n), "a step as large as the order");
        check(!Native.tweakAdd(last.clone(), one), "a sum of 0");
        check(Native.tweakAdd(last, one.clone()) == false && Arrays.equals(last, zero), "wiped when refused");
        check(!Native.tweakAdd(new byte[31], one) && !Native.tweakAdd(null, one)
            && !Native.tweakAdd(one, new byte[33]), "lengths");
    }

    static String json(Sites s) throws Exception {
        Sites.Head h = Sites.Head.read(s.seal(KEY, 1, new byte[12]));
        byte[] key = Passwords.listKey(KEY);
        return new String(Aead.open(key, h.nonce, utf8(Sites.KIND + "|0|1"), h.sealed), StandardCharsets.UTF_8).trim();
    }

    static final List<Branch> KEY = List.of(new Branch(new byte[32], unhex("01".repeat(32))));

    static Sites open(String name, List<Branch> keys) throws Exception { return Sites.open(Sites.Head.read(file(name)),
        keys); }

    static void lists() throws Exception {
        for (int n : new int[] {1, 3}) {
            List<Branch> keys = branches(lines("list" + n + ".keys").get(2));
            Sites s = open("list" + n + ".sealed", keys);
            same(json(s), new String(file("list" + n + ".json"), StandardCharsets.UTF_8), "a list from Python");
            for (String line : lines("list" + n + ".ranks")) {
                Sites.Entry e = s.get(line.substring(0, 16));
                if (e != null) same(Bytes.hex(e.rank()), line.substring(17), "its rank");
            }
            Sites.Entry e = s.shown().get(3);
            if (e.before != null) s.undo(e.id);
            s.change(e.id, now(2), true, Style.SYMBOL);
            s.add("new.example", now(2), " J\u00fcrgen \ud83d\udd11 \"\\/\u007f".replace("\u007f", ""), false);
            Files.write(files.resolve("java" + n + ".sealed"), s.seal(keys, 2));
            Files.write(files.resolve("java" + n + ".json"), utf8(json(s)));
            Files.write(files.resolve("java" + n + ".carried"), s.carry(keys, 2));
            trouble(What.SEALED_OTHERWISE, () -> open("list" + n + ".sealed",
                branches(lines("list" + n + ".keys").get(1))));
        }
        List<Branch> keys = branches(lines("list1.keys").get(2));
        same(open("empty.sealed", keys).shown().size(), 0, "an empty list");
        trouble(What.OTHER_IDENTITY, () -> Sites.Head.read(file("identity.sealed")));

        // damaged, one byte at a time: refused, and never anything but trouble
        byte[] raw = file("empty.sealed");
        for (int i = 0; i < raw.length; i += i < 200 ? 1 : 97) {
            for (int bit : new int[] {1, 4, 32}) {
                byte[] bad = raw.clone();
                bad[i] ^= (byte) bit;
                try {
                    Sites s = Sites.open(Sites.Head.read(bad), keys);
                    check(s.shown().isEmpty() && " \n".indexOf(raw[i]) >= 0
                        || new String(bad, StandardCharsets.ISO_8859_1)
                        .toLowerCase().equals(new String(raw, StandardCharsets.ISO_8859_1).toLowerCase()),
                            "changed at " + i);
                } catch (Trouble t) {
                    checks++;
                }
            }
        }
        for (int i = 0; i < raw.length; i += 53) {
            int at = i;
            trouble(What.NOT_A_LIST, () -> Sites.Head.read(Arrays.copyOf(raw, at)));
        }
        trouble(What.NOT_A_LIST, () -> Sites.Head.read(new byte[Sites.SIZE_MAX + 1]));
        for (String bad : new String[] {"", "[]", "null", "{}", "{\"kind\":1}", "[".repeat(100000),
            "{\"a\":".repeat(50000), "\"\\ud800\"", "\u0000"}) {
            trouble(What.NOT_A_LIST, () -> Sites.Head.read(utf8(bad)));
        }

        // sealed properly, and still not right
        String good = "{'id':'0123456789abcdef','site':'a.example','login':'','now':{'kind':'everyday','style':'long','generation':0,"
            + "'number':0,'seeds':1,'of':'0123456789ab'},'before':null,'changed':1,'gone':false}";
        inside("{'sites':[" + good + "]}", true);
        inside("{'sites':[" + good + "],'later':1}", true);     // as Python: only the entries are strict
        for (String[] change : new String[][] {{"a.example", "A.example"}, {"a.example", ""},
            {"'gone':false", "'gone':0"}, {"'changed':1", "'changed':-1"},
            {"'changed':1", "'changed':1.0"}, {"'changed':1", "'changed':9007199254740993"},
                {"'number':0", "'number':1024"},
            {"'style':'long'", "'style':'other'"}, {"'style':'long'", "'style':'LONG'"},
                {"'kind':'everyday'", "'kind':'x'"}, {"'login':''", "'login':' a'"},
            {"'login':''", "'login':'a\\u0000'"}, {"'login':''", "'login':'\\u202e'"}, {"'login':''", "'login':null"},
                {"'gone':false", "'gone':false,'x':1"},
            {",'gone':false", ""}, {"0123456789abcdef", "0123"}, {"'before':null", "'before':{}"},
                {"'generation':0", "'generation':true"}}) {
            check(good.contains(change[0]), change[0]);
            inside("{'sites':[" + good.replace(change[0], change[1]) + "]}", false);
        }
        inside("{'sites':[" + good + "," + good + "]}", false);
        inside("{'sites':[" + good.replace(",'seeds':1", "") + "]}", false);
        for (String bad : new String[] {"'0123456789a'", "'0123456789abc'", "'0123456789AB'", "''", "null", "7"})
            inside("{'sites':[" + good.replace("'0123456789ab'", bad) + "]}", false);
        for (String bad : new String[] {"0", "16", "true", "null", "'1'", "1.0"})
            inside("{'sites':[" + good.replace("'seeds':1", "'seeds':" + bad) + "]}", false);
        String key = "{'id':'" + "ab".repeat(32) + "','site':'a.example','user':'0f','login':'me','generation':0,'seeds':1,'of':'0123456789ab','changed':1,'gone':false}";
        inside("{'sites':[" + good + "],'passkeys':[" + key + "]}", true);
        for (String[] change : new String[][] {{"abab'", "ab'"}, {"abab'", "ababab'"}, {"abab'", "ABAB'"}, {"a.example", ""}, {"'0f'", "'0'"},
            {"'0f'", "'" + "00".repeat(65) + "'"}, {"'0f'", "null"}, {"'me'", "' me'"}, {"'seeds':1", "'seeds':0"}, {"789ab", "789a"}, {"'gone':false", "'gone':0"},
            {"'changed':1", "'changed':-1"}, {",'gone':false", ""}, {"'gone':false", "'gone':false,'x':1"}}) {
            check(key.contains(change[0]), change[0]);
            inside("{'sites':[" + good + "],'passkeys':[" + key.replace(change[0], change[1]) + "]}", false);
        }
        inside("{'sites':[" + good + "],'passkeys':[" + key + "," + key + "]}", false);
        inside("{'sites':[" + good + "],'passkeys':{}}", false);
        inside("{'sites':[" + good + "],'passkeys':[" + key.replace("'generation':0", "'generation':2") + "]}", What.LIST_DAMAGED);
        inside("{'sites':{}}", false);
        inside("{}", false);
        inside("{'sites':[" + good + "]} x", false);
        // nothing in it can come from a later key than its own, which is number 1
        inside("{'sites':[" + good.replace("'generation':0", "'generation':1") + "]}", null);
        inside("{'sites':[" + good.replace("'generation':0", "'generation':2") + "]}", What.LIST_DAMAGED);
        inside("{'sites':[" + good.replace("'before':null", "'before':{'kind':'device','style':'long',"
            + "'generation':1023,'number':0,'seeds':1,'of':'0123456789ab'}") + "]}", What.LIST_DAMAGED);
        long last = 1L << Sites.CLOCK | Sites.ENDLESS, never = 1L << 53;
        check(json(inside("{'sites':[" + good.replace("'changed':1", "'changed':" + last) + "]}", null)).contains("\"changed\":" + last + "}"), "the last time");
        for (long at : new long[] {last + 1, never - 1, never}) for (String[] what : new String[][] {{good.replace("'changed':1", "'changed':" + at), key},
            {good, key.replace("'changed':1", "'changed':" + at)}})
            inside("{'sites':[" + what[0] + "],'passkeys':[" + what[1] + "]}", at == never ? What.NEWER_LIST : What.LIST_DAMAGED);

        Sites a = open("merge2.sealed", keys);
        List<String> merged = lines("merged.json");
        same("" + a.merge(open("merge1.sealed", keys), false), merged.get(0), "how many are merged");
        String text = json(a), want = merged.get(1);
        List<Object> all = new ArrayList<>((List<?>) Sites.map(Json.read(utf8(text))).get("sites"));
        all.sort((x, y) -> ((String) ((Map<?, ?>) x).get("id")).compareTo((String) ((Map<?, ?>) y).get("id")));
        same(Json.write(all), want, "merged as Python does");
        same(a.merge(open("merge0.sealed", keys), false), 0, "nothing new in an old list");
    }

    static void inside(String text, boolean good) throws Exception { inside(text, good ? null : What.NEWER_LIST); }

    static Sites inside(String text, What wrong) throws Exception {
        byte[] raw = copy(KEY, 1, text);
        if (wrong == null) {
            Sites s = Sites.open(Sites.Head.read(raw), KEY);
            same(s.shown().size(), 1, "inside");
            return s;
        }
        trouble(wrong, () -> Sites.open(Sites.Head.read(raw), KEY));
        trouble(wrong, () -> Sites.carried(packed(zip(utf8(text.replace('\'', '"')))), KEY));
        return null;
    }

    /** A saved copy with this inside, sealed properly. */
    static byte[] copy(List<Branch> keys, int generation, String text) {
        byte[] sealed = Aead.seal(Passwords.listKey(keys), new byte[12], utf8(Sites.KIND + "|0|" + generation),
            utf8(text.replace('\'', '"')));
        return utf8("{\"kind\":\"" + Sites.KIND + "\",\"identity\":0,\"generation\":" + generation
            + ",\"nonce\":\"" + "00".repeat(12) + "\",\"sealed\":\""
            + java.util.Base64.getEncoder().encodeToString(sealed) + "\"}");
    }

    /** A list as the device carries it, with this inside. */
    static byte[] packed(byte[] plain) { return carried(KEY, 1, plain); }

    static byte[] carried(List<Branch> keys, int generation, byte[] plain) {
        byte[] nonce = new byte[12];
        return Bytes.join(utf8("AKL1"), ByteBuffer.allocate(4).putInt(generation).array(), nonce,
            Aead.seal(Passwords.listKey(keys), nonce, utf8("allodial-key carried list 1|0|" + generation), plain));
    }

    static byte[] zip(byte[] text) throws IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        try (OutputStream z = new java.util.zip.DeflaterOutputStream(out)) { z.write(text); }
        return out.toByteArray();
    }

    static void carrying() throws Exception {
        for (int n : new int[] {1, 3}) {
            List<Branch> keys = branches(lines("list" + n + ".keys").get(2));
            byte[] raw = file("list" + n + ".carried");
            same(Sites.carriedGeneration(raw), 2, "the key it needs");
            String want = new String(file("list" + n + ".json"), StandardCharsets.UTF_8);
            same(json(Sites.carried(raw, keys)), want, "a carried list from Python");
            trouble(What.SEALED_OTHERWISE, () -> Sites.carried(raw, branches(lines("list" + n + ".keys").get(1))));
            for (int i = 0; i < raw.length; i += i < 40 ? 1 : 61) {     // one bit wrong
                byte[] bad = raw.clone();
                bad[i] ^= 1;
                if (Sites.carriedGeneration(bad) >= 0) trouble(What.SEALED_OTHERWISE, () -> Sites.carried(bad, keys));
                else check(i < 8, "no list");
            }
        }
        for (byte[] bad : new byte[][] {{}, utf8("AKL1"), new byte[36], new byte[2048],
            Arrays.copyOf(utf8("AKL1"), 44001),
            Bytes.join(utf8("AKL1"), new byte[] {0, 0, 4, 0}, new byte[100]),
            Bytes.join(utf8("AKL1"), new byte[] {-1, 0, 0, 0}, new byte[100])})
            same(Sites.carriedGeneration(bad), -1, "no list");
        byte[] good = zip(utf8("{\"since\":0,\"sites\":[]}"));
        for (byte[] plain : new byte[][] {good, Arrays.copyOf(good, 512), Arrays.copyOf(good, 1024)})
            check(Sites.carried(packed(plain), KEY).isEmpty(), "an empty one");
        byte[] large = zip(new byte[Sites.SIZE_MAX + 1]);       // 4 kB that unpack to more than is taken
        check(large.length < 5000, "a small one");
        for (byte[] plain : new byte[][] {{}, new byte[512], Arrays.copyOf(good, good.length - 1), large,
            Bytes.join(good, new byte[] {0, 0, 1}), Bytes.join(good, good), utf8("{\"since\":0,\"sites\":[]}"),
            zip(utf8("[]")), zip(utf8("{\"since\":0,\"sites\":[{}]}")), zip(new byte[0]), zip(new byte[] {-1})})
            trouble(What.NEWER_LIST, () -> Sites.carried(packed(plain), KEY));

        // changed apart in two places
        List<Branch> keys = branches(lines("list1.keys").get(2));
        int differ = 0;
        for (int i = 0; i < 40; i++) {
            byte[] a = file("apart" + i + "a.carried"), b = file("apart" + i + "b.carried");
            Sites left = Sites.carried(a, keys), right = Sites.carried(b, keys);
            int n = left.merge(right, false);
            List<String> want = lines("apart" + i + ".json");
            same(n + " " + json(left), want.get(0) + " " + want.get(1), "merged as Python does");
            Sites mine = Sites.carried(a, keys);
            n = mine.merge(right, true);
            same(n + " " + json(mine), want.get(2) + " " + want.get(3), "and from an earlier key");
            right.merge(left, false);
            if (!json(left).equals(json(right))) differ++;
            want = lines("could" + i + ".json");
            Sites.Now now = new Sites.Now(2, keys, List.of(unhex(want.get(0))));
            for (int j = 1; j < want.size(); j += 3) {
                String id = want.get(j);
                Sites told = Sites.carried(a, keys);
                told.merge(Sites.carried(b, keys), false);
                List<Sites.How> could = told.couldBe(id, now, List.of(), 60);
                List<Object> all = new ArrayList<>();
                for (Sites.How h : could) all.add(h.json());
                same(Json.write(all), want.get(j + 1), "what a password could be");
                told.settle(id, could.get(could.size() / 3));
                same(json(told).replaceFirst("(\"id\":\"" + id + "\".*?\"changed\":)[0-9]+", "$10"), want.get(j + 2), "and which it is");
            }
        }
        same(differ, 0, "lists that are not the same after merging");
    }

    static void changes() throws Exception {
        Sites s = new Sites();
        Sites.Entry a = s.add("a.example", now(0), "", false), b = s.add("a.example", now(0), "two", true);
        same(b.now.number, 1, "a second account has its own number");
        trouble(What.IN_LIST, () -> s.add("a.example", now(0), " ", false));
        trouble(What.LOGIN_LONG, () -> s.add("b.example", now(0), "x".repeat(101), false));
        trouble(What.LOGIN_LONG, () -> s.add("b.example", now(0), "a\u202eb", false));
        trouble(What.NOT_A_SITE, () -> s.add("B.example", now(0), "", false));
        Sites.Entry c = s.change(a.id, now(1), false, Style.PLAIN);
        same(c.now.number, 2, "next number");
        same(c.before, a.now, "the one it has");
        check(c.changed > a.changed, "later");
        trouble(What.CHANGING, () -> s.change(a.id, now(1), false, Style.PLAIN));
        same(s.undo(a.id).now, a.now, "undone");
        same(s.change(a.id, now(1), false, Style.PLAIN).now.number, 3, "somebody may have seen the undone one");
        same(s.done(a.id).before, null, "done");
        s.remove(a.id);
        same(s.shown().size(), 1, "removed");
        trouble(What.GONE, () -> s.done(a.id));
        same(s.add("a.example", now(1), "", false).now.number, 4, "no number twice");
        for (int i = 5; i < 1024; i++) {
            s.change(b.id, now(1), true, Style.LONG);
            s.done(b.id);
        }
        same(s.get(b.id).now.number, 1023, "the last number");
        check(s.change(b.id, now(1), true, Style.LONG).now.number < 1023, "then any that is free");
        s.done(b.id);

        // a seed is replaced.  What was made with it is known by its mark, whoever hears of it first
        Sites pc = new Sites();
        Sites.Now was = now(1), is = new Sites.Now(2, keyOf(2), List.of(mark(5)));
        Sites.Entry x = pc.add("x.example", was, "", true), y = pc.add("y.example", was, "", false);
        check(!x.isOld(was) && !y.isOld(was) && x.isOld(is) && y.isOld(is), "old and new");
        check(!pc.change(x.id, is, true, Style.LONG).isOld(is), "a new one");
        // the same number, of other seeds
        check(pc.change(y.id, new Sites.Now(1, KEY, List.of(mark(5))), false, Style.LONG).isOld(was), "another key");
        // of a key made from fewer seeds it cannot be told, and from more it is as it was
        Sites.Now more = new Sites.Now(1, List.of(keyOf(1).get(0), KEY.get(0)), List.of(mark(1), mark(2)));
        Sites.Entry z = pc.add("z.example", more, "", true);
        check(!z.isOld(was) && !x.isOld(more), "seeds that were added");
        check(z.isOld(is), "another device, with fewer");
    }

    // -- codes

    static void codes() throws Exception {
        List<String> texts = new ArrayList<>();
        for (String l : lines("codes.txt")) texts.add(new String(unhex(l), StandardCharsets.US_ASCII));
        check(texts.size() > 20, "several codes");
        Collections.shuffle(texts, new Random(3));
        Pieces p = new Pieces();
        for (int i = 0; i < texts.size(); i++) {
            same(p.take("https://shop.example"), Pieces.Heard.NOT_OURS, "something else");
            same(p.take(texts.get(i)), i + 1 < texts.size() ? Pieces.Heard.NEW : Pieces.Heard.WHOLE, "a piece");
            same(p.take(texts.get(i)), i + 1 < texts.size() ? Pieces.Heard.KNOWN : Pieces.Heard.WHOLE, "again");
            same(p.found(), i + 1, "found");
        }
        check(Arrays.equals(p.whole(), file("list1.sealed")), "whole");

        String[] t = {"AK1:1/2:", "AK1:2/2:"};
        String name = Bytes.hex(Bytes.sha256(utf8("onetwo"))).substring(0, 8);
        for (String bad : new String[] {"", "AK1:", "AK1:0/2:" + name + ":x", "AK1:3/2:" + name + ":x", "AK1:1/2001:"
            + name + ":x", "AK1:1/99999:" + name + ":x",
            "AK1:01/2:" + name + ":x", "AK1:-1/2:" + name + ":x", "AK1:1/0:" + name + ":x", "AK1:1/2:"
                + name.substring(1) + ":x", "AK1:1/2:ABCDEF12:x",
            "AK1:1/2:" + name + ":", "AK1:1/2:" + name + ":" + "x".repeat(701), "AK1:1/2:" + name + ":\u00e9",
                "AK2:1/2:" + name + ":x", "ak1:1/2:" + name + ":x",
            "AK1:1/2:" + name + ":x\u0000", " AK1:1/2:" + name + ":x", "AK1:9999999999/2:" + name + ":x"}) {
            Pieces q = new Pieces();
            q.take(t[0] + name + ":one");
            same(q.take(bad), Pieces.Heard.NOT_OURS, bad);
            same(q.take(t[1] + name + ":two"), Pieces.Heard.WHOLE, "undisturbed by " + bad);
        }
        Pieces q = new Pieces();
        q.take("AK1:1/3:" + name + ":one");         // lies about how many there are: cannot get in the way for good
        same(q.take(t[0] + name + ":one"), Pieces.Heard.NEW, "starts over");
        same(q.count(), 2, "count");
        same(q.take(t[1] + name + ":two"), Pieces.Heard.WHOLE, "whole");
        q = new Pieces();
        q.take(t[0] + name + ":ONE");
        same(q.take(t[1] + name + ":two"), Pieces.Heard.DAMAGED, "a wrong piece");
        same(q.whole(), null, "nothing");
        q.take(t[0] + name + ":one");
        same(q.take(t[1] + name + ":two"), Pieces.Heard.WHOLE, "and then the right ones");
        q.take("AK1:1/2:00000000:other");
        same(q.whole(), null, "another text starts over");

        // from pictures
        p = new Pieces();
        List<Path> pictures = new ArrayList<>();
        try (java.util.stream.Stream<Path> s = Files.list(files.resolve("codes"))) { s.sorted().forEach(pictures::add); }
        for (Path f : pictures) {
            byte[] b = Files.readAllBytes(f);
            int size = ByteBuffer.wrap(b).getInt();
            byte[] text = Native.readCode(Arrays.copyOfRange(b, 4, b.length), size, size);
            check(text != null, "a code is read");
            p.take(new String(text, StandardCharsets.ISO_8859_1));
        }
        check(Arrays.equals(p.whole(), file("list1.sealed")), "whole from pictures");
        Random r = new Random(5);
        for (int i = 0; i < 200; i++) {         // anything a camera may show
            byte[] b = new byte[640 * 480];
            r.nextBytes(b);
            if (i % 2 == 0) for (int k = 0; k < b.length; k++) b[k] = (byte) (b[k / 8 * 8] > 0 ? 255 : 0);
            Native.readCode(b, 640, 480);
        }
        check(Native.readCode(new byte[10], 640, 480) == null && Native.readCode(new byte[1], -1, -1) == null
            && Native.readCode(new byte[1 << 20], 1281, 100) == null && Native.readCode(null, 0, 0) == null, "sizes");
    }

    static void pairing() throws Exception {
        String good = "{\"kind\":\"allodial-key pairing 1\",\"id\":\"" + "ab".repeat(16) + "\",\"secret\":\""
            + "cd".repeat(32)
            + "\",\"names\":{\"" + "ab".repeat(16) + "\":\"J\\u00fcrgen's\"},\"generation\":3}";
        Pairing p = Pairing.read(utf8(good));
        check(p.generation == 3 && Bytes.hex(p.id).equals("ab".repeat(16))
            && Bytes.hex(p.secret).equals("cd".repeat(32)), "pairing");
        for (String[] c : new String[][] {{"pairing 1", "pairing 2"}, {"cdcd", "cd"}, {"cdcd", "xxcd"}, {"abab", "ab"},
            {":3", ":1024"}, {":3", ":\"3\""},
            {":3}", ":3"}, {"\"secret\"", "\"x\""}, {"\"names\":{", "\"names\":[{"}, {"cdcd", "\uff11\uff11cd"}}) {
            check(good.contains(c[0]), c[0]);
            trouble(What.NOT_A_PAIRING, () -> Pairing.read(utf8(good.replaceFirst(java.util.regex.Pattern.quote(c[0]),
                java.util.regex.Matcher.quoteReplacement(c[1])))));
        }
        trouble(What.NOT_A_PAIRING, () -> Pairing.read(file("list1.sealed")));
        Keep k = Keep.of(p);
        same(k.missing(), 3, "the key to ask for");
        trouble(What.NOT_A_LIST, () -> k.merge(utf8(good)));
        trouble(What.KEY_GONE, () -> k.merge(file("list1.sealed")));
        Keep again = Keep.read(k.secrets());
        check(Arrays.equals(again.secrets(), k.secrets()) && !again.hasKey(), "kept");
        for (int i = 0; i < k.secrets().length; i++) {
            int at = i;
            trouble(What.INSIDE, () -> Keep.read(Arrays.copyOf(k.secrets(), at)));
        }
    }

    // -- without a device

    static List<String> list;

    static int[] places(String words) {
        return java.util.Arrays.stream(words.split(" ")).mapToInt(list::indexOf).toArray();
    }

    static String packed(List<Branch> key) {
        StringBuilder s = new StringBuilder();
        for (Branch b : key) s.append(Bytes.hex(b.chain)).append(Bytes.hex(b.key));
        return s.toString();
    }

    static void words(Path file) throws Exception {
        list = Seed.list(Files.readAllBytes(file));
        for (String l : lines("words.txt")) {
            String[] w = l.split("\\|");
            int[] at = places(w[0]);
            int g = Integer.parseInt(w[1]);
            try (Seed s = Seed.of(at, list)) {
                same(packed(s.everyday(g)), w[2].replaceAll("[^0-9a-f]", ""), "the everyday key of " + w[0]);
                same(Bytes.hex(s.marks().now.get(0)), w[3], "the mark of " + w[0]);
                Keep k = Keep.of(s, g);
                check(k.hasKey() && !k.hasDevice() && k.generation() == g && k.missing() == -1 && k.unkept(), "a phone of its own");
                k.startEmpty();
                Keep again = Keep.read(k.secrets());
                check(Arrays.equals(again.secrets(), k.secrets()) && !again.hasDevice(), "kept");
                trouble(What.NO_DEVICE, () -> again.unlock(null, () -> { }));

                // Drive hears that this seed was on a phone
                byte[] five = new byte[32];
                five[31] = 5;
                byte[] to = Native.point(five, new byte[32]);
                byte[] raw = k.answer(Errand.read(Errand.DRIVE, 1, "key", to, null, null)), at33 = Arrays.copyOfRange(raw, 1, 34);
                byte[] seal = Bytes.tagged("authority/v0/key-answer-1", Native.shared(five, at33, new byte[32]), to, at33, Bytes.ascii(Errand.NAME));
                byte[] plain = Aead.open(seal, new byte[12], new byte[0], Arrays.copyOfRange(raw, 34, raw.length));
                same(Bytes.hex(Arrays.copyOf(plain, 10)), "01" + w[3] + "01", "its mark, and where it was");

                // the same seed on a device later, which only knows that it was typed in: the phone still knows better
                Object mark = s.marks().now.get(0);
                Device typed = new Device(new Fake(m -> new Object[] {map("id", m.get("id"), "result", "authority_get_keyset".equals(m.get("method"))
                    ? map("slots", 1, "marks", List.of(mark), "old", List.of(), "old_marks", List.of(), "origins", new byte[] {2})
                    : map("chain_code", new byte[32], "privkey", mark32(1)))}));
                again.pair(pairing(g));
                again.fetchGiven(typed, Errand.read(Errand.DRIVE, 1, "key", to, new int[] {g == 0 ? 1 : g - 1}, null), true);
                check(again.hasDevice(), "a device now");
                raw = again.answer(Errand.read(Errand.DRIVE, 1, "key", to, null, null));
                at33 = Arrays.copyOfRange(raw, 1, 34);
                seal = Bytes.tagged("authority/v0/key-answer-1", Native.shared(five, at33, new byte[32]), to, at33, Bytes.ascii(Errand.NAME));
                plain = Aead.open(seal, new byte[12], new byte[0], Arrays.copyOfRange(raw, 34, raw.length));
                same(Bytes.hex(Arrays.copyOf(plain, 10)), "01" + w[3] + "01", "where it was");
            }
            // any other word in one place, but for the few that fit by chance
            int fit = 0;
            for (int i = 0; i < 64; i++) {
                int[] other = at.clone();
                other[i % at.length] = (other[i % at.length] + 1 + i) % 2048;
                if (Seed.fit(other)) fit++;
            }
            check(fit < 32, "the check of the words");
            trouble(What.WORDS_MISSING, () -> Seed.of(Arrays.copyOf(at, at.length - 1), list));
        }
        trouble(What.WORDS_MISSING, () -> Seed.of(new int[0], list));
        trouble(What.WORDS_MISSING, () -> Seed.of(new int[27], list));
        trouble(What.WORDS_WRONG, () -> Seed.of(new int[12], list));    // "abandon" throughout: the last has to be "about"
        // an earlier key from the same words, and not from others
        String[] w = lines("brought.txt").toArray(new String[0]);
        Keep k = Keep.of(Brought.read(file("brought.json")).open("ABCDEFGH2345"));
        Sites.How how = k.sites().shown().get(0).now;
        Keep late;
        try (Seed s = Seed.of(places(w[1]), list)) {
            late = Keep.of(s, 2);
            late.startEmpty();
            late.merge(k.sealedList());
            Trouble.NeedsKey need = needs(() -> late.password("old.example", how(late, "old.example")));
            try (Seed other = Seed.of(places(lines("words.txt").get(0).split("\\|")[0]), list)) {
                trouble(What.WORDS_OTHER, () -> late.fetchKey(other, need, null));
            }
            late.fetchKey(s, need, null);
        }
        same(late.password("old.example", how(late, "old.example")), w[4], "with the earlier key");
        check(how != null && late.generation() == 2, "the one in use stays");
    }

    static Sites.How how(Keep k, String site) {
        for (Sites.Entry e : k.sites().shown()) if (e.site.equals(site)) return e.now;
        throw new IllegalStateException(site);
    }

    static void brought() throws Exception {
        String[] w = lines("brought.txt").toArray(new String[0]);
        String text = new String(file("brought.json"), java.nio.charset.StandardCharsets.UTF_8);
        same(w[0], "True", "the list is in it");
        Brought code = Brought.read(file("brought.json"));
        for (String typed : new String[] {"ABCD EFGH 2345", "abcdefgh2345", " abcd-efgh-2345\n"}) {
            Keep k = Keep.of(code.open(typed));
            check(!k.hasDevice() && k.generation() == 2 && k.unkept(), "a phone of its own");
            same(k.password("old.example", how(k, "old.example")), w[4], "with the earlier key");
            same(k.password("shop.example", how(k, "shop.example")), w[5], "with the one in use");
            Keep again = Keep.read(k.secrets());
            again.load(k.sealedList());
            same(again.password("old.example", how(again, "old.example")), w[4], "after it was kept");
            // once more on the same phone: nothing new, and nothing twice
            byte[] before = k.secrets();
            same(k.bring(code.open(typed)), 0, "the same list");
            check(Arrays.equals(before, k.secrets()), "the same keys");
        }
        for (String typed : new String[] {"ABCD EFGH 2346", "ABCD EFGH 234", "ABCD EFGH 23455", "", "ABCD EFGH 234I", "ABCD EFGH 2340",
            "ABCD\u0130EFGH2345"}) trouble(What.CHARACTERS, () -> code.open(typed));
        check(Brought.read(utf8("{\"kind\":\"allodial-key pairing 1\"}")) == null, "a code of the other kind");
        check(Brought.read(file("list1.sealed")) == null, "a list is none either");
        trouble(What.NOT_A_PAIRING, () -> Brought.read(utf8("x")));
        // nothing outside of the seal can be changed, and no phone is kept busy for hours
        String salt = text.replaceAll(".*\"salt\":\"([0-9a-f]+)\".*", "$1"), rounds = "\"rounds\":300000";
        check(text.contains(rounds), "the rounds");
        for (String[] c : new String[][] {{salt, "00" + salt.substring(2)}, {rounds, "\"rounds\":300001"}, {"\"list\":\"", "\"list\":\"AAAA"}})
            trouble(What.CHARACTERS, () -> Brought.read(utf8(text.replace(c[0], c[1]))).open("ABCDEFGH2345"));
        for (String[] c : new String[][] {{salt, salt.substring(2)}, {rounds, "\"rounds\":1"}, {rounds, "\"rounds\":5000001"}, {"\"list\"", "\"x\""}})
            trouble(What.NOT_A_PAIRING, () -> Brought.read(utf8(text.replace(c[0], c[1]))));
        // a phone that has another key, or a newer one
        try (Seed other = Seed.of(places(lines("words.txt").get(0).split("\\|")[0]), list)) {
            Keep k = Keep.of(other, 0);
            byte[] before = k.secrets();
            trouble(What.OTHER_CODE, () -> k.bring(code.open("ABCDEFGH2345")));
            check(Arrays.equals(before, k.secrets()), "nothing was taken");
        }
        try (Seed s = Seed.of(places(w[1]), list)) {
            trouble(What.OLD_CODE, () -> Keep.of(s, 3).bring(code.open("ABCDEFGH2345")));
            Keep k = Keep.of(s, 1);
            k.startEmpty();
            k.add("mine.example", "", false);
            check(k.bring(code.open("ABCDEFGH2345")) == 2 && k.generation() == 2 && k.sites().shown().size() == 3, "a newer key");
            k.password("mine.example", how(k, "mine.example"));
        }
    }

    // -- what another app of ours asks

    static byte[] request(String method, Object... params) { return Cbor.encode(map("method", method, "params", map(params))); }

    /** A device with the first n of the seeds that python_side.py has. */
    static Device real(int n) throws IOException { return real(n, new byte[n]); }

    static Device real(int n, byte[] origins) throws IOException {
        List<String> keys = lines("list" + n + ".keys");
        List<Object> marks = new ArrayList<>();
        for (String m : lines("marks.txt").subList(0, n)) marks.add(unhex(m));
        Carrier list = new Carrier();
        return new Device(new Fake(m -> {
            Object r;
            if (((String) m.get("method")).endsWith("_list")) return new Object[] {list.reply(m)};
            if ("authority_get_keyset".equals(m.get("method"))) {
                r = map("slots", n, "threshold", 1, "marks", marks, "old", List.of(), "old_marks", List.of(), "origins", origins.clone());
            } else {
                List<Object> all = new ArrayList<>();
                for (Branch b : branches(keys.get(((Long) ((Map<?, ?>) m.get("params")).get("generation")).intValue()))) all.add(List.of(b.chain, b.key));
                r = map("branches", all);
            }
            return new Object[] {map("id", m.get("id"), "result", r)};
        }));
    }

    static final java.math.BigInteger N = new java.math.BigInteger("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16);

    static byte[] number(java.math.BigInteger n) {
        byte[] raw = n.mod(N).toByteArray(), out = new byte[32];
        int from = Math.max(0, raw.length - 32), length = raw.length - from;
        System.arraycopy(raw, from, out, 32 - length, length);
        return out;
    }

    static byte[] x(byte[] point) { return Arrays.copyOfRange(point, 1, 33); }

    static byte[] pointOf(java.math.BigInteger secret) { return Native.point(number(secret), new byte[32]); }

    /** As the device signs, with a small number for a secret.  `random`: the phone's part of the nonce. */
    static byte[] curveSigned(int secret, java.math.BigInteger k, byte[] random, byte[] hash) {
        java.math.BigInteger d = java.math.BigInteger.valueOf(secret);
        if (random != null) k = k.add(new java.math.BigInteger(1, Bytes.tagged("s2c/schnorr/point", pointOf(k), random))).mod(N);
        if (pointOf(d)[0] == 3) d = N.subtract(d);
        if (pointOf(k)[0] == 3) k = N.subtract(k);
        byte[] at = x(pointOf(k)), e = Bytes.tagged("BIP0340/challenge", at, x(pointOf(d)), hash);
        return Bytes.join(at, number(k.add(new java.math.BigInteger(1, e).multiply(d))));
    }

    /** The way a device can cheat, or fail, in the exchange of a signature. */
    enum Way { HONEST, OTHER_TEXT, OTHER_HASH, OWN_NONCE, NO_SIGNATURE, BAD_POINT, ONE_SEED_TWICE, FEWER, FEWER_SIGNED, UNPLUGGED }

    /** A device that signs, with one secret for each seed.  Two of these sign unless `seeds` is 1. */
    static Fake signer(int seeds, Way way) {
        java.math.BigInteger[] nonces = new java.math.BigInteger[2];
        byte[][] hash = {null};
        int need = seeds == 1 ? 1 : 2;
        return new Fake(m -> {
            Map<?, ?> p = (Map<?, ?>) m.get("params");
            Object r;
            List<Object> signing = new ArrayList<>(), keys = new ArrayList<>(), made = new ArrayList<>();
            String method = (String) m.get("method");
            switch (method) {
                case "authority_get_keyset":
                    r = map("slots", seeds, "threshold", need, "marks", java.util.Collections.nCopies(seeds, new byte[8]), "old", List.of(), "old_marks", List.of());
                    break;
                case "authority_sign": case "authority_replace":
                    byte[] context = Bytes.ascii((String) p.get("context")), length = {(byte) context.length}, everyday = x(pointOf(java.math.BigInteger.valueOf(99))), half = Bytes.tagged("half");
                    boolean text = method.equals("authority_sign");
                    hash[0] = text ? Bytes.tagged("authority/v0/message", length, context, Bytes.ascii(way == Way.OTHER_TEXT ? "I owe you" : (String) p.get("message")))
                        : Bytes.tagged("authority/v0/replace", length, context, java.nio.ByteBuffer.allocate(4).putInt(((Long) p.get("generation")).intValue()).array(), everyday, half);
                    for (int i = 0; i < need; i++) {
                        nonces[i] = java.math.BigInteger.valueOf(1000 + i);
                        signing.add(List.of(way == Way.BAD_POINT ? new byte[33] : pointOf(nonces[i]), new byte[16]));
                        keys.add(List.of(x(pointOf(java.math.BigInteger.valueOf(way == Way.ONE_SEED_TWICE ? 7 : 7 + i))), new byte[32]));
                    }
                    if (way == Way.FEWER) signing.remove(0);
                    r = text ? map("signing", signing, "keys", keys, "id", hash[0]) : map("signing", signing, "keys", keys, "id", hash[0], "everyday_pubkey", everyday, "everyday_hash", half);
                    break;
                case "authority_signature":
                    if (way == Way.UNPLUGGED) throw new IllegalStateException("unplugged");
                    if (way == Way.OTHER_HASH) hash[0] = new byte[32];
                    for (int i = 0; i < need; i++) {
                        byte[] random = (byte[]) ((List<?>) p.get("ae_host_entropies")).get(i);
                        made.add(way == Way.NO_SIGNATURE ? new byte[64] : curveSigned(7 + i, nonces[i], way == Way.OWN_NONCE ? null : random, hash[0]));
                    }
                    if (way == Way.FEWER_SIGNED) made.remove(0);
                    r = map("signatures", made, "hash_signature_parts", 9);
                    break;
                default:        // it waits for the signatures made of hashes to be fetched
                    return new Object[] {map("id", m.get("id"), "error", map("code", -32001, "message", "Expecting 'authority_hash_signature'"))};
            }
            return new Object[] {map("id", m.get("id"), "result", r)};
        });
    }

    static List<Object> randoms(int n) {
        List<Object> out = new ArrayList<>();
        for (int i = 0; i < n; i++) out.add(Branch.random());
        return out;
    }

    static final long CHAT = 67726584;
    static final String BEN = "chat/ben/3sz27b3v", PROVE = "Prove that it is you. About: \"the new account number\". Code 5AAQ-E3WQ-9RLB";

    static Errand prove(String text, List<Object> randoms) throws Trouble {
        return Errand.read(Errand.MESSAGES, 1, "device", null, null, request("authority_sign", "wallet", CHAT, "context", BEN, "message", text, "entropies", randoms));
    }

    static Errand replaced(String context, int generation, List<Object> randoms) throws Trouble {
        return Errand.read(Errand.MESSAGES, 1, "device", null, null, request("authority_replace", "wallet", CHAT, "context", context, "generation", generation,
            "entropies", randoms));
    }

    static boolean heard(Fake line, String method) {
        for (Map<?, ?> m : line.asked) if (method.equals(m.get("method"))) return true;
        return false;
    }

    /** Only what this app can read is signed, and it is what it shows. */
    static void statements() throws Exception {
        Errand e = prove(PROVE, randoms(1));
        same(e.statement.contact + "|" + e.statement.about + "|" + e.statement.code + "|" + e.statement.isReplace(), "ben|the new account number|5AAQ-E3WQ-9RLB|false", "shown");
        Fake line = signer(1, Way.HONEST);
        e.ask(new Device(line), new Asked(files.resolve("asked-text").toFile()));
        Map<?, ?> p = new java.util.HashMap<>((Map<?, ?>) line.asked.get(1).get("params"));
        check(p.remove("ae_host_commitments") != null, "committed to");
        same(p, map("wallet", CHAT, "context", BEN, "message", PROVE), "the device gets that and nothing more");
        prove("Prove that it is you. About: \"\". Code 2222-2222-2222", randoms(1));
        same(replaced("chat/3sz27b3v", 4, randoms(1)).statement.contact, "chat/3sz27b3v", "without a name");
        same(replaced(BEN, 4, randoms(1)).statement.generation, 4, "the number");
        String a = "Prove that it is you. About: \"";
        for (String text : new String[] {"", "hello", "sign in challenge " + "ab".repeat(16), "sign up keys", "swap slot 1", "move to", "contact none sequence 3", "chain",
            PROVE + " ", " " + PROVE, PROVE + ".", PROVE + "\n", PROVE.replace("5AAQ", "5AAO"), PROVE.replace("5AAQ", "5aaq"), PROVE.replace("-9RLB", ""), PROVE.replace("the new", "the  new"),
            PROVE.replace("the new", " the new"), a + "x\". Code 5AAQ-E3WQ-9RLB. About: \"y\". Code 5AAQ-E3WQ-9RLB", a + "\u202e\". Code 5AAQ-E3WQ-9RLB", a + "x".repeat(201) + "\". Code 5AAQ-E3WQ-9RLB",
            "I owe Ben a thousand. " + PROVE}) trouble(What.NOT_FOR_THIS, () -> prove(text, randoms(1)));
        prove(a + "x".repeat(200) + "\". Code 5AAQ-E3WQ-9RLB", randoms(1));
        for (String context : new String[] {"", "chat/", "shop.example", "ssh://me@host", "chat/ben", "chat/ben/", "chat//3sz27b3v", "Chat/ben/3sz27b3v", "chat/Ben/3sz27b3v", "chat/ben/3sz27b3l", "chat/ben/3sz27b31",
            "chat/ben/3sz27b3", "chat/ben/3sz27b3vv", "chat/ben/x/3sz27b3v", "chat/ben-/3sz27b3v", "chat/be--n/3sz27b3v", "chat/be n/3sz27b3v", "chat/ben/3sz27b3v\n", "xchat/ben/3sz27b3v",
            "chat/" + "b".repeat(31) + "/3sz27b3v"}) {
            trouble(What.NOT_FOR_THIS, () -> replaced(context, 4, randoms(1)));
            trouble(What.NOT_FOR_THIS, () -> Errand.read(Errand.MESSAGES, 1, "device", null, null, request("authority_sign", "wallet", CHAT, "context", context, "message", PROVE,
                "entropies", randoms(1))));
        }
        replaced("chat/" + "b".repeat(30) + "/3sz27b3v", 4, randoms(1));
    }

    /** What is not what the phone showed, or not signed as it has to be, never gets to Messages. */
    static void signatures() throws Exception {
        for (int seeds : new int[] {1, 3}) for (Way way : Way.values()) for (boolean replace : new boolean[] {false, true}) {
            if (way == Way.OTHER_TEXT && replace || way == Way.ONE_SEED_TWICE && seeds == 1) continue;
            List<Object> randoms = randoms(seeds == 1 ? 1 : 2);
            Fake line = signer(seeds, way);
            Path file = files.resolve("asked-" + seeds + way + replace);
            Errand e = replace ? replaced(BEN, 4, randoms) : prove(PROVE, randoms);
            if (way != Way.HONEST) {
                boolean signature = way == Way.OTHER_TEXT || way == Way.OTHER_HASH || way == Way.OWN_NONCE || way == Way.NO_SIGNATURE;
                if (way == Way.UNPLUGGED) {
                    try {
                        e.ask(new Device(line), new Asked(file.toFile()));
                        check(false, "it was unplugged");
                    } catch (IllegalStateException x) {
                    }
                } else {
                    trouble(signature ? What.BAD_SIGNATURE : What.BAD_ANSWER, () -> e.ask(new Device(line), new Asked(file.toFile())));
                }
                same(heard(line, "authority_signature"), way != Way.OTHER_TEXT && way != Way.BAD_POINT && way != Way.ONE_SEED_TWICE && way != Way.FEWER, "the random numbers: " + way);
                same(line.asked.get(line.asked.size() - 1).get("method"), "cancel", "it is told to stop: " + way);
                if (replace) replaced(BEN, 4, randoms(1)).check(new Asked(file.toFile()));       // it was not signed
                continue;
            }
            byte[] answer = e.ask(new Device(line), new Asked(file.toFile()));
            Map<?, ?> got = (Map<?, ?>) Cbor.decode(Arrays.copyOfRange(answer, 2 + 9 * seeds, answer.length));
            same(got.keySet(), replace ? java.util.Set.of("signatures", "everyday_pubkey", "everyday_hash") : java.util.Set.of("signatures"), "what Messages gets");
            List<?> all = (List<?>) got.get("signatures");
            same(all.size(), randoms.size(), "one for each");
            for (Object one : all) check(((List<?>) one).size() == 3 && ((byte[]) ((List<?>) one).get(0)).length == 32 && ((byte[]) ((List<?>) one).get(1)).length == 33
                && ((byte[]) ((List<?>) one).get(2)).length == 64, "key, commitment, signature");
            Map<?, ?> p = (Map<?, ?>) line.asked.get(1).get("params");
            check(!p.containsKey("entropies") && !p.containsKey("ae_host_entropies"), "the random numbers come later");
            same(Bytes.hex((byte[]) ((List<?>) p.get("ae_host_commitments")).get(0)), Bytes.hex(Bytes.tagged("s2c/schnorr/data", (byte[]) randoms.get(0))), "committed to");
            check(!heard(line, "authority_hash_signature"), "what nobody checks is not fetched");
        }
    }

    /** A random number is for one request, and an older everyday key never takes the place of a newer one. */
    static void once() throws Exception {
        java.io.File file = files.resolve("asked").toFile();
        List<Object> one = randoms(1), other = randoms(1);
        String text = PROVE.replace("number", "address");
        Fake line = signer(1, Way.HONEST);
        prove(PROVE, one).ask(new Device(line), new Asked(file));
        int n = line.asked.size();
        for (Errand e : new Errand[] {prove(text, one), replaced(BEN, 4, one)}) {
            trouble(What.USED_RANDOM, () -> e.check(new Asked(file)));       // also after the app was closed
            trouble(What.USED_RANDOM, () -> e.ask(new Device(line), new Asked(file)));
        }
        for (Map<?, ?> m : line.asked.subList(n, line.asked.size())) same(m.get("method"), "authority_get_keyset", "the device hears nothing of it");
        prove(PROVE, one).ask(new Device(signer(1, Way.HONEST)), new Asked(file));       // the same once more
        prove(text, other).ask(new Device(signer(1, Way.HONEST)), new Asked(file));

        // also if it was never signed: the device has heard the number
        List<Object> lost = randoms(1);
        trouble(What.BAD_SIGNATURE, () -> prove(PROVE, lost).ask(new Device(signer(1, Way.OWN_NONCE)), new Asked(file)));
        trouble(What.USED_RANDOM, () -> prove(text, lost).check(new Asked(file)));

        // one for each seed that signs, all different.  How many sign, the device says
        List<Object> two = randoms(2), same = List.of(one.get(0), ((byte[]) one.get(0)).clone());
        for (List<Object> bad : List.of(List.<Object>of(), same, List.<Object>of(new byte[31]), List.<Object>of("x"), randoms(16)))
            trouble(What.NOT_FOR_THIS, () -> prove(PROVE, bad));
        for (int seeds : new int[] {1, 3}) for (int k = 1; k < 4; k++) {
            Fake some = signer(seeds, Way.HONEST);
            Errand e = prove(PROVE, randoms(k));
            if (k == (seeds == 1 ? 1 : 2)) {
                e.ask(new Device(some), new Asked(file));
            } else {
                trouble(What.SIGNERS, () -> e.ask(new Device(some), new Asked(file)));
                same(some.asked.size(), 1, "nothing is asked for");
            }
        }
        trouble(What.USED_RANDOM, () -> prove(PROVE, List.of(two.get(0), one.get(0))).check(new Asked(file)));        // one of them is enough

        // the number of the everyday key goes up only, for each contact
        List<Object> five = randoms(1);
        replaced(BEN, 5, five).ask(new Device(signer(1, Way.HONEST)), new Asked(file));
        for (int g : new int[] {0, 4, 5}) trouble(What.OLD_NUMBER, () -> replaced(BEN, g, randoms(1)).check(new Asked(file)));
        replaced(BEN, 5, five).ask(new Device(signer(1, Way.HONEST)), new Asked(file));      // the answer was lost on the way
        replaced("chat/ana/3sz27b3v", 1, randoms(1)).ask(new Device(signer(1, Way.HONEST)), new Asked(file));
        replaced(BEN, 6, randoms(1)).ask(new Device(signer(1, Way.HONEST)), new Asked(file));
        trouble(What.OLD_NUMBER, () -> replaced(BEN, 5, five).check(new Asked(file)));

        // the file names nobody, and a line that was cut short takes nothing else with it
        String all = new String(Files.readAllBytes(file.toPath()), java.nio.charset.StandardCharsets.US_ASCII);
        check(!all.contains("ben") && !all.contains("chat") && !all.contains("account") && !all.contains(Bytes.hex((byte[]) one.get(0))), "only hashes");
        Files.write(file.toPath(), Bytes.ascii(all.substring(0, all.length() - 3)));       // the 6 of Ben
        replaced(BEN, 6, randoms(1)).ask(new Device(signer(1, Way.HONEST)), new Asked(file));
        trouble(What.OLD_NUMBER, () -> replaced(BEN, 6, randoms(1)).check(new Asked(file)));
        trouble(What.USED_RANDOM, () -> prove(text, one).check(new Asked(file)));
        java.io.File folder = files.toFile();
        trouble(What.INSIDE, () -> new Asked(folder));       // what cannot be read stops it
    }

    static Object app(long wallet, long generation, int signers, Object... more) {
        List<Object> keys = new ArrayList<>();
        for (int i = 0; i < signers; i++) keys.add(List.of(new byte[32], pointOf(java.math.BigInteger.valueOf(7 + i)), new byte[32]));
        Map<String, Object> m = new java.util.LinkedHashMap<>(map("wallet", wallet, "generation", generation, "keys", keys));
        m.putAll(map(more));
        return m;
    }

    static Errand many(Object names, Object wallets, Object random, Object signers, Object... more) throws Trouble {
        Map<String, Object> p = new java.util.LinkedHashMap<>(map("names", names, "wallets", wallets, "random", random, "signers", signers));
        p.putAll(map(more));
        return Errand.read(Errand.DRIVE, 1, "device", null, null, Cbor.encode(map("method", "authority_replace_many", "params", p)));
    }

    /** What may be asked for many contacts at once.  The signatures are in OnDevice.java. */
    static void manyContacts(Path repo) throws Exception {
        List<Object> ana = List.of("ana/3sz27b3v", 1L), ben = List.of("ben/3sz27b3v", 3L), one = List.of(1L);
        List<Object> chat = List.of(app(Many.CHAT, 2, 1)), both = List.of(app(Many.CHAT, 2, 1), app(Many.PAY, 9, 1));
        byte[] random = new byte[32];
        Errand e = many(List.of(ana, ben), both, random, one);
        same(e.many.names, List.of("ana/3sz27b3v", "ben/3sz27b3v"), "the names");
        same(e.many.contacts(), map("chat/ana/3sz27b3v", 2, "chat/ben/3sz27b3v", 2, "pay/ben/3sz27b3v", 9), "who hears of which key");
        Map<String, Object> last = map("name", "ben/3sz27b3v", "generation", 4L, "key", new byte[64], "slot", 1L, "signature", new byte[64]);
        many(List.of(ana), List.of(app(Many.CHAT, 12, 1, "last", last)), random, one);
        many(List.of(List.of("3sz27b3v", 1L)), chat, random, one);
        for (Object names : new Object[] {List.of(), List.of(ben, ana), List.of(ana, ana), List.of(List.of("ana/3sz27b3v", 0L)), List.of(List.of("ana/3sz27b3v", 8L)),
            List.of(List.of("chat/ana/3sz27b3v", 1L)), List.of(List.of("Ana/3sz27b3v", 1L)), List.of(List.of("ana/3sz27b3l", 1L)), List.of(List.of("shop.example", 1L)),
            List.of(List.of("a".repeat(31) + "/3sz27b3v", 1L)), List.of(List.of("ana/3sz27b3v", 1L, 1L)), List.of(List.of("ana/3sz27b3v")), List.of("ana"), "ana"})
            trouble(What.NOT_FOR_THIS, () -> many(names, chat, random, one));
        many(List.of(List.of("a".repeat(30) + "/3sz27b3v", 1L)), chat, random, one);
        for (Object wallets : new Object[] {List.of(), both, List.of(app(Many.PAY, 2, 1)), List.of(app(0, 2, 1)), List.of(app(Many.CHAT, 0, 1)), List.of(app(Many.CHAT, 1024, 1)),
            List.of(app(Many.CHAT, 2, 2)), List.of(app(Many.CHAT, 2, 0)), List.of(app(Many.CHAT, 2, 1, "sequence", 1L)), List.of(app(Many.CHAT, 2, 1, "keys", List.of(List.of(random, random, random)))),
            List.of(app(Many.CHAT, 12, 1, "last", "x")), List.of(app(Many.CHAT, 12, 1, "last", map("name", "ben/3sz27b3v"))), "x"})
            trouble(What.NOT_FOR_THIS, () -> many(List.of(ana), wallets, random, one));
        for (Object[] w : new Object[][] {{"generation", 1024L}, {"slot", 0L}, {"slot", 16L}, {"key", new byte[63]}, {"signature", new byte[0]}, {"name", "shop.example"}, {"more", 1L}}) {
            Map<String, Object> other = new java.util.LinkedHashMap<>(last);
            other.put((String) w[0], w[1]);
            trouble(What.NOT_FOR_THIS, () -> many(List.of(ana), List.of(app(Many.CHAT, 12, 1, "last", other)), random, one));
        }
        trouble(What.NOT_FOR_THIS, () -> many(List.of(ana), chat, new byte[31], one));
        for (Object signers : new Object[] {List.of(), List.of(1L, 2L), List.of(0L), List.of(16L), 1L}) trouble(What.NOT_FOR_THIS, () -> many(List.of(ana), chat, random, signers));
        trouble(What.NOT_FOR_THIS, () -> many(List.of(ana), chat, random, one, "move", true));
        trouble(What.NOT_FOR_THIS, () -> many(List.of(ana), chat, random, one, "wallet", Many.CHAT));

        // a move
        List<Object> had = List.of(List.of(1L, List.of(List.of(new byte[32], new byte[32]))));
        Object to = app(Many.CHAT, 1, 2, "sequence", 4L);
        Errand moved = Errand.read(Errand.MESSAGES, 1, "device", null, null, request("authority_replace_many", "names", List.of(ana), "wallets", List.of(to), "random", random,
            "move", true, "threshold", 2, "had", had));
        check(moved.many.isMove() && moved.many.wants() == 1 && !e.many.isMove() && e.many.wants() == 0, "one seed has to be typed in");
        try (Seed s = Seed.of(new int[] {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3}, Seed.list(Files.readAllBytes(repo.resolve("host/authority/bip39-english.txt"))))) {
            trouble(What.WORDS_NOT_OLD, () -> moved.many.type(s));
        }
        Object[][] wrong = {{"move", false}, {"threshold", 3}, {"threshold", 0}, {"had", List.of()}, {"had", "x"}, {"had", List.of(had.get(0), had.get(0))},
            {"had", List.of(List.of(2L, List.of(List.of(random, random))))}, {"had", List.of(List.of(0L, List.of(List.of(random, random))))},
            {"had", List.of(List.of(1L, List.of(List.of(random, new byte[31]))))}, {"old_slots", List.of()}, {"old_slots", List.of(1, 2)}, {"old_slots", List.of(0)}, {"signers", List.of(1)},
            {"wallets", List.of(app(Many.CHAT, 1, 2))}, {"wallets", List.of(app(Many.CHAT, 1, 2, "sequence", 0L))}, {"wallets", List.of(app(Many.CHAT, 1, 2, "sequence", 1L << 21))}};
        for (Object[] w : wrong) {
            Map<String, Object> p = new java.util.LinkedHashMap<>(map("names", List.of(ana), "wallets", List.of(to), "random", random, "move", true, "threshold", 2, "had", had));
            p.put((String) w[0], w[1] instanceof Integer ? (Object) ((Integer) w[1]).longValue() : w[1]);
            trouble(What.NOT_FOR_THIS, () -> Errand.read(Errand.MESSAGES, 1, "device", null, null, Cbor.encode(map("method", "authority_replace_many", "params", p))));
        }

        // after a move the numbers begin again
        Asked asked = new Asked(files.resolve("asked-moved").toFile());
        asked.done(Map.of(BEN, 9), false);
        asked.done(Map.of(BEN, 1), true);
        trouble(What.OLD_NUMBER, () -> new Asked(files.resolve("asked-moved").toFile()).check(randoms(1), random, Map.of(BEN, 1)));
        new Asked(files.resolve("asked-moved").toFile()).check(randoms(1), random, Map.of(BEN, 2));

        // 128 people in one app always go, whoever signs, and in all three with a few seeds
        List<Object> most = new ArrayList<>();
        for (int i = 0; i < 128; i++) most.add(List.of(String.format("p%03d/3sz27b3v", i), 1L));
        List<Object> all = new ArrayList<>(), fifteen = new ArrayList<>();
        for (Object o : most) all.add(List.of(((List<?>) o).get(0), 7L));
        for (long i = 1; i < 16; i++) fifteen.add(i);
        many(most, List.of(app(Many.CHAT, 2, 15)), random, fifteen);
        many(all, List.of(app(Many.CHAT, 2, 4), app(Many.PAY, 2, 4), app(Many.FILE, 2, 4)), random, List.of(1L, 2L, 3L, 4L));
        trouble(What.TOO_LONG_AT_ONCE, () -> many(all, List.of(app(Many.CHAT, 2, 15), app(Many.PAY, 2, 15), app(Many.FILE, 2, 15)), random, fifteen));
        most.add(List.of("p128/3sz27b3v", 1L));
        trouble(What.NOT_FOR_THIS, () -> many(most, chat, random, one));

        // the same as in host/authority/contacts.py
        List<byte[]> changes = new ArrayList<>();
        for (int i = 0; i < 7; i++) changes.add(Bytes.sha256(new byte[] {(byte) i}));
        StringBuilder tops = new StringBuilder();
        for (int n = 1; n < 8; n++) tops.append(Bytes.hex(Many.signed(Many.PAY, changes.subList(0, n)))).append('\n');
        Files.write(files.resolve("tops.txt"), Bytes.ascii(tops.toString()));
    }

    static void errands() throws Exception {
        java.util.Set<String> ours = java.util.Set.of("aa"), none = java.util.Set.of();
        for (String app : new String[] {Errand.DRIVE, Errand.MESSAGES}) {
            check(Errand.isKin(app, ours, java.util.Set.of("aa")), "one of ours");
            for (java.util.Set<String> other : List.of(java.util.Set.of("bb"), java.util.Set.of("aa", "bb"), none))
                check(!Errand.isKin(app, ours, other), "another certificate");
            check(!Errand.isKin(app, none, none), "nothing is known");
        }
        for (String app : new String[] {null, "", "org.avilalabs.allodialkey", "org.avilalabs.allodialsuite.x", "Org.avilalabs.allodialsuite"})
            check(!Errand.isKin(app, ours, ours), "another name");

        // Messages: four requests and nothing else
        long chat = 67726584, seal = 83696576;
        List<Object> one32 = List.of(new byte[32]), two = randoms(2);
        byte[][] fine = {request("authority_get_watchonly", "wallet", chat), request("authority_get_everyday", "wallet", chat, "generation", 0),
            request("authority_get_everyday", "wallet", seal, "generation", 1023), request("authority_get_watchonly", "wallet", chat, "slot", 2),
            request("authority_replace", "wallet", chat, "context", BEN, "generation", 3, "entropies", one32),
            request("authority_sign", "wallet", chat, "context", BEN, "message", PROVE, "entropies", one32),
            request("authority_sign", "wallet", chat, "context", BEN, "message", PROVE, "signers", List.of(1, 3), "old", List.of(3), "entropies", two)};
        for (byte[] r : fine) {
            check(Errand.read(Errand.MESSAGES, 1, "device", null, null, r).isOfDevice(), "allowed");
            if (r != fine[0] && r != fine[3]) trouble(What.NOT_FOR_THIS, () -> Errand.read(Errand.DRIVE, 1, "device", null, null, r));
            trouble(What.NOT_FOR_THIS, () -> Errand.read(null, 1, "device", null, null, r));
            trouble(What.NEWER_ASK, () -> Errand.read(Errand.MESSAGES, 2, "device", null, null, r));
        }
        byte[][] bad = {request("authority_get_watchonly", "wallet", 0L), request("authority_get_watchonly"),
            request("authority_get_watchonly", "wallet", seal), request("authority_get_watchonly", "wallet", chat, "slot", 0),
            request("authority_get_watchonly", "wallet", chat, "slot", "2"), request("authority_get_everyday", "wallet", chat, "generation", 0, "slot", 1),
            request("authority_get_everyday", "generation", 0), request("authority_get_everyday", "wallet", 0L, "generation", 0),
            request("authority_get_everyday", "wallet", 1L, "generation", 0), request("authority_get_everyday", "wallet", chat, "generation", 1024),
            request("authority_get_everyday", "wallet", chat, "generation", -1), request("authority_get_everyday", "wallet", "x", "generation", 0),
            request("authority_replace", "wallet", 0L, "context", BEN, "generation", 3, "entropies", one32),
            request("authority_replace", "wallet", seal, "context", BEN, "generation", 3, "entropies", one32),
            request("authority_replace", "wallet", chat, "context", BEN, "generation", -1, "entropies", one32),
            request("authority_replace", "wallet", chat, "context", BEN, "generation", 1024, "entropies", one32),
            request("authority_replace", "wallet", chat, "context", BEN, "generation", 3),
            request("authority_sign", "wallet", 0L, "context", BEN, "message", PROVE, "entropies", one32),
            request("authority_sign", "wallet", seal, "context", BEN, "message", PROVE, "entropies", one32),
            request("authority_sign", "context", BEN, "message", PROVE, "entropies", one32),
            request("authority_sign", "wallet", chat, "context", BEN, "message", PROVE, "entropies", one32, "old", true),
            request("authority_sign", "wallet", chat, "context", BEN, "message", PROVE, "entropies", one32, "generation", 3),
            request("authority_sign", "wallet", chat, "context", BEN, "message", PROVE),
            request("authority_sign", "wallet", chat, "context", BEN, "message", PROVE, "ae_host_commitment", new byte[32]),
            request("authority_sign", "wallet", chat, "context", BEN, "message", PROVE, "entropies", one32, "signers", List.of(1, 2)),
            request("authority_sign", "wallet", chat, "context", BEN, "message", PROVE, "entropies", two, "signers", List.of(1, 1)),
            request("authority_sign", "wallet", chat, "context", BEN, "message", PROVE, "entropies", one32, "signers", List.of(16)),
            request("authority_swap", "wallet", chat, "context", BEN), request("authority_move", "wallet", chat, "context", BEN),
            request("authority_signup", "wallet", chat, "context", BEN), request("authority_get_password", "wallet", chat, "site", "a.example"),
            request("authority_get_keyset"), request("auth_user", "wallet", chat), Cbor.encode(map("method", "authority_get_watchonly")),
            Cbor.encode(map("method", "authority_get_watchonly", "params", map("wallet", chat), "id", "1")), Cbor.encode("x"), {}, {1, 2, 3}};
        for (byte[] r : bad) trouble(What.NOT_FOR_THIS, () -> Errand.read(Errand.MESSAGES, 1, "device", null, null, r));
        trouble(What.NOT_FOR_THIS, () -> Errand.read(Errand.MESSAGES, 1, "device", null, null, null));
        // the public keys of every wallet with contacts for both, and of the everyday keys each app has its own
        for (long wallet : new long[] {Many.CHAT, Many.PAY, Many.FILE}) for (String app : new String[] {Errand.DRIVE, Errand.MESSAGES}) {
            Errand.read(app, 1, "device", null, null, request("authority_get_watchonly", "wallet", wallet));
            byte[] r = request("authority_get_everyday", "wallet", wallet, "generation", 3);
            if (app.equals(Errand.MESSAGES) == (wallet == Many.CHAT)) Errand.read(app, 1, "device", null, null, r);
            else trouble(What.NOT_FOR_THIS, () -> Errand.read(app, 1, "device", null, null, r));
        }

        // keys go back behind the marks, and nothing that was not asked for
        byte[] point = pointOf(java.math.BigInteger.valueOf(7)), chain = unhex("cd".repeat(32));
        Asked asked = new Asked(files.resolve("asked-keys").toFile());
        Object[][] keys = {{0, map("chain_code", chain, "pubkey", point, "hash_owner", chain, "more", 1), map("chain_code", chain, "pubkey", point, "hash_owner", chain)},
            {1, map("chain_code", chain, "privkey", chain, "more", 1), map("branches", List.of(List.of(chain, chain)))},
            {2, map("branches", List.of(List.of(chain, chain), List.of(chain, chain))), map("branches", List.of(List.of(chain, chain), List.of(chain, chain)))},
            {0, map("chain_code", chain, "pubkey", new byte[33], "hash_owner", chain), null}, {0, map("pubkey", point, "hash_owner", chain), null},
            {0, map("chain_code", chain, "pubkey", point), null}, {0, "x", null}, {1, map("chain_code", chain, "pubkey", point), null}};
        for (Object[] k : keys) {
            Fake line = new Fake(m -> new Object[] {map("id", m.get("id"), "result", "authority_get_keyset".equals(m.get("method"))
                ? map("slots", 1, "threshold", 1, "marks", List.of(new byte[] {1, 2, 3, 4, 5, 6, 7, 8}), "old", List.of(), "old_marks", List.of()) : k[1])});
            Errand e = Errand.read(Errand.MESSAGES, 1, "device", null, null, fine[(Integer) k[0]]);
            if (k[2] == null) {
                trouble(What.BAD_ANSWER, () -> e.ask(new Device(line), asked));
                continue;
            }
            same(Bytes.hex(e.ask(new Device(line), asked)), "0101010203040506070800" + Bytes.hex(Cbor.encode(k[2])), "the answer");
            same(line.asked.get(1).get("params"), ((Map<?, ?>) Cbor.decode(fine[(Integer) k[0]])).get("params"), "what the device was asked");
        }

        // where the seed comes from is what the device says, if it is something that is known
        Object[][] said = {{new byte[] {3}, 3}, {new byte[] {19}, 19}, {new byte[] {2}, 2}, {new byte[] {18}, 18}, {new byte[] {16}, 16}, {new byte[] {0}, 0},
            {new byte[] {1}, 0}, {new byte[] {17}, 0}, {new byte[] {4}, 0}, {new byte[] {-1}, 0}, {new byte[] {3, 3}, 0}, {new byte[0], 0}, {"3", 0}, {3, 0}, {List.of(3), 0}};
        for (Object[] s : said) {
            Fake line = new Fake(m -> new Object[] {map("id", m.get("id"), "result", "authority_get_keyset".equals(m.get("method"))
                ? map("slots", 1, "threshold", 1, "marks", List.of(new byte[8]), "old", List.of(), "old_marks", List.of(), "origins", s[0], "old_origins", new byte[0])
                : map("chain_code", chain, "pubkey", point, "hash_owner", chain))});
            same((int) Errand.read(Errand.MESSAGES, 1, "device", null, null, fine[0]).ask(new Device(line), asked)[10], s[1], "where it comes from");
        }

        // Drive: its key, sealed for it
        byte[] five = new byte[32];
        five[31] = 5;
        byte[] to = Native.point(five, new byte[32]);
        for (byte[] t : new byte[][] {null, {}, new byte[33], Arrays.copyOf(to, 32), Bytes.join(new byte[] {4}, Arrays.copyOfRange(to, 1, 33))})
            trouble(What.NOT_FOR_THIS, () -> Errand.read(Errand.DRIVE, 1, "key", t, null, null));
        for (int[] e : new int[][] {{1, 1}, {-1}, {1024}, {0, 1, 2, 3, 4, 5, 6, 7, 8}})
            trouble(What.NOT_FOR_THIS, () -> Errand.read(Errand.DRIVE, 1, "key", to, e, null));
        trouble(What.NOT_FOR_THIS, () -> Errand.read(Errand.MESSAGES, 1, "device", to, null, null));
        trouble(What.NEWER_ASK, () -> Errand.read(Errand.DRIVE, 0, "key", to, null, null));
        for (String action : new String[] {null, "", "Key", "device", "sites"})
            trouble(What.NOT_FOR_THIS, () -> Errand.read(Errand.DRIVE, 1, action, to, null, null));
        List<String> out = new ArrayList<>();
        for (int n : new int[] {1, 3}) {
            Keep k = keep(2);
            k.fetchPaired(real(n), false, false);
            Errand plain = Errand.read(Errand.DRIVE, 1, "key", to, new int[0], null), more = Errand.read(Errand.DRIVE, 1, "key", to, new int[] {0, 1}, null);
            check(!k.lacks(plain) && k.lacks(more), "an earlier one is missing");
            out.add(n + "||" + Bytes.hex(k.answer(plain)) + "|" + "00".repeat(n));
            k.kept();
            k.answer(plain);
            check(!k.unkept(), "nothing new to keep");
            k.fetchGiven(real(n), more, true);
            check(k.unkept() && k.generation() == 2, "to be kept");
            Keep again = Keep.read(k.secrets());        // the everyday keys of those are not kept, but what was given is
            out.add(n + "|0,1|" + Bytes.hex(again.answer(more)) + "|" + "00".repeat(n));
            again.kept();
            again.answer(more);
            check(!again.unkept(), "nothing new to keep");
            trouble(What.NOT_FOR_THIS, () -> k.answer(Errand.read(Errand.DRIVE, 1, "key", to, new int[] {3}, null)));
        }
        // where the seeds come from is kept with the key, and told anew each time the device is asked
        byte[] now = {3, 2, 0};
        Device third = real(3, now);
        Keep of = keep(2);
        of.fetchPaired(third, false, false);
        Errand plain = Errand.read(Errand.DRIVE, 1, "key", to, new int[0], null), earlier = Errand.read(Errand.DRIVE, 1, "key", to, new int[] {0}, null);
        out.add("3||" + Bytes.hex(of.answer(plain)) + "|030200");
        now[0] = 19;
        of.fetchGiven(third, earlier, true);
        Keep kept = Keep.read(of.secrets());
        out.add("3|0|" + Bytes.hex(kept.answer(earlier)) + "|130200");
        // those of the kind before stay in the file as they are, and nobody gets them
        Map<Object, Object> file = new java.util.TreeMap<>((Map<?, ?>) Cbor.decode(kept.secrets()));
        List<Object> before = List.of(List.of(0L, unhex("ab".repeat(32))));
        file.put("given", before);
        Keep older = Keep.read(Cbor.encode(file));
        out.add("3|0|" + Bytes.hex(older.answer(earlier)) + "|130200");
        same(Bytes.hex(Cbor.encode(((Map<?, ?>) Cbor.decode(older.secrets())).get("given"))), Bytes.hex(Cbor.encode(before)), "as they were");
        Files.write(files.resolve("errand.txt"), Bytes.ascii(String.join("\n", out)));
        Keep k = keep(2);
        k.fetchPaired(device(1, null, new ArrayList<>()), false, false);
        trouble(What.SEED_REPLACED, () -> k.fetchGiven(device(5, 1, new ArrayList<>()), Errand.read(Errand.DRIVE, 1, "key", to, new int[] {0}, null), true));
    }

    static void files() throws Exception {
        byte[] five = new byte[32], id = unhex("000102030405060708090a0b0c0d0e0f"), key = unhex("cd".repeat(32));
        five[31] = 5;
        byte[] to = Native.point(five, new byte[32]);
        String label = "Taxes 2026.pdf";
        for (String bad : new String[] {null, "", " a", "a ", "a  b", "a\nb", "caf\u00e9", "x".repeat(61)})
            trouble(What.NOT_FOR_THIS, () -> Errand.file(Errand.DRIVE, 1, to, id, bad, 0, false));
        for (int n : new int[] {-1, 16}) trouble(What.NOT_FOR_THIS, () -> Errand.file(Errand.DRIVE, 1, to, id, label, n, false));
        for (byte[] bad : new byte[][] {null, {}, Arrays.copyOf(id, 15), Arrays.copyOf(id, 17)})
            trouble(What.NOT_FOR_THIS, () -> Errand.file(Errand.DRIVE, 1, to, bad, label, 0, false));
        for (byte[] bad : new byte[][] {null, {}, new byte[33]}) trouble(What.NOT_FOR_THIS, () -> Errand.file(Errand.DRIVE, 1, bad, id, label, 0, false));
        trouble(What.NOT_FOR_THIS, () -> Errand.file(Errand.MESSAGES, 1, to, id, label, 0, false));
        trouble(What.NEWER_ASK, () -> Errand.file(Errand.DRIVE, 2, to, id, label, 0, false));
        Errand.file(Errand.DRIVE, 1, to, id, "x".repeat(60), 15, true);
        Function<Object, Fake> device = answer -> new Fake(m -> new Object[] {"authority_get_keyset".equals(m.get("method"))
            ? map("id", m.get("id"), "result", map("slots", 3, "threshold", 2, "marks", List.of(new byte[8], new byte[8], new byte[8]), "old", List.of(),
                "old_marks", List.of())) : answer instanceof Integer ? map("id", m.get("id"), "error", map("code", answer, "message", "x"))
            : map("id", m.get("id"), "result", answer)});
        List<String> out = new ArrayList<>();
        Fake line = device.apply(map("key", key));
        out.add("3|" + Bytes.hex(Errand.file(Errand.DRIVE, 1, to, id, label, 0, false).ask(new Device(line), null)));
        Map<?, ?> p = (Map<?, ?>) line.asked.get(1).get("params");
        check(p.size() == 4 && Arrays.equals((byte[]) p.get("id"), id), "the file");
        same(p.get("wallet") + " " + p.get("name") + " " + p.get("label"), "0 program:allodial-suite " + label, "what is asked");
        out.add("2|" + Bytes.hex(Errand.file(Errand.DRIVE, 1, to, id, label, 2, true).ask(new Device(device.apply(map("key", key))), null)));
        Files.write(files.resolve("lock.txt"), Bytes.ascii(String.join("\n", out)));
        Errand e = Errand.file(Errand.DRIVE, 1, to, id, label, 4, false);
        trouble(What.LOCK_SEEDS, () -> e.ask(new Device(device.apply(-32602)), null));
        trouble(What.BAD_ANSWER, () -> e.ask(new Device(device.apply(map("key", id))), null));
    }

    // -- a device without a key

    static final class Told implements Device.Steps {
        final List<String> all = new ArrayList<>();
        Pairing got;
        Trouble full;

        @Override public void words() { all.add("words"); }

        @Override public void pin() { all.add("pin"); }

        @Override public void keep(Pairing p) throws Trouble {
            all.add("keep");
            if (full != null) throw full;
            got = p;
        }
    }

    static Fake blank(Object pin, Object end, Object stored) {
        int[] looks = {0};
        Object[] setup = {null};
        return new Fake(m -> {
            Object id = m.get("id");
            switch ((String) m.get("method")) {
                case "auth_user": setup[0] = id; return new Object[0];
                case "authority_holder": return new Object[] {map("id", id, "result", stored)};
                case "cancel": return new Object[0];
                default:
                    Object now = map("id", id, "result", map("JADE_STATE", looks[0] < 2 ? "UNINIT" : "UNSAVED", "JADE_HAS_PIN", pin));
                    return looks[0]++ < 3 ? new Object[] {now} : new Object[] {now, end instanceof Map && ((Map<?, ?>) end).containsKey("code")
                        ? map("id", setup[0], "error", end) : map("id", setup[0], "result", end)};
            }
        });
    }

    static void blankDevice() throws Exception {
        byte[] id = unhex("ab".repeat(16)), secret = unhex("cd".repeat(32));
        Object store = map("holder_store", map("id", id, "secret", secret));
        Told t = new Told();
        Fake line = blank(false, store, true);
        new Device(line).setUp(t);
        same(t.all, List.of("words", "pin", "keep"), "the steps");
        Map<?, ?> last = line.asked.get(line.asked.size() - 1);
        same(last.get("method"), "authority_holder", "it is told once it is kept");
        check(Boolean.TRUE.equals(((Map<?, ?>) last.get("params")).get("stored")) && Arrays.equals(id, (byte[]) ((Map<?, ?>) last.get("params")).get("id")), "its id");
        Keep k = Keep.of(t.got);
        check(k.hasDevice() && !k.hasKey() && k.missing() == 0, "the first everyday key is due");
        trouble(What.HAS_KEY, () -> new Device(blank(true, store, true)).setUp(new Told()));
        trouble(What.HAS_KEY, () -> new Device(blank(null, store, true)).setUp(new Told()));
        trouble(What.STOPPED, () -> new Device(blank(false, map("code", -32000, "message", "x"), true)).setUp(new Told()));
        trouble(What.STOPPED, () -> new Device(blank(false, false, true)).setUp(new Told()));
        trouble(What.BAD_ANSWER, () -> new Device(blank(false, map("holder_store", map("id", id, "secret", id)), true)).setUp(new Told()));
        trouble(What.NOT_UNLOCKED, () -> new Device(blank(false, store, false)).setUp(new Told()));
        Told no = new Told();       // it cannot be kept: the device is not told that it is
        no.full = new Trouble(What.NOT_KEPT);
        Fake other = blank(false, store, true);
        trouble(What.NOT_KEPT, () -> new Device(other).setUp(no));
        same(other.asked.get(other.asked.size() - 1).get("method"), "cancel", "it hears of that");
        for (Map<?, ?> m : other.asked) check(!"authority_holder".equals(m.get("method")), "not told");
    }

    // -- addresses and forms

    static void addresses(Path suffixes) throws Exception {
        Address a = new Address(Files.newInputStream(suffixes));
        List<String> lines = lines("addresses.txt");
        List<Sites.Entry> all = new ArrayList<>();
        Sites s = new Sites();
        for (String site : lines.get(0).split(" ")) all.add(s.add(site, now(0), "", false));
        for (String line : lines.subList(1, lines.size())) {
            String[] p = line.split("\\|", -1);
            String host = Address.host("https", p[0]);
            same(host == null ? "" : host, p[1], "host of " + p[0]);
            StringBuilder got = new StringBuilder();
            if (host != null) for (Sites.Entry e : a.closest(all, host)) got.append(e.site);
            same(got.toString(), p[2], "sites for " + p[0]);
        }
        int yes = 0;
        for (String line : lines("covers.txt")) {
            String[] p = line.split(" ");
            same(a.covers(p[0], p[1]), p[2].equals("1"), p[0] + " at " + p[1]);
            yes += p[2].equals("1") ? 1 : 0;
        }
        check(yes > 500, "some of each");
        for (String no : new String[] {"linode.com li1-2.members.linode.com", "typeform.com evil.pro.typeform.com",
            "render.com evil.app.render.com", "render.com app.render.com", "github.io evil.github.io",
            "linode.com x.y.nodebalancer.linode.com", "azure.com attacker.eastus.cloudapp.azure.com",
                "example.com evilexample.com", "co.uk www.shop.co.uk"})
            check(!a.covers(no.split(" ")[0], no.split(" ")[1]), no);
        for (String ok : new String[] {"linode.com cloud.linode.com", "typeform.com admin.typeform.com",
            "azure.com portal.azure.com",
            "render.com dashboard.render.com", "shop.example a.b.c.shop.example", "shop.co.uk pay.shop.co.uk",
            "me.github.io a.me.github.io", "pro.typeform.com pro.typeform.com"})
            check(a.covers(ok.split(" ")[0], ok.split(" ")[1]), ok);
        for (String scheme : new String[] {"http", null, "", "HTTPS", "file", "about"})
            same(Address.host(scheme, "shop.example"), null, "" + scheme);
        check(a.shared("xn--mgberp4a5d4a87g") || a.shared("xn--55qx5d.cn"), "names outside ASCII are in the list too");
        try {
            new Address(new ByteArrayInputStream(utf8("com\n")));
            check(false, "half a list");
        } catch (IOException e) {
            checks++;
        }
    }

    /** What a page may ask for as a passkey, and that the answers are the ones a computer gives. */
    static void passkeys(Path suffixes) throws Exception {
        Address a = new Address(Files.newInputStream(suffixes));
        for (String line : lines("passkeys.txt")) {
            List<?> p = (List<?>) Json.read(utf8(line));
            byte[] id = unhex((String) p.get(4)), user = unhex((String) p.get(7));
            String origin = (String) p.get(0);
            PasskeyRequest make = PasskeyRequest.read(true, Json.write(p.get(1)), origin, null, a),
                use = PasskeyRequest.read(false, Json.write(p.get(2)), origin, null, a),
                told = PasskeyRequest.read(false, Json.write(p.get(2)), origin, new byte[32], a);
            same(make.login, p.get(3), "the name of the account");
            same(Bytes.hex(make.user), p.get(7), "the account's number");
            same(Json.read(utf8(make.made(id, unhex((String) p.get(5))))), p.get(9), "a new one");
            same(Json.read(utf8(use.signed(id, unhex((String) p.get(6)), user))), p.get(10), "a sign-in");
            same(Bytes.hex(use.hash()), p.get(8), "what is signed");
            same(Bytes.hex(told.hash()), "00".repeat(32), "the browser's own word for that");
        }
        String good = "{\"challenge\":\"AAAA\",\"rpId\":\"shop.example\"}", empty = "{\"challenge\":\"AAAA\"}";
        same(PasskeyRequest.read(false, empty, "https://www.shop.example", null, a).site, "www.shop.example", "a page that names no site means its own");
        for (String origin : new String[] {"https://evil.example", "https://shop.example.evil.example", "https://evilshop.example", "https://example"})
            trouble(What.OTHER_SITE, () -> PasskeyRequest.read(false, good, origin, new byte[32], a));
        trouble(What.OTHER_SITE, () -> PasskeyRequest.read(false, good.replace("shop.example", "github.io"), "https://me.github.io", null, a));
        for (String origin : new String[] {"http://shop.example", "null", "", "android:apk-key-hash:abc", "https://shop.example/x", "https://me@shop.example",
            "https://shop.example@evil.example", "HTTPS://shop.example", null})
            trouble(What.NO_PASSKEYS_HERE, () -> PasskeyRequest.read(false, good, origin, null, a));
        for (String bad : new String[] {"", "[]", "{}", "{\"challenge\":\"A\"}", "{\"challenge\":1}", good.replace("AAAA", "A+=="), good.replace("shop.example", "a b"),
            good.replace("}", ",\"allowCredentials\":{}}"), good.replace("}", ",\"allowCredentials\":[{}]}"), good.replace("}", ",\"allowCredentials\":[1]}")})
            trouble(What.NOT_A_LINK, () -> PasskeyRequest.read(false, bad, "https://shop.example", null, a));
        trouble(What.NOT_A_LINK, () -> PasskeyRequest.read(false, good, "https://shop.example", new byte[31], a));
        String make = "{\"challenge\":\"AAAA\",\"rp\":{\"id\":\"shop.example\"},\"user\":{\"id\":\"AQ\",\"name\":\"me\"},\"pubKeyCredParams\":[{\"alg\":-7}]}";
        check(PasskeyRequest.read(true, make, "https://shop.example", null, a).isNew, "a small one");
        trouble(What.OTHER_KIND, () -> PasskeyRequest.read(true, make.replace("-7", "-257"), "https://shop.example", null, a));
        trouble(What.NOT_A_LINK, () -> PasskeyRequest.read(true, make.replace("\"AQ\"", "\"\""), "https://shop.example", null, a));
        trouble(What.NOT_A_LINK, () -> PasskeyRequest.read(true, good, "https://shop.example", null, a));

        // the list: a new one of the same account takes the place of the earlier one, and what is removed stays away
        Sites s = new Sites();
        PasskeyRequest me = PasskeyRequest.read(true, make, "https://shop.example", null, a),
            other = PasskeyRequest.read(true, make.replace("AQ", "Ag"), "https://shop.example", null, a);
        s.addPasskey(unhex("01".repeat(32)), me, now(0), true);
        s.addPasskey(unhex("02".repeat(32)), other, now(0), true);
        s.addPasskey(unhex("03".repeat(32)), me, now(0), true);
        s.addPasskey(unhex("04".repeat(32)), me, now(0), false);
        s.addPasskey(unhex("05".repeat(32)), me, now(0), false);
        java.util.Set<String> ids = new java.util.TreeSet<>();
        for (Sites.Passkey e : s.passkeysAt("shop.example")) ids.add(e.id.substring(0, 2));
        same(ids, new java.util.TreeSet<>(List.of("02", "03", "05")), "one of each kind for each account");
        Sites older = s.copy();
        s.removePasskey("02".repeat(32));
        s.merge(older, false);
        same(s.shownPasskeys().size(), 2, "it doesn't come back");
        same(s.everyday().size(), 1, "the everyday key is needed for one");
        same(s.passkeysAt("other.example").size(), 0, "none of another site");
        same(json(Sites.carried(s.carry(KEY, 1), KEY)), json(s), "and it can be read again");
    }

    static Form<String> form(String... rows) {
        Form<String> f = new Form<>();
        for (String row : rows) {        // page SCHEME DOMAIN, or ID SCHEME DOMAIN password|text focused|- WORDS
            String[] p = row.split(" ", 6);
            for (int i = 0; i < p.length; i++) if (p[i].equals("null")) p[i] = null;
            if ("page".equals(p[0])) f.page(p[1], p[2]);
            else f.field(p[0], p[1], p[2], p[3].equals("password"), p[4].equals("focused"), p[5]);
        }
        return f;
    }

    static void forms() {
        Form<String> f = form("page https shop.example", "s https shop.example text - search",
            "u https shop.example text focused email",
            "p https shop.example password - current-password");
        check(f.find() && f.login.equals("u") && f.password.equals("p") && f.host().equals("shop.example"),
            "a sign-in");
        f = form("page https shop.example", "page https evil.example", "u https evil.example text - user",
            "p https evil.example password - pass");
        check(!f.find() && f.host().equals("shop.example"), "only a frame of another site asks");
        f = form("page https shop.example", "p https shop.example password - pass",
            "q https evil.example password focused pass");
        check(!f.find(), "the person is in a frame of another site");
        f = form("page https shop.example", "q https evil.example password - pass", "u https evil.example text - user",
            "p https shop.example password focused pass");
        check(f.find() && f.password.equals("p") && f.login == null, "nothing for the frame");
        f = form("page https shop.example", "p http shop.example password focused pass");
        check(!f.find(), "a frame without https");
        f = form("page https shop.example", "p null null password focused pass");
        check(!f.find(), "a field that is of no page");
        check(form("page http shop.example", "p http shop.example password focused pass").host() == null, "no https");
        check(form("page null shop.example", "p null shop.example password focused pass").host() == null,
            "scheme unknown");
        f = form("page https a.example", "o https a.example password - old password",
            "n https a.example password - new password", "r https a.example password - repeat");
        check(f.find() && f.password.equals("o"), "the one there is");
        f = form("page https a.example", "o https a.example password - old password",
            "n https a.example password focused new password");
        check(f.find() && f.password.equals("n") && f.login == null, "the one the person is in");
        f = form("page https a.example", "o https a.example password focused one-time-code");
        check(!f.find(), "not for codes");
        f = form("a null null text - name", "u null null text - login", "p null null password - x");
        check(f.find() && !f.isWeb() && f.login.equals("u") && f.password.equals("p"), "an app");
        check(!form("u null null text focused login").find(), "nothing without a password");
    }

    // -- the wire

    static void cbor() throws Exception {
        for (String line : lines("cbor.txt")) {
            String[] p = line.split(" ");
            Object o = Cbor.decode(unhex(p[0]));
            same(Bytes.hex(Cbor.encode(o)), p[0], "cbor");
            byte[] framed = Device.framed(Sites.map(o).entrySet().stream().collect(LinkedHashMap::new,
                (m, e) -> m.put((String) e.getKey(), e.getValue()), Map::putAll));
            same(Bytes.hex(framed), p[1], "framed");
            check(Device.sumOk(framed), "sum");
            framed[framed.length - 1] ^= 1;
            check(!Device.sumOk(framed), "a wrong sum");
        }
        for (String bad : new String[] {"", "a1", "a16161", "bbffffffffffffffff", "bb7fffffffffffffff6161",
            "5bffffffffffffffff", "5b7fffffffffffffff", "5affffffff00", "9b7fffffffffffffff",
            "9affffffff", "1bffffffffffffffff", "f97e00", "ff", "bf6161f6ff", "5f4100ff", "1c", "a1f600", "a10000",
                "a1410000", "62c328", "61ff", "f8ff", "0000", "a0a0", "81".repeat(40) + "00", "fa0000"}) {
            try {
                Cbor.decode(unhex(bad));
                check(false, "taken: " + bad);
            } catch (Cbor.Bad e) {
                checks++;
            }
        }
        Random r = new Random(9);
        for (int i = 0; i < 200_000; i++) {
            byte[] b = new byte[r.nextInt(40)];
            r.nextBytes(b);
            try {
                Cbor.decode(b);
            } catch (Cbor.Bad e) {
                checks++;
            }
        }
    }

    /** A device that answers each request with what `answer` makes of it. */
    static final class Fake implements Line {
        final Function<Map<?, ?>, Object[]> answer;       // messages (maps) and bytes to send
        final List<Map<?, ?>> asked = new ArrayList<>();
        private final java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        boolean gone;

        Fake(Function<Map<?, ?>, Object[]> answer) { this.answer = answer; }

        @Override public void write(byte[] data) throws IOException {
            if (gone) throw new IOException("gone");
            try {
                check(Device.sumOk(data), "our own sum");
                Map<?, ?> m = (Map<?, ?>) Cbor.decode(data);
                m.remove("sum");
                asked.add(m);
                for (Object o : answer.apply(m)) out.writeBytes(o instanceof byte[] ? (byte[]) o
                    : Device.framed(cast(o)));
            } catch (Cbor.Bad e) {
                throw new AssertionError(e);
            }
        }

        @Override public byte[] read(int millis) throws IOException {
            if (gone) throw new IOException("gone");
            byte[] b = out.toByteArray();
            out.reset();
            if (b.length == 0)
                try { Thread.sleep(Math.min(millis, 20)); } catch (InterruptedException e) { throw new IOException(e); }
            return b;
        }

        @Override public void close() { }
    }

    @SuppressWarnings("unchecked") static Map<String, Object> cast(Object o) { return (Map<String, Object>) o; }

    static Map<String, Object> map(Object... pairs) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) m.put((String) pairs[i], pairs[i + 1]);
        return m;
    }

    static byte[] hurt(Map<String, Object> m) {
        byte[] b = Device.framed(m);
        b[b.length - 1] ^= 4;
        return b;
    }

    static void wire() throws Exception {
        // the answer comes damaged: it is asked for again, and the thing itself only once
        Fake f = new Fake(m -> m.get("method").equals("repeat") ? new Object[] {map("id",
            ((Map<?, ?>) m.get("params")).get("id"), "result", 7)}
            : new Object[] {utf8("boot text \u0000"), map("log", utf8("noise")),
                hurt(map("id", m.get("id"), "result", 6))});
        same(new Device(f).call("x", null, 5000), 7L, "a damaged answer");
        same(f.asked.size(), 2, "asked");
        // damaged every time
        Fake g = new Fake(m -> new Object[] {hurt(map("id", m.get("id"), "result", 6))});
        trouble(What.DAMAGED, () -> new Device(g).call("x", null, 60_000));
        same(g.asked.size(), 6, "asked");
        // cut short
        f = new Fake(m -> m.get("method").equals("repeat") ? new Object[] {map("id",
            ((Map<?, ?>) m.get("params")).get("id"), "result", 8)}
            : new Object[] {Arrays.copyOf(Device.framed(map("id", m.get("id"), "result", new byte[100])), 60)});
        same(new Device(f).call("x", null, 5000), 8L, "half an answer");
        // cut short, and the last byte of its checksum looks like the head of a message with one entry
        f = new Fake(m -> {
            if (m.get("method").equals("repeat"))
                return new Object[] {map("id", ((Map<?, ?>) m.get("params")).get("id"), "result", 8)};
            for (int i = 1000; ; i++) {
                byte[] b = Device.framed(map("id", m.get("id"), "result", i));
                if ((b[9] & 0xff) == 0xa1) return new Object[] {Arrays.copyOf(b, b.length - 1)};
            }
        });
        same(new Device(f).call("x", null, 5000), 8L, "a checksum that looks like a message");
        // a length that says more than ever comes
        f = new Fake(m -> new Object[] {unhex("a1626964"), unhex("5a0000ffff"), map("id", m.get("id"), "result", 9)});
        same(new Device(f).call("x", null, 5000), 9L, "a false length");
        // the request came damaged, and is sent again
        int[] n = {0};
        f = new Fake(m -> n[0]++ == 0 ? new Object[] {map("id", "00", "error",
            map("code", -32600, "message", "bad", "data",
            utf8("" + Device.framed(cast(m)).length)))} : new Object[] {map("id", m.get("id"), "result", true)});
        same(new Device(f).call("x", null, 5000), true, "a damaged request");
        same(f.asked.get(0), f.asked.get(1), "the same again");
        // answers to others
        f = new Fake(m -> new Object[] {map("id", "1", "result", "old"),
            map("id", ((String) m.get("id")).replaceAll(".$", "9"), "result", "old"),
            map("result", 1), map("id", 5, "result", 1), map("id", m.get("id"), "error",
                map("code", -32000, "message", "User"))});
        try {
            new Device(f).call("x", null, 5000);
            check(false, "refused");
        } catch (Device.Refusal e) {
            same(Device.spoken(e).what, What.STOPPED, "stopped on the device");
        }
        // no answer, unplugged, cancelled
        trouble(What.SILENT, () -> new Device(new Fake(m -> new Object[0])).call("x", null, 200));
        Fake h = new Fake(m -> new Object[0]);
        h.gone = true;
        try {
            new Device(h).call("x", null, 200);
            check(false, "gone");
        } catch (IOException e) {
            same(Device.spoken(e).what, What.UNPLUGGED, "unplugged");
        }
        Fake c = new Fake(m -> new Object[0]);
        Device d = new Device(c);
        Thread t = new Thread(() -> {
            try { Thread.sleep(200); } catch (InterruptedException e) { }
            d.cancel();
        });
        t.start();
        trouble(What.CANCELLED, () -> d.call("x", null, 60_000));
        t.join();
        same(c.asked.get(1).get("method"), "cancel", "it is told");
        // answers that are no answers
        for (Object bad : new Object[] {null, 1, "x", new ArrayList<>(), map(), map("branches", 1),
            map("branches", new ArrayList<>()), map("branches", List.of(1)),
            map("branches", List.of(List.of(new byte[32]))), map("branches",
                List.of(List.of(new byte[32], new byte[31]))),
            map("chain_code", new byte[32]), map("chain_code", "x".repeat(32), "privkey", new byte[32]),
            map("branches", Collections.nCopies(16, List.of(new byte[32], new byte[32])))}) {
            Fake w = new Fake(m -> new Object[] {map("id", m.get("id"), "result", bad)});
            trouble(What.BAD_ANSWER, () -> new Device(w).everyday(0));
            trouble(What.BAD_ANSWER, () -> new Device(w).marks());
            trouble(What.BAD_ANSWER, () -> new Device(w).passwordKey("a.example", 0, false, 1));
        }
    }

    /** The other side of an unlock: whoever answers, with the secret or without it, and what it was told. */
    static final class Opened {
        final Fake fake;
        final byte[] id = new byte[16], secret = Bytes.sha256(utf8("secret")), nonce = Bytes.sha256(utf8("nonce"));
        final List<Map<?, ?>> proofs = new ArrayList<>();
        String state = "LOCKED";
        byte[] knows = secret;      // what it makes its proof with
        Object says;                // or what it answers instead
        int pins;

        Opened() {
            fake = new Fake(m -> {
                Map<?, ?> p = (Map<?, ?>) m.get("params");
                Object r;
                switch ((String) m.get("method")) {
                    case "get_version_info": r = map("JADE_STATE", state); break;
                    case "authority_prove":
                        proofs.add(p);
                        r = says != null ? says : map("nonce", nonce, "proof", Device.shared("proof", id, knows,
                            (byte[]) p.get("nonce"), nonce));
                        break;
                    case "auth_user": r = map("holder_get", map("ids", List.of(id), "nonce", nonce)); break;
                    default: r = true;
                }
                return new Object[] {map("id", m.get("id"), r instanceof Map && ((Map<?, ?>) r).containsKey("code")
                    ? "error" : "result", r)};
            });
        }

        void open() throws Exception { new Device(fake).open(id, secret, () -> pins++); }

        boolean heard(String method) {
            for (Map<?, ?> m : fake.asked) if (method.equals(m.get("method"))) return true;
            return false;
        }
    }

    // the same in host/tests/test_holder.py
    static final String PROOF = "e9dfac65f7722b92071f6a6a403ca590aa331d6cfd6f6f32703ec5093881db46",
        MASK = "556d6a3b9745de48e39779c05147216177781637aebf59116fb1fea1bab6c00d",
        ANSWER = "29115e65c1d0a9f2dae575f5754f2d84ff84963ad5be9e81d23491bdf3035a94";

    /** An answer that carries a secret comes sealed, for this phone only. */
    static void sealing() throws Exception {
        Opened real = new Opened();
        List<Object> sealed = new ArrayList<>();
        byte[] chain = mark32(5), key = mark32(6);
        Function<Map<?, ?>, Map<String, Object>> right = m -> {
            Map<?, ?> p = (Map<?, ?>) m.get("params");
            byte[] with = Device.shared("answer", (byte[]) p.get("holder"), real.secret, real.nonce, (byte[]) p.get("nonce"));
            return map("nonce", real.nonce, "sealed", Aead.seal(with, new byte[12], utf8((String) m.get("method")),
                Cbor.encode(map("chain_code", chain, "privkey", key))));
        };
        List<Function<Map<String, Object>, Object>> wrong = List.of(r -> map("chain_code", chain, "privkey", key), r -> true,
            r -> map("nonce", r.get("nonce")), r -> map("nonce", new byte[32], "sealed", r.get("sealed")),
            r -> map("nonce", new byte[31], "sealed", r.get("sealed")), r -> map("nonce", r.get("nonce"), "sealed", new byte[0]),
            r -> map("nonce", r.get("nonce"), "sealed", changed((byte[]) r.get("sealed"))),
            r -> sealed.get(0));      // for another question of ours
        Function<Map<?, ?>, Object[]> usual = real.fake.answer;
        int[] bad = {-1};
        Fake f = new Fake(m -> {
            if (!m.get("method").equals("authority_get_everyday")) return usual.apply(m);
            Map<String, Object> r = right.apply(m);
            Object said = bad[0] < 0 ? r : wrong.get(bad[0]).apply(r);
            if (bad[0] < 0) sealed.add(r);
            return new Object[] {map("id", m.get("id"), "result", said)};
        });
        Device d = new Device(f);
        d.open(real.id, real.secret, () -> { });
        for (int i = 0; i < 2; i++) {
            Branch b = d.everyday(0).get(0);
            check(Arrays.equals(b.chain, chain) && Arrays.equals(b.key, key), "opened");
        }
        Map<?, ?> one = (Map<?, ?>) f.asked.get(f.asked.size() - 1).get("params"),
            other = (Map<?, ?>) f.asked.get(f.asked.size() - 2).get("params");
        check(Arrays.equals((byte[]) one.get("holder"), real.id), "it says for whom");
        check(!Arrays.equals((byte[]) one.get("nonce"), (byte[]) other.get("nonce")), "a new number each time");
        for (bad[0] = 0; bad[0] < wrong.size(); bad[0]++) trouble(What.BAD_ANSWER, () -> d.everyday(0));
    }

    private static byte[] changed(byte[] b) {
        byte[] c = b.clone();
        c[c.length - 1] ^= 1;
        return c;
    }

    static void opening() throws Exception {
        // what the computer makes too
        byte[] id = new byte[16], a = new byte[32], b = new byte[32];
        Arrays.fill(id, (byte) 1);
        Arrays.fill(a, (byte) 2);
        Arrays.fill(b, (byte) 3);
        same(Bytes.hex(Device.shared("proof", id, new byte[32], a, b)), PROOF, "the proof");
        same(Bytes.hex(Device.shared("mask", id, new byte[32], a, b)), MASK, "the mask");
        same(Bytes.hex(Device.shared("answer", id, new byte[32], a, b)), ANSWER, "the key of an answer");
        sealing();

        Opened real = new Opened();
        real.open();
        same(real.pins, 1, "the PIN is asked for");
        Map<?, ?> sent = (Map<?, ?>) real.fake.asked.get(real.fake.asked.size() - 1).get("params");
        byte[] mask = Device.shared("mask", real.id, real.secret, real.nonce, (byte[]) sent.get("nonce"));
        byte[] got = ((byte[]) sent.get("secret")).clone();
        check(!Arrays.equals(got, real.secret), "not in the clear");
        for (int i = 0; i < 32; i++) got[i] ^= mask[i];
        check(Arrays.equals(got, real.secret), "for the device only");
        real.open();
        check(!Arrays.equals((byte[]) real.proofs.get(0).get("nonce"), (byte[]) real.proofs.get(1).get("nonce")),
            "asked anew each time");

        // a look-alike, whatever it says: no PIN, and nothing sent
        Object replayed = map("nonce", real.nonce, "proof", Device.shared("proof", real.id, real.secret,
            (byte[]) real.proofs.get(0).get("nonce"), real.nonce));
        for (String state : new String[] {"LOCKED", "READY"}) {
            for (Object says : new Object[] {null, replayed, true, map(), map("nonce", new byte[32]),
                map("nonce", new byte[31], "proof", new byte[32]), map("nonce", new byte[32], "proof", "x".repeat(32)),
                map("code", -32602, "message", "Unknown holder"), map("code", -32601, "message", "Unknown method")}) {
                Opened false_ = new Opened();
                false_.state = state;
                false_.knows = new byte[32];
                false_.says = says;
                trouble(What.NOT_OURS, false_::open);
                check(false_.pins == 0 && !false_.heard("auth_user") && !false_.heard("authority_holder"), "no PIN");
            }
        }
        Opened open = new Opened();
        open.state = "READY";
        open.open();
        check(open.pins == 0 && open.proofs.size() == 1, "one that is unlocked proves it too");
    }

    /** A device with its marks, for what a phone does when a seed is replaced. */
    static Device device(int now, Integer old, List<Integer> asked) { return device(now, old, asked, new Carrier()); }

    /** The device's part of carrying a list, and what can go wrong with it. */
    static final class Carrier {
        byte[] raw = {}, due;
        int part, gets, puts, stopAt = -1;      // stopAt: the part that is not taken
        boolean tooOld, often;     // often: no more lists for now
        byte[] swap;        // another list, there once the first one was read

        byte[] hash() { return raw.length == 0 ? new byte[32] : Bytes.sha256(raw); }

        /** A result, or an error as a map with a code. */
        Object answer(String method, Map<?, ?> p) {
            if (tooOld) return map("code", -32601, "message", "Unknown method");
            int n = ((Long) p.get("part")).intValue(), at = n * 2048;
            if (method.equals("authority_get_list")) {
                gets++;
                Object r = map("size", raw.length, "hash", hash(), "data", Arrays.copyOfRange(raw, at,
                    Math.min(raw.length, at + 2048)));
                if (at + 2048 >= raw.length && swap != null) {
                    raw = swap;
                    swap = null;
                }
                return r;
            }
            puts++;
            if (n == stopAt) return map("code", -32603, "message", "cut");
            int size = ((Long) p.get("size")).intValue();
            if (n == 0) {
                if (!Arrays.equals((byte[]) p.get("was"), hash()))
                    return map("code", -32602, "message", "The list has changed");
                if (often) return map("code", -32004, "message", "Too many changes to the list for now");
                due = new byte[size];
                part = 0;
            }
            byte[] data = (byte[]) p.get("data");
            check(n == part++ && size == due.length && data.length == Math.min(2048, size - at), "the next part");
            System.arraycopy(data, 0, due, at, data.length);
            if (at + data.length == size) {
                check(Arrays.equals(Bytes.sha256(due), (byte[]) p.get("hash")), "its hash");
                raw = due;
            }
            return true;
        }

        Map<?, ?> reply(Map<?, ?> m) {
            Object r = answer((String) m.get("method"), (Map<?, ?>) m.get("params"));
            return map("id", m.get("id"), r instanceof Map && ((Map<?, ?>) r).containsKey("code") ? "error" : "result",
                r);
        }
    }

    static Device device(int now, Integer old, List<Integer> asked, Carrier list) {
        return new Device(new Fake(m -> {
            Object r;
            if (((String) m.get("method")).endsWith("_list")) return new Object[] {list.reply(m)};
            if (m.get("method").equals("authority_get_keyset")) {
                r = map("slots", 1, "marks", List.of(mark(now)), "old", old == null ? List.of() : List.of(1),
                    "old_marks", old == null ? List.of() : List.of(mark(old)));
            } else if (m.get("method").equals("authority_get_everyday")) {
                int g = ((Long) ((Map<?, ?>) m.get("params")).get("generation")).intValue();
                asked.add(g);
                Branch b = step(new Branch(new byte[32], mark32(now)), g);
                r = map("chain_code", b.chain, "privkey", b.key);
            } else {
                r = map("key", mark32(Boolean.TRUE.equals(((Map<?, ?>) m.get("params")).get("old")) ? old : now));
            }
            return new Object[] {map("id", m.get("id"), "result", r)};
        }));
    }

    /** One with these seeds. */
    static Device several(int[] seeds, List<Integer> asked, Carrier list) {
        return new Device(new Fake(m -> {
            Map<?, ?> p = (Map<?, ?>) m.get("params");
            Object r;
            if (((String) m.get("method")).endsWith("_list")) return new Object[] {list.reply(m)};
            List<Object> all = new ArrayList<>();
            if (m.get("method").equals("authority_get_keyset")) {
                for (int s : seeds) all.add(mark(s));
                r = map("slots", seeds.length, "marks", all, "old", List.of(), "old_marks", List.of());
            } else if (m.get("method").equals("authority_get_everyday")) {
                int g = ((Long) p.get("generation")).intValue();
                asked.add(g);
                for (int s : seeds) {
                    Branch b = step(new Branch(new byte[32], mark32(s)), g);
                    all.add(List.of(b.chain, b.key));
                }
                r = map("branches", all);
            } else {
                asked.add(-((Long) p.get("seeds")).intValue());
                r = map("key", mark32(1));
            }
            return new Object[] {map("id", m.get("id"), "result", r)};
        }));
    }

    /** Seeds were added on the device: what was made before is still made from the ones there were. */
    static void growing() throws Exception {
        List<Integer> asked = new ArrayList<>();
        int[] one = {1}, three = {1, 2, 3};
        Carrier c = new Carrier();
        Keep phone = keep(1), late = keep(1);
        for (Keep k : new Keep[] {phone, late}) {
            k.fetchPaired(several(one, asked, new Carrier()), false, false);
            k.startEmpty();
        }
        Sites.Entry e = phone.add("a.example", "", false), d = phone.add("b.example", "", true);
        String first = phone.password(e, false);
        byte[] copy = phone.sealedList();
        phone.sync(several(one, asked, c), false, false, () -> { });
        phone.devicePassword(several(three, asked, c), d, false);
        same(asked.get(asked.size() - 1), -1, "from the one seed there was, before this phone knows of the others");

        move(phone, several(three, asked, c), 2, false);
        same(phone.password(phone.sites().get(e.id), false), first, "the same password");
        phone.change(e.id, false, Style.LONG);
        phone.change(d.id, true, Style.LONG);
        check(!phone.password(phone.sites().get(e.id), false).equals(first), "a new one");
        phone.devicePassword(several(three, asked, c), phone.sites().get(d.id), false);
        same(asked.get(asked.size() - 1), -3, "from all");
        phone.devicePassword(several(three, asked, c), phone.sites().get(d.id), true);
        same(asked.get(asked.size() - 1), -1, "from the first");
        phone.sync(several(three, asked, c), false, false, () -> { });

        // another phone hears of it from the list on the device
        late.sync(several(three, asked, c), false, false, () -> { });
        same(late.generation(), 2, "the newer key");
        same(late.password(late.sites().get(e.id), false), phone.password(phone.sites().get(e.id), false), "the same");
        // the earlier key, which the device now gives made from all the seeds
        try {
            late.password(late.sites().get(e.id), true);
        } catch (Trouble.NeedsKey k) {
            late.fetchKey(several(three, asked, c), k.how);
        }
        same(late.password(late.sites().get(e.id), true), first, "and the one before");

        // a new phone, with a list on the device from before the seeds were added, and with a saved copy from then
        Carrier before = new Carrier();
        Keep old = keep(1), fresh = keep(1), third = keep(2);
        old.fetchPaired(several(one, asked, new Carrier()), false, false);
        old.startEmpty();
        old.merge(copy);
        old.sync(several(one, asked, before), false, false, () -> { });
        fresh.fetchPaired(several(three, asked, before), false, false);
        fresh.sync(several(three, asked, before), false, false, () -> { });
        same(fresh.password(fresh.sites().get(e.id), false), first, "what the list was sealed with is what counts");
        third.fetchPaired(several(three, asked, c), false, false);
        third.sync(several(three, asked, c), false, false, () -> { });
        try {
            third.merge(copy);
            check(false, "the earlier key is needed");
        } catch (Trouble.NeedsKey k) {
            third.fetchKey(several(three, asked, c), copy, false);
        }
        third.merge(copy);
        same(third.password(third.sites().get(e.id), true), first, "from a copy");

        // one of the added seeds is replaced: what the first one made alone is as it was
        Keep moved = keep(2);
        moved.fetchPaired(several(three, asked, c), false, false);
        moved.sync(several(three, asked, c), false, false, () -> { });
        move(moved, several(new int[] {1, 4, 3}, asked, c), 3, true);
        Sites.Entry bank = moved.sites().get(d.id);
        check(moved.now().isOld(bank.now) && !moved.now().isOld(bank.before), "only what it had a part in");
        moved.devicePassword(several(new int[] {1, 4, 3}, asked, c), bank, true);
        same(asked.get(asked.size() - 1), -1, "from the first");
        trouble(What.KEY_GONE, () -> moved.devicePassword(several(new int[] {1, 4, 3}, asked, c), bank, false));

        trouble(What.OTHER_SEED, () -> move(phone, several(new int[] {2, 1, 3, 4}, asked, c), 3, false));
        trouble(What.OTHER_SEED, () -> move(phone, several(one, asked, c), 3, false));      // fewer than before
    }

    static byte[] mark(int n) { return Arrays.copyOf(new byte[] {(byte) n}, 8); }

    static byte[] mark32(int n) { return Bytes.sha256(mark(n)); }

    static Pairing pairing(int generation) throws Trouble {
        return Pairing.read(utf8("{\"kind\":\"allodial-key pairing 1\",\"id\":\"" + "ab".repeat(16)
            + "\",\"secret\":\"" + "cd".repeat(32)
            + "\",\"names\":{},\"generation\":" + generation + "}"));
    }

    static Keep keep(int wanted) throws Trouble { return Keep.of(pairing(wanted)); }

    /** On to a newer everyday key, which a computer told of. */
    static void move(Keep k, Device d, int generation, boolean otherSeed) throws Exception {
        k.pair(pairing(generation));
        k.fetchPaired(d, otherSeed, false);
    }

    static void keeping() throws Exception {
        List<Integer> asked = new ArrayList<>();
        Keep phone = keep(1);
        phone.fetchPaired(device(1, null, asked), false, false);
        phone.startEmpty();
        Sites.Entry e = phone.add("a.example", "", false), d = phone.add("b.example", "", true);
        String first = phone.password(e, false);
        byte[] list = phone.sealedList();
        Keep pc = keep(1);
        pc.fetchPaired(device(1, null, asked), false, false);
        same(pc.merge(list), 2, "a list from the other");

        // the computer replaces the everyday key and changes a password
        move(pc, device(1, null, asked), 2, false);
        pc.change(e.id, false, Style.LONG);
        byte[] newer = pc.sealedList();
        try {
            phone.merge(newer);
            check(false, "a newer key is needed");
        } catch (Trouble.NeedsKey k) {
            same(k.generation, 2, "which");
        }
        phone.fetchKey(device(1, null, asked), newer, false);
        same(phone.merge(newer), 1, "then it opens");
        same(phone.generation(), 2, "and the newer key is used");
        Sites.Entry now = phone.sites().get(e.id);
        same(phone.password(now, true), first, "the password the site still has");
        check(!phone.password(now, false).equals(first), "and the new one");
        trouble(What.HAVE_KEY, () -> phone.fetchKey(device(1, null, asked), newer, false));

        // the site has neither of the two
        Keep stuck = Keep.read(phone.secrets());
        stuck.load(phone.sealedList());
        List<Sites.How> could = stuck.couldBe(e.id, 40);
        same(could.size(), 40, "as many as were asked for");
        for (Sites.How h : could) {
            check(!h.isIn(now.hows()), "another one");
            if (!h.device) check(!first.equals(stuck.password(e.site, h)), "that can be made here");
        }
        Sites.How found = could.get(3);
        stuck.sites().settle(e.id, found);
        stuck.sealedList();
        stuck = Keep.read(stuck.secrets());
        stuck.load(phone.sealedList());
        stuck.sites().settle(e.id, found);
        same(stuck.sites().get(e.id).hows(), List.of(found), "the one the site has");
        same(stuck.password(e.site, found).length() >= 16, true, "its key is still here");

        // kept and read again; the earlier key goes once nothing needs it
        Keep read = Keep.read(phone.secrets());
        read.load(phone.sealedList());
        same(read.password(read.sites().get(e.id), true), first, "after a restart");
        read.sites().done(e.id);
        Keep later = Keep.read(read.secrets());
        later.load(read.sealedList());
        try {
            later.merge(list);
            check(false, "the earlier key is gone");
        } catch (Trouble.NeedsKey k) {
            same(k.generation, 1, "and asked for again");
        }
        later.fetchKey(device(1, null, asked), list, false);
        same(later.generation(), 2, "an earlier key changes nothing");
        same(later.merge(list), 0, "nothing new");

        // device-only passwords, and a seed that was replaced or is another
        check(phone.devicePassword(device(1, null, asked), d, false).length() == 20, "from the device");
        same(phone.devicePassword(device(5, 1, asked), d, false), phone.devicePassword(device(1, null, asked), d, false),
            "from the old seed, before this phone knows of the new one");
        trouble(What.SEED_REPLACED, () -> phone.devicePassword(device(6, null, asked), d, false));
        trouble(What.SEED_REPLACED, () -> later.fetchKey(device(5, 1, asked), copy(keyOf(0), 0, list()), false));
        Sites.How lost = new Sites.How(false, Style.LONG, 0, 0, 1, Passwords.keyId(keyOf(0)));
        trouble(What.SEED_REPLACED, () -> later.fetchKey(device(5, 1, asked), lost));
        trouble(What.OTHER_SEED, () -> move(phone, device(6, null, asked), 3, false));
        same(phone.generation(), 2, "nothing happened");
        move(phone, device(5, 1, asked), 3, false);
        check(phone.sites().get(d.id).isOld(phone.now()) && phone.sites().get(e.id).isOld(phone.now()), "both are due");
        same(phone.password(phone.sites().get(e.id), true), first, "and can still be made");
        check(phone.devicePassword(device(5, 1, asked), phone.sites().get(d.id), false) != null,
            "the old seed is still there");
        trouble(What.KEY_GONE, () -> phone.devicePassword(device(5, null, asked), phone.sites().get(d.id), false));
        move(phone, device(6, null, asked), 4, true);
        same(phone.generation(), 4, "another seed, on purpose");
        phone.wipe();
        check(phone.sites() == null, "wiped");
    }

    static int sync(Keep k, Carrier c, List<Integer> asked) throws Exception {
        return k.sync(device(1, null, asked, c), false, false, () -> { });
    }

    /** One with a key and an empty list. */
    static Keep ready(int generation) throws Exception {
        Keep k = keep(generation);
        k.fetchPaired(device(1, null, new ArrayList<>()), false, false);
        k.startEmpty();
        return k;
    }

    static Keep restarted(Keep k) throws Exception {
        byte[] list = k.sealedList(), synced = k.synced().write();
        Keep out = Keep.read(k.secrets());
        out.load(list);
        out.synced(synced);
        return out;
    }

    static void syncing() throws Exception {
        List<Integer> asked = new ArrayList<>();
        Carrier c = new Carrier();
        Keep first = ready(1), pc = ready(1);
        same(first.state(), State.NEVER, "at first");
        same(sync(first, c, asked), 0, "nothing here or there");
        check(c.puts == 0 && first.state() == State.SAME, "and nothing to put");

        Sites.Entry a = first.add("a.example", "", false);
        first.add("b.example", "me", true);
        same(first.state(), State.CHANGED, "the device lacks something");
        same(sync(first, c, asked), 0, "nothing new here");
        check(c.puts == 1 && first.state() == State.SAME && first.synced().at > 0, "it has it now");
        same(sync(pc, c, asked), 2, "to the other");
        check(c.puts == 1 && pc.state() == State.SAME, "nothing to give back");
        same(json(pc.sites()), json(first.sites()), "the same");
        int gets = c.gets;
        same(sync(first, c, asked) + sync(pc, c, asked), 0, "again");
        check(c.puts == 1 && c.gets == gets + 2, "one question each");
        Keep phone = restarted(first);
        same(phone.state(), State.SAME, "after a restart");
        byte[] file = phone.sealedList();
        phone.apps().put("app", "a.example");
        phone.secrets();
        check(Arrays.equals(phone.sealedList(), file), "the file only changes with what is in it");

        // changed on both sides, and the same site added on both
        phone.change(a.id, false, Style.PLAIN);
        phone.add("new.example", "", false);
        pc.add("new.example", "", false);
        pc.add("c.example", "", false);
        pc.sites().remove(pc.sites().shown().get(1).id);        // b.example
        same(sync(phone, c, asked), 0, "phone first");
        same(sync(pc, c, asked), 1, "one changed");
        same(sync(phone, c, asked), 2, "one added, one removed");
        same(json(pc.sites()), json(phone.sites()), "the same");
        int puts = c.puts;
        same(sync(pc, c, asked) + sync(phone, c, asked), 0, "again");
        check(c.puts == puts && pc.state() == State.SAME && phone.state() == State.SAME, "it has settled");
        same(phone.sites().shown().size(), 3, "sites");

        // cut off half way: the device keeps the one it had, and next time all is well
        Random rng = new Random(1);
        for (int i = 0; i < 300; i++) pc.add("s" + rng.nextLong() + ".example", "", i % 2 == 0);
        byte[] had = c.raw;
        c.stopAt = 2;
        try {
            sync(pc, c, asked);
            check(false, "cut off");
        } catch (Device.Refusal e) {
            check(c.raw == had && pc.state() == State.CHANGED, "as before");
        }
        c.stopAt = -1;
        sync(pc, c, asked);
        check(c.raw != had && pc.state() == State.SAME, "whole");
        same(sync(phone, c, asked), 300, "all of them");
        check(c.raw.length > 2 * 2048, "in several parts");

        // no more lists for now: both keep what they have, and next time all is well
        pc.add("later.example", "", false);
        byte[] ours = pc.sealedList();
        had = c.raw;
        c.often = true;
        trouble(What.LATER, () -> sync(pc, c, asked));
        check(c.raw == had && pc.state() == State.CHANGED && Arrays.equals(pc.sealedList(), ours), "nothing is lost");
        c.often = false;
        sync(pc, c, asked);
        check(c.raw != had && pc.state() == State.SAME, "it has it now");
        same(sync(phone, c, asked), 1, "and so has the phone");

        // another list comes while ours is under way: it is read too
        Carrier two = new Carrier();
        Keep x = ready(1), y = ready(1);
        x.add("x.example", "", false);
        y.add("y.example", "", false);
        sync(y, two, asked);
        two.swap = two.raw;
        two.raw = new byte[0];
        same(sync(x, two, asked), 1, "once more");
        same(sync(y, two, asked), 1, "and back");

        // software that cannot carry one: what was there stays, and it is told
        Carrier old = new Carrier();
        old.tooOld = true;
        trouble(What.OLD_SOFTWARE, () -> sync(phone, old, asked));
        same(restarted(phone).state(), State.OLD_SOFTWARE, "remembered");
        old.tooOld = false;
        sync(phone, old, asked);
        same(phone.state(), State.SAME, "new software");

        // the computer replaced the everyday key: the phone gets it, and then the list
        check(asked.isEmpty(), "no key was asked for");
        move(pc, device(1, null, new ArrayList<>()), 3, false);
        Sites.Entry plain = null;
        for (Sites.Entry e : pc.sites().shown()) if (e.before == null) plain = e;
        pc.change(plain.id, false, Style.LONG);
        sync(pc, c, asked);
        same(Sites.carriedGeneration(c.raw), 3, "sealed with the newer key");
        // refused on the device: nothing is written
        Keep third = ready(1);
        third.add("third.example", "", false);
        Fake no = new Fake(m -> new Object[] {m.get("method").equals("authority_get_everyday") ? map("id", m.get("id"),
            "error", map("code", -32000, "message", "User")) : m.get("method").equals("authority_get_keyset")
            ? map("id", m.get("id"), "result", map("slots", 1, "marks", List.of(mark(1)), "old", List.of(), "old_marks",
            List.of())) : c.reply(m)});
        puts = c.puts;
        try {
            third.sync(new Device(no), false, false, () -> { });
            check(false, "refused");
        } catch (Device.Refusal e) {
            check(c.puts == puts && third.generation() == 1 && third.state() == State.NEVER, "left alone");
        }
        same(sync(phone, c, asked), 1, "taken in");
        check(asked.equals(List.of(3)) && phone.generation() == 3 && phone.unkept(), "with the newer key");
        same(json(pc.sites()), json(phone.sites()), "the same");

        // the phone has the newer key and the list an older one, which is asked for once
        Carrier before = new Carrier(), lost = new Carrier();
        Keep one = ready(1), four = ready(4), five = ready(4);
        one.add("one.example", "", false);
        sync(one, before, asked);
        lost.raw = before.raw;
        asked.clear();
        same(sync(four, before, asked), 1, "from the older key");
        same(asked, List.of(1), "asked for");
        same(Sites.carriedGeneration(before.raw), 4, "and sealed anew");
        // that key cannot be made any more: ours takes its place if the person says so
        five.add("five.example", "", false);
        trouble(What.OTHER_LIST, () -> five.sync(device(5, 1, asked, lost), false, false, () -> { }));
        same(five.sync(device(5, 1, asked, lost), false, true, () -> { }), 0, "a list from an old seed");
        same(Sites.carriedGeneration(lost.raw), 4, "replaced");

        // bytes that are no list, or of an app that knows more
        byte[] noise = new byte[5000];
        rng.nextBytes(noise);
        for (byte[] bad : new byte[][] {new byte[100], utf8("AKL1"), noise,
            Bytes.join(utf8("AKL1"), new byte[] {0, 0, 0, 1}, noise)}) {
            Carrier w = new Carrier();
            w.raw = bad;
            Keep k = ready(1);
            k.add("k.example", "", false);
            trouble(What.OTHER_LIST, () -> sync(k, w, asked));
            check(w.raw == bad, "left there");
            same(over(k, w), 0, "bad bytes");
            same(sync(ready(1), w, asked), 1, "replaced");
        }
        Carrier later = new Carrier();
        Keep k = ready(1);
        Branch b = step(new Branch(new byte[32], mark32(1)), 1);
        later.raw = carried(List.of(b), 1, new byte[512]);
        byte[] kept = later.raw;
        k.add("k.example", "", false);
        trouble(What.NEWER_APP, () -> sync(k, later, asked));
        check(later.raw == kept && k.state() == State.NEWER_APP && k.sites().shown().size() == 1, "left alone");

        // too many for the device
        Keep full = ready(1);
        for (int i = 0; i < 1500; i++) full.add("s" + rng.nextLong() + "." + rng.nextLong() + ".example", "",
            false);
        trouble(What.TOO_LONG, () -> sync(full, new Carrier(), asked));
        same(full.state(), State.TOO_LONG, "it says so");
        phone.synced(utf8("nothing"));
        same(phone.state(), State.NEVER, "a record that cannot be read is none");

        // answers that are no answers
        for (Object bad : new Object[] {null, 1, map(), map("size", 5, "hash", new byte[32], "data", new byte[4]),
            map("size", -1, "hash", new byte[32], "data", new byte[0]), map("size", 28609, "hash", new byte[32], "data",
            new byte[2048]), map("size", 0, "hash", new byte[31], "data", new byte[0])})
            trouble(What.BAD_ANSWER, () -> answering(bad).getList(null));
        trouble(What.DAMAGED, () -> answering(map("size", 1, "hash", new byte[32], "data", new byte[1])).getList(null));
    }

    // -- lists and codes that somebody made to do harm

    /** With that key, on a device with the first of these seeds. */
    static Sites.Now now(int generation) { return new Sites.Now(generation, keyOf(generation), List.of(mark(1))); }

    static List<Branch> keyOf(int generation) {
        return List.of(step(new Branch(new byte[32], mark32(1)), generation));
    }

    static String entry(String id, String site, String login, boolean device, int generation, int number, long changed,
        boolean gone) {
        return "{'id':'" + id + "','site':'" + site + "','login':'" + login + "','now':{'kind':'"
            + (device ? "device" : "everyday") + "','style':'long','generation':" + generation + ",'number':" + number
            + ",'seeds':1,'of':'" + (device ? Passwords.seedsId(List.of(mark(1))) : Passwords.keyId(keyOf(generation)))
            + "'},'before':null,'changed':" + changed + ",'gone':" + gone + "}";
    }

    static String list(String... entries) { return "{'sites':[" + String.join(",", entries) + "]}"; }

    /** A device whose list has this inside, sealed properly. */
    static Carrier with(int generation, String text) throws Exception {
        Carrier c = new Carrier();
        c.raw = carried(keyOf(generation), generation, zip(utf8(text.replace('\'', '"'))));
        return c;
    }

    static final String ID = "00000000000000aa";

    static int over(Keep k, Carrier c) throws Exception {
        return k.sync(device(1, null, new ArrayList<>(), c), false, true, () -> { });
    }

    static void numbers() throws Exception {
        List<Integer> asked = new ArrayList<>();
        byte[] junk = new byte[600];
        new Random(1).nextBytes(junk);
        System.arraycopy(utf8("AKL1"), 0, junk, 0, 4);
        // on the device: at most 64 ahead, and only if the key opens it
        for (int g : new int[] {1023, 66, 65, 2}) {
            ByteBuffer.wrap(junk).putInt(4, g);
            Keep k = ready(1);
            k.add("a.example", "", false);
            Carrier c = new Carrier();
            c.raw = junk.clone();
            asked.clear();
            trouble(What.OTHER_LIST, () -> sync(k, c, asked));
            same(asked, g > 65 ? List.of() : List.of(g), "asked for");
            check(k.generation() == 1 && !k.opens(junk) && Arrays.equals(c.raw, junk), "nothing is changed");
            same(k.state(), State.CHANGED, "and the list's page does not say that they are the same");
            same(over(k, c), 0, "the person said so");
            same(Sites.carriedGeneration(c.raw), 1, "ours takes its place");
            same(k.state(), State.SAME, "and that is that");
            same(sync(k, c, asked), 0, "again");
        }
        // sealed properly, but too far ahead; and one that says what cannot be
        for (Object[] x : new Object[][] {{66, list()},
            {3, list(entry(ID, "x.example", "", false, 4, 0, 5,
            false))}}) {
            Keep k = ready(1);
            Carrier c = with((Integer) x[0], (String) x[1]);
            byte[] had = c.raw;
            trouble(What.OTHER_LIST, () -> sync(k, c, asked));
            check(k.generation() == 1 && c.raw == had, "not believed");
        }
        Keep far = ready(1);
        same(sync(far, with(65, list(entry(ID, "x.example", "", false, 65, 0, 5, false))), asked), 1, "64 ahead");
        check(far.generation() == 65, "the key opened it");
        Keep later = ready(1);
        Carrier unknown = with(2, "{}");
        trouble(What.NEWER_APP, () -> sync(later, unknown, asked));
        check(later.generation() == 2 && Sites.carriedGeneration(unknown.raw) == 2, "the key was right");

        // a copy file
        Keep k = ready(1);
        k.add("a.example", "", false);
        byte[] raw = utf8("{\"kind\":\"" + Sites.KIND + "\",\"identity\":0,\"generation\":7,\"nonce\":\""
            + "00".repeat(12)
            + "\",\"sealed\":\"" + "AAAA".repeat(20) + "\"}");
        try {
            k.merge(raw);
            check(false, "a key is needed");
        } catch (Trouble.NeedsKey t) {
            same(t.generation, 7, "which");
        }
        trouble(What.SEALED_OTHERWISE, () -> k.fetchKey(device(1, null, asked), raw, false));
        for (int g : new int[] {66, 1023}) {
            byte[] high = copy(keyOf(g), g, list());
            trouble(What.LIST_DAMAGED, () -> k.merge(high));
            trouble(What.LIST_DAMAGED, () -> k.fetchKey(device(1, null, asked), high, false));
        }
        trouble(What.LIST_DAMAGED, () -> k.merge(copy(keyOf(1), 1, list(entry(ID, "x.example", "", false, 1023, 0, 5,
            false)))));
        check(k.generation() == 1 && !k.opens(raw) && k.sites().shown().size() == 1, "nothing changed");
        byte[] fine = copy(keyOf(7), 7, list(entry(ID, "x.example", "", false, 7, 0, 5, false)));
        k.fetchKey(device(1, null, asked), fine, false);
        check(k.merge(fine) == 1 && k.generation() == 7, "one that opens");

        // the code that connects a phone: with nothing here yet the device's list tells, if its key opens it
        for (int[] x : new int[][] {{1, 0, 1}, {64, 0, 64}, {65, 0, -1}, {1023, 0, -1}, {1, 1, 1},
            {1, 90, 90}, {90, 90, 90},
            {90, 70, 90}, {1023, 70, 70}, {3, 2, 3}, {1, -90, -2}, {90, -90, -2}, {1023, -1023, -2}, {1, -1, -2}}) {
            Keep one = keep(x[0]);
            Carrier c = x[1] <= 0 ? new Carrier() : with(x[1], list());
            if (x[1] < 0) {
                ByteBuffer.wrap(junk).putInt(4, -x[1]);
                c.raw = junk.clone();
            }
            if (x[2] < 0) trouble(x[2] < -1 ? What.OTHER_LIST : What.TOO_FAR, () -> one.fetchPaired(device(1, null, asked, c), false, false));
            else one.fetchPaired(device(1, null, asked, c), false, false);
            check(one.generation() == Math.max(x[2], -1) && (x[2] < 0 || one.missing() < 0),
                "a code for " + x[0] + ", a list for " + x[1]);
        }
        ByteBuffer.wrap(junk).putInt(4, 1);
        Carrier typo = new Carrier();       // the list is the person's own, and a passphrase was mistyped this time
        typo.raw = junk.clone();
        Keep on = keep(1);
        trouble(What.OTHER_LIST, () -> on.fetchPaired(device(1, null, asked, typo), false, false));
        check(!on.hasKey() && Arrays.equals(typo.raw, junk), "nothing taken, nothing written");
        on.fetchPaired(device(1, null, asked, typo), false, true);
        check(on.generation() == 1, "unless the person says so");
        Carrier old = new Carrier();
        old.tooOld = true;
        Keep first = keep(2);
        first.fetchPaired(device(1, null, asked, old), false, false);
        same(first.generation(), 2, "a device that cannot carry a list");
        Keep has = ready(3);
        byte[] before = has.secrets();
        trouble(What.TOO_FAR, () -> has.pair(pairing(68)));
        check(Arrays.equals(has.secrets(), before), "nothing was taken from it");
        move(has, device(1, null, asked), 67, false);
        same(has.generation(), 67, "64 ahead");
    }

    static String show(Keep k) {
        StringBuilder s = new StringBuilder();
        for (Sites.Entry e : k.sites().shown()) s.append(e.site).append(e.now.device ? " device " : " everyday ")
            .append(e.now.generation).append(' ').append(e.now.number).append("; ");
        return s.toString();
    }

    static void hostile() throws Exception {
        List<Integer> asked = new ArrayList<>();
        // the last time there is: it can be saved, read again and changed
        long one = 1L << Sites.CLOCK, last = one | Sites.ENDLESS;
        Keep k = ready(1);
        Carrier c = with(1, list(entry(ID, "bank.example", "", false, 1, 0, last, false)));
        same(sync(k, c, asked), 1, "taken in");
        k.change(ID, false, Style.LONG);
        k.sites().done(ID);
        same(show(restarted(k)), "bank.example everyday 1 1; ", "after a restart");
        k.merge(copy(keyOf(1), 1, list(entry(ID, "bank.example", "", false, 1, 0, last - 5, false))));
        same(show(k), "bank.example everyday 1 1; ", "the change stays");
        for (long no : new long[] {last + 1, 1L << 53, -1})
            trouble(no < 0 || no > last + 1 ? What.NEWER_LIST : What.LIST_DAMAGED,
                () -> ready(1).merge(copy(keyOf(1), 1, list(entry(ID, "bank.example", "", false, 1, 0, no, false)))));
        // it does not outlast the key
        Keep robbed = ready(1);
        robbed.merge(copy(keyOf(1), 1, list(entry(ID, "bank.example", "", false, 1, 0, last, false))));
        move(robbed, device(1, null, asked), 2, false);
        robbed.change(ID, false, Style.LONG);
        same(show(restarted(robbed)), "bank.example everyday 2 1; ", "the new one counts");
        robbed.sites().done(ID);
        robbed.merge(copy(keyOf(1), 1, list(entry(ID, "bank.example", "", false, 1, 0, last, false))));
        Sites.Entry second = robbed.sites().shown().get(1);
        check(robbed.sites().get(ID).now.number == 1 && second.login.equals("(2)") && second.signsIn(robbed.sites().shown()).isEmpty(),
            "and what the thief says stands beside it");
        robbed.sites().remove(second.id);
        same(robbed.merge(copy(keyOf(1), 1, list(entry(ID, "bank.example", "", false, 1, 0, last, false)))), 0, "once");
        sync(k, c, asked);
        Keep other = ready(1);
        same(sync(other, c, asked), 1, "another phone reads it");
        // from a clock that is years ahead it counts, and what is changed next is later all the same
        long ahead = one | System.currentTimeMillis() / 1000 + 9 * 366 * 86400L;
        Keep slow = ready(1);
        slow.merge(copy(keyOf(1), 1, list(entry(ID, "a.example", "", false, 1, 0, ahead, false))));
        slow.change(ID, false, Style.LONG);
        check(restarted(slow).sites().get(ID).changed == ahead + 1, "later");

        // more than fits: 5000 sites that were removed leave no room, and nothing here is lost
        String[] many = new String[Sites.SITES_MAX];
        for (int i = 0; i < many.length; i++)
            many[i] = entry(String.format("%016x", i), "s.example", "", false, 1, 0, 5, true);
        Keep full = ready(1);
        full.add("mine.example", "", false);
        same(sync(full, with(1, list(many)), asked), 0, "removed ones");
        same(show(restarted(full)), "mine.example everyday 1 0; ", "after a restart");
        trouble(What.LIST_FULL, () -> full.add("more.example", "", false));
        // and names so wide that the file would be too large: the list is as before, here and on the device
        String[] wide = new String[2700];
        for (int i = 0; i < wide.length; i++)
            wide[i] = entry(String.format("%016x", i), "s.example", "\\ud840\\udc00".repeat(100),
                false, 1, 0, 5, false);
        Keep large = ready(1);
        large.add("mine.example", "", false);
        byte[] had = large.sealedList();
        Carrier w = with(1, list(wide));
        byte[] there = w.raw;
        trouble(What.LIST_FULL, () -> sync(large, w, asked));
        check(w.raw == there && Arrays.equals(large.sealedList(), had) && large.sites().shown().size() == 1,
            "as before");
        large.add("next.example", "", false);
        same(restarted(large).sites().shown().size(), 2, "and it goes on");
        // a list that says something it could not be read with again is not saved either
        large.sites().add("later.example", now(5), "", false);
        trouble(What.UNREADABLE, large::sealedList);
        same(restarted(large).sites().shown().size(), 2, "the one from before");

        // sealed with a key that was replaced, perhaps because somebody has it: it can add, and not take away
        Keep owner = ready(1);
        Sites.Entry bank = owner.add("bank.example", "", true),
            shop = owner.add("shop.example", "", false),
            mail = owner.add("mail.example", "", false);
        move(owner, device(1, null, asked), 2, false);
        owner.change(shop.id, false, Style.LONG);
        owner.sites().done(shop.id);
        String now = show(owner);
        long at = System.currentTimeMillis() / 1000 + 1000;
        String bad = list(entry("1".repeat(16), "shop.example", "x", false, 1, 1023, at, false),
            entry("2".repeat(16), "shop.example", "", false, 1, 90, at, true), entry(bank.id, "bank.example", "", false, 1, 0, at, false),
            entry(shop.id, "shop.example", "",
            false, 1, 0, at, false), entry(mail.id, "mail.example", "", false, 1, 0, at, true));
        same(sync(owner, with(1, bad), asked), 2, "what it says is shown beside");
        same(owner.merge(copy(keyOf(1), 1, bad)), 0, "once");
        for (Sites.Entry e : owner.sites().shown()) if (e.login.equals("(2)")) owner.sites().remove(e.id);
        same(show(owner), now, "the others are as they were");
        same(owner.change(shop.id, false, Style.LONG).now.number, 91, "its numbers are used up as far as 100");
        owner.sites().undo(shop.id);
        same(owner.change(shop.id, false, Style.LONG).now.number, 92, "never twice, also after going back");
        same(owner.merge(copy(keyOf(1), 1, list(entry(ID, "new.example", "", false, 1, 0, 5, false)))), 1,
            "a new one");
        same(owner.merge(copy(keyOf(2), 2, list(entry(mail.id, "mail.example", "", false, 1, 0, 2L << Sites.CLOCK | at, true)))), 1,
            "with the key of now it is believed");

        // what an app calls itself
        same(Sites.plain("\u202emoc.knab.ym\u2028\u2028\u2028x\n\u0000y\u200b", 40), "moc.knab.ym x y", "a name");
        same(Sites.plain("  \u2066\u200e ", 40), "", "nothing to see");
        same(Sites.plain("\ud83d\udd11".repeat(50), 40), "\ud83d\udd11".repeat(40), "cut between characters");
    }

    static void links() throws Exception {
        for (String l : lines("links.txt")) {
            String link = l.substring(0, l.lastIndexOf('|')), want = l.substring(l.lastIndexOf('|') + 1);
            if (want.contains(" ")) same((SignIn.read(link).isNew ? "new " : "ok ") + SignIn.read(link).context, want, link);
            else trouble(What.valueOf(want), () -> SignIn.read(link));
        }
        String good = lines("links.txt").get(0).split("\\|")[0];
        for (String bad : new String[] {null, "", "https://shop.example/", good.replace("allodialkey", "http"),
            good.replace("authorize", "authorise"), good + "&", good + "&x", good + "&x=%2", good + "&x=%zz", good + "&x=a b",
            good + "&x=" + "a".repeat(1000), good + "#x", good + "&%61ction=signin"})
            trouble(What.NOT_A_LINK, () -> SignIn.read(bad));
        StringBuilder out = new StringBuilder();
        for (int n : new int[] {1, 3}) {
            String keys = lines("list" + n + ".keys").get(2);
            String a = SignIn.read(good).answer(branches(keys)), b = SignIn.read(good).answer(branches(keys));
            check(!a.equals(b), "a nonce of its own each time");
            out.append(out.length() == 0 ? "" : "\n").append(a);
        }
        SignIn make = SignIn.read(good.replace("signin", "signup"));
        check(make.isNew, "a new account");
        try (Seed s = Seed.of(places(WORDS), list)) {
            Keep k = Keep.of(s, 2);
            out.append("\n").append(k.signUp(s, make));
            try (Seed other = Seed.of(places(lines("brought.txt").get(1)), list)) {
                trouble(What.WORDS_OTHER, () -> k.signUp(other, make));
            }
        }
        trouble(What.SEVERAL_SEEDS, () -> phone(3).signUp((Seed) null, make));
        for (int n : new int[] {1, 3}) {
            for (Cheat c : Cheat.values()) {
                Fake line = maker(n, c);
                if (c == Cheat.NONE) {
                    out.append("\n").append(phone(n).signUp(new Device(line), make));
                    continue;
                }
                boolean seeds = c == Cheat.OTHER_MARK || c == Cheat.OTHER_CURVE || c == Cheat.OTHER_HALF;
                trouble(seeds ? What.SEED_REPLACED : c == Cheat.KEY_MISSING || c == Cheat.NO_PIECES ? What.BAD_ANSWER : What.BAD_SIGNATURE,
                    () -> phone(n).signUp(new Device(line), make));
                if (c != Cheat.OTHER_MARK) same(line.asked.get(line.asked.size() - 1).get("method"), "cancel", "it is told to stop: " + c);
            }
        }
        // four that sign fit into an address, and five are too many
        check(make.answer(signers(4), KEY, 0).length() < 200000, "four fit");
        trouble(What.LONG_ANSWER, () -> make.answer(signers(5), KEY, 0));
        Files.write(files.resolve("answers.txt"), Bytes.ascii(out.toString()));
        check(Native.hashSign(new byte[31], new byte[32], new byte[16]) == null && Native.hashSign(new byte[32], new byte[32], new byte[15]) == null
            && Native.hashKey(new byte[33]) == null, "not a secret");
        byte[] both = Native.hashSign(new byte[32], new byte[32], new byte[16]), hashKey = Arrays.copyOf(both, 32), made = Arrays.copyOfRange(both, 32, both.length);
        check(Arrays.equals(hashKey, Native.hashKey(new byte[32])) && Native.hashVerify(hashKey, new byte[32], made), "it fits");
        made[9000] ^= 1;
        check(!Native.hashVerify(hashKey, new byte[32], made) && !Native.hashVerify(hashKey, new byte[32], new byte[17087]), "and this does not");
        // a wrong bit in either run, in the leaf that signs or beside it: nothing comes out, not the one on the curve either
        for (int tree : new int[] {1, 33, 34, 54, 56, 90, 109})
            for (boolean beside : new boolean[] {false, true}) {
                hashFault(tree, beside);
                trouble(What.SIGNED_WRONG, () -> EverydayKey.sign(Bytes.tagged("a"), Bytes.tagged("b"), new byte[32]));
            }
        hashFault(0, false);
        check(EverydayKey.sign(Bytes.tagged("a"), Bytes.tagged("b"), new byte[32]).hashSignature.length == 17088, "and then it does");
        check(Native.sign(new byte[32], new byte[32], new byte[32]) == null, "no key");
        check(Native.sign(new byte[31], new byte[32], new byte[32]) == null, "not a key");
        // BIP340's own first example
        byte[] k = new byte[32];
        k[31] = 3;
        same(Bytes.hex(Native.sign(k, new byte[32], new byte[32])).toUpperCase(),
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9"
            + "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
            + "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0", "BIP340");
    }

    static final String WORDS = "abandon ".repeat(11) + "about";      // the first seed of python_side.py

    /** The way a device can cheat when it makes an account. */
    enum Cheat { NONE, OTHER_MARK, OTHER_CURVE, OTHER_HALF, OTHER_TEXT, KEY_MISSING, OWN_NONCE, NO_PIECES, OTHER_PIECE, OWN_RANDOM, OTHER_KEY }

    /** A phone with the first n seeds' everyday key number 2. */
    static Keep phone(int n) throws Exception {
        Map<String, Object> d = map("version", 1, "id", new byte[16], "secret", new byte[32], "wanted", 2, "generation", 2, "origins", new byte[n], "apps", map());
        List<Object> key = new ArrayList<>(), marks = new ArrayList<>();
        key.add(2);
        for (Branch b : branches(lines("list" + n + ".keys").get(2))) key.add(List.of(b.chain, b.key));
        for (String m : lines("marks.txt").subList(0, n)) marks.add(unhex(m));
        d.put("keys", List.of(key));
        d.put("seeds", marks);
        return Keep.read(Cbor.encode(d));
    }

    /** A device with those seeds, and owner keys that are its own invention. */
    static Fake maker(int n, Cheat how) throws IOException {
        List<Branch> branches = branches(lines("list" + n + ".keys").get(2));
        List<Object> marks = new ArrayList<>();
        for (String m : lines("marks.txt").subList(0, n)) marks.add(how == Cheat.OTHER_MARK ? new byte[8] : unhex(m));
        int need = n == 1 ? 1 : 2;
        java.math.BigInteger k = java.math.BigInteger.valueOf(1000);
        byte[][] h = {null}, made = new byte[need][];
        byte[] part = Bytes.ascii("the device's own");
        return new Fake(m -> {
            Map<?, ?> p = (Map<?, ?>) m.get("params");
            Object r;
            List<Object> signing = new ArrayList<>(), keys = new ArrayList<>(), signed = new ArrayList<>();
            switch ((String) m.get("method")) {
                case "authority_get_keyset":
                    r = map("slots", n, "threshold", need, "marks", marks, "old", List.of(), "old_marks", List.of());
                    break;
                case "authority_signup":
                    byte[] everyday;
                    try (EverydayKey key = EverydayKey.of(branches, (String) p.get("context"))) {
                        everyday = key.both();
                    } catch (Trouble t) {
                        throw new IllegalStateException(t);
                    }
                    if (how == Cheat.OTHER_CURVE) System.arraycopy(x(pointOf(k)), 0, everyday, 0, 32);
                    if (how == Cheat.OTHER_HALF) everyday[40] ^= 1;
                    byte[] set = {(byte) need, (byte) n};
                    for (int i = 0; i < n; i++) {
                        byte[] curve = x(pointOf(java.math.BigInteger.valueOf(7 + i))), hash = Native.hashKey(Bytes.tagged("" + i));
                        set = Bytes.join(set, curve, hash);
                        keys.add(List.of(curve, hash));
                    }
                    if (how == Cheat.KEY_MISSING) keys.remove(0);
                    for (int i = 0; i < need; i++) signing.add(List.of(pointOf(k), part));
                    byte[] context = Bytes.ascii((String) p.get("context"));
                    h[0] = Bytes.tagged("authority/v0/message", new byte[] {(byte) context.length}, context, Bytes.ascii("sign up keys "
                        + Bytes.hex(Bytes.tagged("authority/v0/keyset", set)) + " everyday " + Bytes.hex(everyday).substring(0, 64) + " hash "
                        + Bytes.hex(everyday).substring(64) + " generation " + p.get("generation") + " challenge "
                        + (how == Cheat.OTHER_TEXT ? "00".repeat(16) : Bytes.hex((byte[]) p.get("challenge")))));
                    same(p.get("signers"), n == 1 ? null : List.of(1L, 2L), "who signs");
                    r = map("signing", signing, "keys", keys, "id", h[0], "everyday_pubkey", Arrays.copyOf(everyday, 32), "everyday_hash",
                        Arrays.copyOfRange(everyday, 32, 64));
                    break;
                case "authority_signature":
                    for (int i = 0; i < need; i++) {
                        byte[] random = (byte[]) ((List<?>) p.get("ae_host_entropies")).get(i);
                        signed.add(curveSigned(7 + i, k, how == Cheat.OWN_NONCE ? null : random, h[0]));
                        byte[] both = deviceSign(Bytes.tagged(how == Cheat.OTHER_KEY ? "x" : "" + i), h[0],
                            Arrays.copyOf(Bytes.tagged("authority/v0/slh-dsa/randomizer", part, how == Cheat.OWN_RANDOM ? part : random), 16));
                        made[i] = Arrays.copyOfRange(both, 32, both.length);
                    }
                    r = map("signatures", signed, "hash_signature_parts", how == Cheat.NO_PIECES ? 0 : 9);
                    break;
                case "authority_hash_signature":
                    int at = ((Long) p.get("part")).intValue() * 2048;
                    byte[] one = made[((Long) p.get("signer")).intValue()], piece = Arrays.copyOfRange(one, at, Math.min(one.length, at + 2048));
                    if (how == Cheat.OTHER_PIECE && at > 0) piece[5] ^= 1;
                    r = piece;
                    break;
                default:
                    r = true;
            }
            return new Object[] {map("id", m.get("id"), "result", r)};
        });
    }

    /** The reader of codes is one, and it may be put away while the camera still sends pictures. */
    static void reading() throws Exception {
        byte[] b = file("codes/000.gray"), gray = Arrays.copyOfRange(b, 4, b.length);
        int size = ByteBuffer.wrap(b).getInt();
        Thread t = new Thread(() -> { while (!Thread.interrupted()) Native.readCode(null, 0, 0); });
        t.start();
        for (int i = 0; i < 2000; i++) check(Native.readCode(gray, size, size) != null, "read");
        t.interrupt();
        t.join();
        Native.readCode(null, 0, 0);
    }

    static Device answering(Object result) {
        return new Device(new Fake(m -> new Object[] {map("id", m.get("id"), "result", result)}));
    }

    public static void main(String[] args) throws Exception {
        files = Path.of(args[0]);
        if (args[1].equals("keep")) {
            keep(files);
            return;
        }
        Path repo = Path.of(args[1]);
        Object[] all = {"examples", (Act) () -> examples(repo.resolve("docs/examples.json")),
            "nist", (Act) () -> nist(repo.resolve("host/tests/vectors/slh_dsa_nist.json.gz")),
            "words", (Act) () -> words(repo.resolve("host/authority/bip39-english.txt")), "brought", (Act) Main::brought,
            "errands", (Act) Main::errands, "files", (Act) Main::files, "statements", (Act) Main::statements, "signatures", (Act) Main::signatures,
            "random numbers once", (Act) Main::once, "many contacts", (Act) () -> manyContacts(repo), "a blank device", (Act) Main::blankDevice,
            "kept", (Act) () -> kept(repo.resolve("host/tests/kept")), "names", (Act)
            Main::names, "passwords", (Act) Main::passwords,
            "lists", (Act) Main::lists, "changes", (Act) Main::changes, "codes", (Act) Main::codes, "pairing", (Act)
                Main::pairing,
            "addresses", (Act) () -> addresses(repo.resolve("phone/assets/public_suffix_list.dat")),
            "passkeys", (Act) () -> passkeys(repo.resolve("phone/assets/public_suffix_list.dat")), "forms", (Act)
                Main::forms,
            "carrying", (Act) Main::carrying, "links", (Act) Main::links, "cbor", (Act) Main::cbor, "wire", (Act) Main::wire, "opening", (Act) Main::opening, "keeping", (Act)
                Main::keeping, "growing", (Act) Main::growing, "syncing", (Act) Main::syncing, "numbers", (Act)
                Main::numbers, "hostile", (Act) Main::hostile, "reading", (Act) Main::reading};
        int bad = 0;
        for (int i = 0; i < all.length; i += 2) {
            int before = checks;
            try {
                ((Act) all[i + 1]).run();
                System.out.println("ok      " + all[i] + " (" + (checks - before) + ")");
            } catch (Throwable t) {
                bad++;
                System.out.println("FAILED  " + all[i]);
                t.printStackTrace(System.out);
            }
        }
        System.exit(bad == 0 ? 0 : 1);
    }
}
