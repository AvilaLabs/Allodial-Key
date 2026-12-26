package org.avilalabs.allodialkey.core;

import java.io.ByteArrayInputStream;
import java.io.IOException;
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
        check(n >= 8, "there are examples");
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
            Sites.Entry e = s.shown().get(3);
            if (e.before != null) s.undo(e.id);
            s.change(e.id, 2, true, Style.SYMBOL);
            s.add("new.example", 2, " J\u00fcrgen \ud83d\udd11 \"\\/\u007f".replace("\u007f", ""), false);
            Files.write(files.resolve("java" + n + ".sealed"), s.seal(keys, 2));
            Files.write(files.resolve("java" + n + ".json"), utf8(json(s)));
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
            + "'number':0,'old':false},'before':null,'changed':1,'gone':false}";
        inside("{'since':0,'sites':[" + good + "]}", true);
        inside("{'sites':[" + good + "],'later':1}", true);     // as Python: only the entries are strict
        for (String[] change : new String[][] {{"a.example", "A.example"}, {"a.example", ""},
            {"'gone':false", "'gone':0"}, {"'changed':1", "'changed':-1"},
            {"'changed':1", "'changed':1.0"}, {"'changed':1", "'changed':99999999999999999999"},
                {"'number':0", "'number':1024"},
            {"'style':'long'", "'style':'other'"}, {"'style':'long'", "'style':'LONG'"},
                {"'kind':'everyday'", "'kind':'x'"}, {"'login':''", "'login':' a'"},
            {"'login':''", "'login':'a\\u0000'"}, {"'login':''", "'login':'\\u202e'"}, {"'login':''", "'login':null"},
                {"'gone':false", "'gone':false,'x':1"},
            {",'gone':false", ""}, {"0123456789abcdef", "0123"}, {"'before':null", "'before':{}"},
                {"'generation':0", "'generation':true"}}) {
            check(good.contains(change[0]), change[0]);
            inside("{'since':0,'sites':[" + good.replace(change[0], change[1]) + "]}", false);
        }
        inside("{'since':0,'sites':[" + good + "," + good + "]}", false);
        inside("{'since':-1,'sites':[]}", false);
        inside("{'since':0,'sites':{}}", false);
        inside("{'since':0}", false);
        inside("{'since':0,'sites':[" + good + "]} x", false);

        Sites a = open("merge2.sealed", keys);
        List<String> merged = lines("merged.json");
        same("" + a.merge(open("merge1.sealed", keys)), merged.get(0), "how many are merged");
        String text = json(a), want = merged.get(1);
        List<Object> all = new ArrayList<>((List<?>) Sites.map(Json.read(utf8(text))).get("sites"));
        all.sort((x, y) -> ((String) ((Map<?, ?>) x).get("id")).compareTo((String) ((Map<?, ?>) y).get("id")));
        same(Json.write(all), want, "merged as Python does");
        same(a.merge(open("merge0.sealed", keys)), 0, "nothing new in an old list");
    }

    static void inside(String text, boolean good) throws Exception {
        byte[] nonce = new byte[12];
        byte[] sealed = Aead.seal(Passwords.listKey(KEY), nonce, utf8(Sites.KIND + "|0|1"),
            utf8(text.replace('\'', '"')));
        byte[] raw = utf8("{\"kind\":\"" + Sites.KIND + "\",\"identity\":0,\"generation\":1,\"nonce\":\""
            + "00".repeat(12) + "\",\"sealed\":\""
            + java.util.Base64.getEncoder().encodeToString(sealed) + "\"}");
        if (good) same(Sites.open(Sites.Head.read(raw), KEY).shown().size(), 1, "inside");
        else trouble(What.NEWER_LIST, () -> Sites.open(Sites.Head.read(raw), KEY));
    }

    static void changes() throws Exception {
        Sites s = new Sites();
        Sites.Entry a = s.add("a.example", 0, "", false), b = s.add("a.example", 0, "two", true);
        same(b.now.number, 1, "a second account has its own number");
        trouble(What.IN_LIST, () -> s.add("a.example", 0, " ", false));
        trouble(What.LOGIN_LONG, () -> s.add("b.example", 0, "x".repeat(101), false));
        trouble(What.LOGIN_LONG, () -> s.add("b.example", 0, "a\u202eb", false));
        trouble(What.NOT_A_SITE, () -> s.add("B.example", 0, "", false));
        Sites.Entry c = s.change(a.id, 1, false, Style.PLAIN);
        same(c.now.number, 2, "next number");
        same(c.before, a.now, "the one it has");
        check(c.changed > a.changed, "later");
        trouble(What.CHANGING, () -> s.change(a.id, 1, false, Style.PLAIN));
        same(s.undo(a.id).now, a.now, "undone");
        same(s.change(a.id, 1, false, Style.PLAIN).now.number, 2, "an undone number was never at the site");
        same(s.done(a.id).before, null, "done");
        s.remove(a.id);
        same(s.shown().size(), 1, "removed");
        trouble(What.GONE, () -> s.done(a.id));
        same(s.add("a.example", 1, "", false).now.number, 3, "no number twice");
        for (int i = 4; i < 1024; i++) {
            s.change(b.id, 1, true, Style.LONG);
            s.done(b.id);
        }
        trouble(What.TOO_MANY, () -> s.change(b.id, 1, true, Style.LONG));
        same(s.get(b.id).now.number, 1023, "the last number");

        // A seed is replaced.  The computer has marked its list and changed a password since; this phone hears of it
        // later
        Sites pc = new Sites(), phone;
        Sites.Entry x = pc.add("x.example", 0, "", true), y = pc.add("y.example", 0, "", true);
        phone = Sites.open(Sites.Head.read(pc.seal(KEY, 1)), KEY);
        Sites.Entry own = phone.add("own.example", 0, "", true);
        pc.seedReplaced(1);
        pc.change(x.id, 1, true, Style.LONG);
        phone.seedReplaced(1);
        check(phone.get(own.id).now.old && phone.get(y.id).now.old, "marked");
        phone.merge(pc);
        same(phone.get(x.id).now, pc.get(x.id).now, "the computer's change wins over the phone's mark");
        check(!phone.get(x.id).now.old && phone.get(x.id).before.old && phone.get(own.id).now.old, "old and new");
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
        trouble(What.LIST_NOT_PAIRING, () -> Pairing.read(file("list1.sealed")));
        Keep k = Keep.of(p);
        same(k.missing(), 3, "the key to ask for");
        trouble(What.PAIRING_NOT_LIST, () -> k.merge(utf8(good)));
        trouble(What.KEY_GONE, () -> k.merge(file("list1.sealed")));
        Keep again = Keep.read(k.secrets());
        check(Arrays.equals(again.secrets(), k.secrets()) && !again.hasKey(), "kept");
        for (int i = 0; i < k.secrets().length; i++) {
            int at = i;
            trouble(What.INSIDE, () -> Keep.read(Arrays.copyOf(k.secrets(), at)));
        }
    }

    // -- addresses and forms

    static void addresses(Path suffixes) throws Exception {
        Address a = new Address(Files.newInputStream(suffixes));
        List<String> lines = lines("addresses.txt");
        List<Sites.Entry> all = new ArrayList<>();
        Sites s = new Sites();
        for (String site : lines.get(0).split(" ")) all.add(s.add(site, 0, "", false));
        for (String line : lines.subList(1, lines.size())) {
            String[] p = line.split("\\|", -1);
            String host = Address.host("https", p[0]);
            same(host == null ? "" : host, p[1], "host of " + p[0]);
            StringBuilder got = new StringBuilder();
            if (host != null) for (Sites.Entry e : a.closest(all, host)) got.append(e.site);
            // stricter than the browser's helper: below *.kawasaki.jp each name is of somebody else
            same(got.toString(), p[0].equals("a.b.kawasaki.jp") ? "" : p[2], "sites for " + p[0]);
        }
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
            trouble(What.BAD_ANSWER, () -> new Device(w).passwordKey("a.example", 0, false));
        }
    }

    /** A device with its marks, for what a phone does when a seed is replaced. */
    static Device device(int now, Integer old, List<Integer> asked) {
        return new Device(new Fake(m -> {
            Object r;
            if (m.get("method").equals("authority_get_keyset")) {
                r = map("slots", 1, "marks", List.of(mark(now)), "old", old == null ? List.of() : List.of(1),
                    "old_marks", old == null ? List.of() : List.of(mark(old)));
            } else if (m.get("method").equals("authority_get_everyday")) {
                int g = ((Long) ((Map<?, ?>) m.get("params")).get("generation")).intValue();
                asked.add(g);
                Branch b = step(new Branch(new byte[32], mark32(now)), g);
                r = map("chain_code", b.chain, "privkey", b.key);
            } else {
                r = map("key", mark32(now));
            }
            return new Object[] {map("id", m.get("id"), "result", r)};
        }));
    }

    static byte[] mark(int n) { return Arrays.copyOf(new byte[] {(byte) n}, 8); }

    static byte[] mark32(int n) { return Bytes.sha256(mark(n)); }

    static Keep keep(int wanted) throws Trouble {
        return Keep.of(Pairing.read(utf8("{\"kind\":\"allodial-key pairing 1\",\"id\":\"" + "ab".repeat(16)
            + "\",\"secret\":\"" + "cd".repeat(32)
            + "\",\"names\":{},\"generation\":" + wanted + "}")));
    }

    static void keeping() throws Exception {
        List<Integer> asked = new ArrayList<>();
        Keep phone = keep(1);
        phone.fetchKey(device(1, null, asked), phone.missing(), false);
        phone.startEmpty();
        Sites.Entry e = phone.sites().add("a.example", 1, "", false), d = phone.sites().add("b.example", 1, "", true);
        String first = phone.password(e, false);
        byte[] list = phone.sealedList();
        Keep pc = keep(1);
        pc.fetchKey(device(1, null, asked), 1, false);
        same(pc.merge(list), 2, "a list from the other");

        // the computer replaces the everyday key and changes a password
        pc.fetchKey(device(1, null, asked), 2, false);
        pc.sites().change(e.id, 2, false, Style.LONG);
        byte[] newer = pc.sealedList();
        try {
            phone.merge(newer);
            check(false, "a newer key is needed");
        } catch (Trouble.NeedsKey k) {
            same(k.generation, 2, "which");
        }
        phone.fetchKey(device(1, null, asked), 2, false);
        same(phone.merge(newer), 1, "then it opens");
        same(phone.generation(), 2, "and the newer key is used");
        Sites.Entry now = phone.sites().get(e.id);
        same(phone.password(now, true), first, "the password the site still has");
        check(!phone.password(now, false).equals(first), "and the new one");
        trouble(What.HAVE_KEY, () -> phone.fetchKey(device(1, null, asked), 2, false));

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
        later.fetchKey(device(1, null, asked), 1, false);
        same(later.generation(), 2, "an earlier key changes nothing");
        same(later.merge(list), 0, "nothing new");

        // device-only passwords, and a seed that was replaced or is another
        check(phone.devicePassword(device(1, null, asked), d, false).length() == 20, "from the device");
        trouble(What.SEED_REPLACED, () -> phone.devicePassword(device(5, 1, asked), d, false));
        trouble(What.SEED_REPLACED, () -> phone.devicePassword(device(6, null, asked), d, false));
        trouble(What.KEY_GONE, () -> phone.fetchKey(device(5, 1, asked), 0, false));
        trouble(What.OTHER_SEED, () -> phone.fetchKey(device(6, null, asked), 3, false));
        same(phone.generation(), 2, "nothing happened");
        phone.fetchKey(device(5, 1, asked), 3, false);
        check(phone.sites().get(d.id).now.old && !phone.sites().get(e.id).now.old, "marked");
        check(phone.devicePassword(device(5, 1, asked), phone.sites().get(d.id), false) != null,
            "the old seed is still there");
        trouble(What.KEY_GONE, () -> phone.devicePassword(device(5, null, asked), phone.sites().get(d.id), false));
        phone.fetchKey(device(6, null, asked), 4, true);
        same(phone.generation(), 4, "another seed, on purpose");
        phone.wipe();
        check(phone.sites() == null, "wiped");
    }

    public static void main(String[] args) throws Exception {
        files = Path.of(args[0]);
        Path repo = Path.of(args[1]);
        Object[] all = {"examples", (Act) () -> examples(repo.resolve("docs/examples.json")), "names", (Act)
            Main::names, "passwords", (Act) Main::passwords,
            "lists", (Act) Main::lists, "changes", (Act) Main::changes, "codes", (Act) Main::codes, "pairing", (Act)
                Main::pairing,
            "addresses", (Act) () -> addresses(repo.resolve("phone/assets/public_suffix_list.dat")), "forms", (Act)
                Main::forms,
            "cbor", (Act) Main::cbor, "wire", (Act) Main::wire, "keeping", (Act) Main::keeping};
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
