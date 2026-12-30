package org.avilalabs.allodialkey.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.avilalabs.allodialkey.core.Trouble.What;

/** What a browser asks for a page: a new passkey, or to sign in with one (docs/PASSKEYS.md, and passkeys.py and vault.py in
 * host/).  The device makes both.  Here is what stands around that, as browsers and sites expect it. */
public final class PasskeyRequest {
    static final int IDS_MAX = 32, ID = Sites.PASSKEY_ID, FLAGS = 0x1d;       // present, verified, can be backed up and is
    private static final long ES256 = -7;       // the one kind of signature made here, by the number sites ask for it with

    /** Whether it asks for a new one. */
    public final boolean isNew;
    /** The site as the standard means it: the name at the page's address, or one above it. */
    public final String site;
    /** The page's own words for the account, or empty. */
    public final String login;
    /** Those it names that could be ours.  With a new one: what the account has already. */
    final List<byte[]> ids = new ArrayList<>();
    /** Whether it named any at all.  If not, this side has to know the accounts. */
    public final boolean isNamed;
    final byte[] user;
    private final byte[] client, hash;
    private final boolean props;

    private PasskeyRequest(boolean isNew, Map<?, ?> d, String origin, byte[] hash, Address addresses) throws Json.Bad, Trouble {
        String host = Address.hostOf(origin);
        if (host == null) throw new Trouble(What.NO_PASSKEYS_HERE);
        Object name = isNew ? Sites.map(d.get("rp")).get("id") : d.get("rpId");
        this.isNew = isNew;
        site = name == null ? host : Sites.text(name);
        if (!Passwords.nameValid(site)) throw new Json.Bad("site");
        if (!addresses.covers(site, host)) throw new Trouble(What.OTHER_SITE);
        String challenge = Sites.text(d.get("challenge"));
        bytes(challenge);
        Object listed = d.get(isNew ? "excludeCredentials" : "allowCredentials");
        List<?> all = listed == null ? List.of() : list(listed);
        isNamed = !all.isEmpty();
        for (Object o : all) {
            byte[] id = bytes(Sites.map(o).get("id"));
            if (id.length == ID && ids.stream().noneMatch(i -> java.util.Arrays.equals(i, id))) ids.add(id);
        }
        if (isNew) {
            Map<?, ?> u = Sites.map(d.get("user"));
            user = bytes(u.get("id"));
            if (user.length == 0 || user.length > Sites.USER_MAX) throw new Json.Bad("user");
            login = Sites.plain(u.get("name") == null ? "" : Sites.text(u.get("name")), Sites.LOGIN_MAX);
            boolean ours = false;
            List<?> kinds = d.get("pubKeyCredParams") == null ? List.of() : list(d.get("pubKeyCredParams"));
            for (Object o : kinds) ours |= ((Object) ES256).equals(Sites.map(o).get("alg"));
            if (!ours && !kinds.isEmpty()) throw new Trouble(What.OTHER_KIND);
        } else {
            user = new byte[0];
            login = "";
        }
        props = d.get("extensions") instanceof Map && Boolean.TRUE.equals(((Map<?, ?>) d.get("extensions")).get("credProps"));
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("type", isNew ? "webauthn.create" : "webauthn.get");
        c.put("challenge", challenge);
        c.put("origin", origin.endsWith("/") ? origin.substring(0, origin.length() - 1) : origin);
        c.put("crossOrigin", false);
        client = Json.write(c).getBytes(StandardCharsets.UTF_8);
        // a browser writes that itself and gives its hash, since it knows more about the page
        this.hash = hash == null ? Bytes.sha256(client) : hash.clone();
        if (this.hash.length != 32) throw new Json.Bad("hash");
    }

    /** `origin` and `hash` are the browser's word, so it has to be one that is known to tell the truth. */
    public static PasskeyRequest read(boolean isNew, String json, String origin, byte[] hash, Address addresses) throws Trouble {
        try {
            return new PasskeyRequest(isNew, Sites.map(Json.read(json.getBytes(StandardCharsets.UTF_8))), "" + origin, hash, addresses);
        } catch (Json.Bad | NullPointerException e) {
            throw new Trouble(What.NOT_A_LINK);
        }
    }

    private static List<?> list(Object o) throws Json.Bad {
        if (!(o instanceof List)) throw new Json.Bad("list");
        return (List<?>) o;
    }

    private static byte[] bytes(Object o) throws Json.Bad {
        String t = Sites.text(o);
        if (!t.matches("[A-Za-z0-9_-]*") || t.length() % 4 == 1) throw new Json.Bad("not base64url");
        return Base64.getUrlDecoder().decode(t);
    }

    private static String b64(byte[] raw) { return Base64.getUrlEncoder().withoutPadding().encodeToString(raw); }

    /** Whether the page names this one of the list. */
    public boolean names(Sites.Passkey e) { return ids.stream().anyMatch(i -> e.id.equals(Bytes.hex(i))); }

    /** Whether it names any that this device could have made, also if the list does not know it. */
    public boolean couldBeOurs() { return !ids.isEmpty(); }

    /** What gets signed besides the authenticator's data. */
    byte[] hash() { return hash.clone(); }

    /** The first bytes of the authenticator data: the site, and how the person was checked.  Nobody counts, so the number is 0. */
    static byte[] data(String site, int flags) {
        return Bytes.join(Bytes.sha256(Bytes.ascii(site)), new byte[] {(byte) flags}, new byte[4]);
    }

    /** The answer for a new one. */
    String made(byte[] id, byte[] key) {
        byte[] x = java.util.Arrays.copyOf(key, 32), y = java.util.Arrays.copyOfRange(key, 32, 64);
        // the maker's number is zeros, and the key is written {1: 2, 3: -7, -1: 1, -2: x, -3: y}
        byte[] data = Bytes.join(data(site, FLAGS | 0x40), new byte[16], new byte[] {0, (byte) id.length}, id,
            Bytes.unhex("a5010203262001215820", 10), x, Bytes.unhex("225820", 3), y);
        byte[] told = Bytes.join(new byte[] {(byte) 0xa3, 0x63}, Bytes.ascii("fmt"), new byte[] {0x64}, Bytes.ascii("none"), new byte[] {0x67},
            Bytes.ascii("attStmt"), new byte[] {(byte) 0xa0, 0x68}, Bytes.ascii("authData"), new byte[] {0x58, (byte) data.length}, data);
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("clientDataJSON", b64(client));
        r.put("attestationObject", b64(told));
        r.put("authenticatorData", b64(data));
        r.put("publicKey", b64(Bytes.join(Bytes.unhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004", 27), key)));
        r.put("publicKeyAlgorithm", ES256);
        r.put("transports", List.of("internal"));
        return answer(id, r, props ? Map.of("credProps", Map.of("rk", true)) : Map.of());
    }

    /** The answer that signs in.  `user`: the site's own number for the account, if the list has it. */
    String signed(byte[] id, byte[] signature, byte[] user) {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("clientDataJSON", b64(client));
        r.put("authenticatorData", b64(data(site, FLAGS)));
        r.put("signature", b64(signature));
        if (user.length > 0) r.put("userHandle", b64(user));
        return answer(id, r, Map.of());
    }

    private static String answer(byte[] id, Map<String, Object> response, Map<String, Object> extensions) {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("id", b64(id));
        d.put("rawId", b64(id));
        d.put("type", "public-key");
        d.put("authenticatorAttachment", "platform");
        d.put("clientExtensionResults", new TreeMap<>(extensions));
        d.put("response", response);
        return Json.write(d);
    }
}
