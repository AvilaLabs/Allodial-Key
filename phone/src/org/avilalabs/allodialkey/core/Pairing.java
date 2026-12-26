package org.avilalabs.allodialkey.core;

import java.util.Map;

/** What the computer shows to connect a phone: an unlock secret made for it by the device, and which everyday key to
 * ask the device for (host/desktop/computers.py). */
public final class Pairing {
    private static final String KIND = "allodial-key pairing 1";
    final byte[] id, secret;
    final int generation;

    private Pairing(byte[] id, byte[] secret, int generation) {
        this.id = id;
        this.secret = secret;
        this.generation = generation;
    }

    public static Pairing read(byte[] raw) throws Trouble {
        try {
            Map<?, ?> d = Sites.map(Json.read(raw));
            if (Sites.KIND.equals(d.get("kind"))) throw new Trouble(Trouble.What.LIST_NOT_PAIRING);
            byte[] id = Bytes.unhex(Sites.text(d.get("id")), 16), secret = Bytes.unhex(Sites.text(d.get("secret")), 32);
            if (!KIND.equals(d.get("kind")) || id == null || secret == null) throw new Json.Bad("kind");
            Sites.map(d.get("names"));      // of the other computers: not used here
            return new Pairing(id, secret, (int) Sites.number(d.get("generation"), Sites.GENERATION_MAX));
        } catch (Json.Bad e) {
            throw new Trouble(Trouble.What.NOT_A_PAIRING);
        }
    }

    static boolean isPairing(byte[] raw) {
        try {
            return KIND.equals(Sites.map(Json.read(raw)).get("kind"));
        } catch (Json.Bad e) {
            return false;
        }
    }
}
