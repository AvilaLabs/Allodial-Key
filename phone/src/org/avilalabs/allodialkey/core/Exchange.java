package org.avilalabs.allodialkey.core;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.avilalabs.allodialkey.core.Trouble.What;

/** The exchange of owner signatures that a dishonest device cannot hide anything in (docs/DESIGN.md section 7).  Only this
 * app is on the cable, so it sees to the order: the device commits itself first, and hears the random numbers after that.
 * Nothing goes further that was not checked here. */
final class Exchange {
    /** What has to be signed, made from the first answer of the device, which says the keys. */
    interface Hash { byte[] of(Map<?, ?> first) throws Trouble; }

    /** One for each seed that signed. */
    final List<byte[]> keys = new ArrayList<>(), points = new ArrayList<>(), signatures = new ArrayList<>(),
        hashSignatures = new ArrayList<>();

    private Exchange() { }

    /** Whether the device's own part and the random number are both in the signature, and nothing else. */
    static boolean isHonest(byte[] point, byte[] random, byte[] signature) {
        byte[] nonce = Native.added(point, Bytes.tagged("s2c/schnorr/point", point, random));
        return nonce != null && Arrays.equals(Arrays.copyOfRange(nonce, 1, 33), Arrays.copyOf(signature, 32));
    }

    /** `slots`: null for a request that is answered with the keys of the seeds that sign, and then the hash-based
     * signatures stay on the device.  Else it is answered with the keys of every seed, and these ones sign. */
    static Exchange run(Device d, String method, Map<String, Object> params, List<?> randoms, int[] slots, Hash hash)
        throws IOException, Trouble, Device.Refusal {
        Exchange out = new Exchange();
        List<Object> commitments = new ArrayList<>();
        for (Object r : randoms) commitments.add(Bytes.tagged("s2c/schnorr/data", (byte[]) r));
        Map<String, Object> p = new LinkedHashMap<>(params);
        p.put("ae_host_commitments", commitments);
        Object reply = d.call(method, p, Device.WAIT_MS);
        boolean done = false;
        try {
            Map<?, ?> first = Device.map(reply);
            byte[] h = hash.of(first);
            if (!Arrays.equals(Device.bytes(first.get("id"), 32), h)) throw new Trouble(What.BAD_SIGNATURE);
            List<?> signing = (List<?>) first.get("signing"), said = (List<?>) first.get("keys");
            if (signing.size() != randoms.size() || slots == null && said.size() != randoms.size()) throw new Trouble(What.BAD_ANSWER);
            List<byte[]> parts = new ArrayList<>(), hashKeys = new ArrayList<>();
            Set<String> seen = new HashSet<>();
            for (int i = 0; i < randoms.size(); i++) {
                List<?> pair = (List<?>) said.get(slots == null ? i : slots[i] - 1);
                byte[] point = Device.bytes(((List<?>) signing.get(i)).get(0), 33), key = Device.bytes(pair.get(0), 32);
                // the same key twice would be one seed signing for two
                if (!Errand.isPoint(point) || !Errand.isPoint(Bytes.join(new byte[] {2}, key)) || !seen.add(Bytes.hex(key)))
                    throw new Trouble(What.BAD_ANSWER);
                out.points.add(point);
                out.keys.add(key);
                if (slots == null) continue;
                parts.add(Device.bytes(((List<?>) signing.get(i)).get(1), 16));
                hashKeys.add(Device.bytes(pair.get(1), 32));
            }
            Map<?, ?> second = Device.map(d.call("authority_signature", Map.of("ae_host_entropies", randoms), Device.WAIT_MS));
            List<?> made = (List<?>) second.get("signatures");
            if (made.size() != randoms.size()) throw new Trouble(What.BAD_ANSWER);
            for (int i = 0; i < randoms.size(); i++) {
                byte[] point = out.points.get(i), signature = Device.bytes(made.get(i), 64);
                if (!isHonest(point, (byte[]) randoms.get(i), signature) || !Native.verify(out.keys.get(i), h, signature)) throw new Trouble(What.BAD_SIGNATURE);
                out.signatures.add(signature);
            }
            if (slots != null) {
                long pieces = (Long) second.get("hash_signature_parts");
                if (pieces < 1 || pieces > 16) throw new Trouble(What.BAD_ANSWER);
                for (int i = 0; i < slots.length; i++) {
                    byte[] whole = {};
                    for (long k = 0; k < pieces; k++) {
                        Object piece = d.call("authority_hash_signature", Map.of("part", k, "signer", (long) i), Device.WAIT_MS);
                        whole = Bytes.join(whole, (byte[]) piece);
                    }
                    byte[] random = Bytes.tagged("authority/v0/slh-dsa/randomizer", parts.get(i), (byte[]) randoms.get(i));
                    // the random part is the one agreed on, and with that every byte is
                    if (whole.length < 16 || !Arrays.equals(Arrays.copyOf(whole, 16), Arrays.copyOf(random, 16))
                        || !Native.hashVerify(hashKeys.get(i), h, whole)) throw new Trouble(What.BAD_SIGNATURE);
                    out.hashSignatures.add(whole);
                }
            }
            done = true;
        } catch (ClassCastException | NullPointerException | IndexOutOfBoundsException e) {
            throw new Trouble(What.BAD_ANSWER);
        } finally {
            if (!done) d.cancel();      // it waits for the next message of the exchange
        }
        return out;
    }
}
