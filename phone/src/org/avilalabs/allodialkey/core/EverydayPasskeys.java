package org.avilalabs.allodialkey.core;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.List;

/** The weaker kind of passkey, which comes from the everyday key (docs/PASSKEYS.md section 7, and passkeys.py in host/).  The
 * device's kind is made elsewhere in the tree, where nothing on the phone leads. */
final class EverydayPasskeys {
    static final int SALT = 16;
    private static final String TAG = "authority/v0/everyday-passkey/";

    private EverydayPasskeys() { }

    /** What all of a site's are made from.  Every seed's branch is needed. */
    static byte[] secret(List<Branch> branches, String site) {
        if (!Passwords.nameValid(site)) throw new IllegalArgumentException("site");
        return Passwords.combined(TAG + "multi", branches, Branch.words(TAG + "site", site));
    }

    static byte[] id(byte[] secret, byte[] salt) {
        if (secret.length != 32 || salt.length != SALT) throw new IllegalArgumentException("salt");
        return Bytes.join(salt, Arrays.copyOf(Bytes.tagged(TAG + "id", secret, salt), PasskeyRequest.ID - SALT));
    }

    /** The private key, or null if the id is of another kind or key.  One salt in four thousand million gives none either. */
    static byte[] key(byte[] secret, byte[] id) {
        if (id.length != PasskeyRequest.ID) return null;
        byte[] salt = Arrays.copyOf(id, SALT);
        if (!Arrays.equals(id(secret, salt), id)) return null;
        byte[] k = Bytes.tagged(TAG + "key", secret, salt);
        BigInteger n = new BigInteger(1, k);
        return n.signum() == 0 || n.compareTo(P256.ORDER) >= 0 ? null : k;
    }
}
