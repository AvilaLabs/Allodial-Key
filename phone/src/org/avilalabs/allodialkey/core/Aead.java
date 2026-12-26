package org.avilalabs.allodialkey.core;

import java.security.GeneralSecurityException;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** ChaCha20-Poly1305 (RFC 8439), the tag at the end. */
final class Aead {
    private Aead() { }

    static byte[] seal(byte[] key, byte[] nonce, byte[] aad, byte[] data) {
        try {
            return run(Cipher.ENCRYPT_MODE, key, nonce, aad, data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Null if it was not made with this key, or was changed since. */
    static byte[] open(byte[] key, byte[] nonce, byte[] aad, byte[] sealed) {
        try {
            return sealed.length < 16 ? null : run(Cipher.DECRYPT_MODE, key, nonce, aad, sealed);
        } catch (AEADBadTagException e) {
            return null;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] run(int mode, byte[] key, byte[] nonce, byte[] aad,
        byte[] data) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance(System.getProperty("java.vm.name", "").equals("Dalvik")
            ? "ChaCha20/Poly1305/NoPadding" : "ChaCha20-Poly1305");     // two names for the same thing
        c.init(mode, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
        c.updateAAD(aad);
        return c.doFinal(data);
    }
}
