package org.avilalabs.allodialkey.core;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;
import javax.crypto.KeyAgreement;

/** ECDSA on NIST's P-256 with SHA-256, for passkeys that the phone makes itself (docs/PASSKEYS.md).  Sites take no other curve
 * from everybody, and nothing else in this app uses it.
 *
 * Android does everything that touches the secret.  It has no call for the public key of a secret, but agreeing on a key with
 * the curve's own base point gives its x, and of the two points with that x the right one is where a signature fits. */
final class P256 {
    static final BigInteger ORDER = new BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
    private static final byte[] TRY = Bytes.ascii("which of the two");

    private P256() { }

    private static ECParameterSpec curve() throws GeneralSecurityException {
        AlgorithmParameters a = AlgorithmParameters.getInstance("EC");
        a.init(new ECGenParameterSpec("secp256r1"));
        return a.getParameterSpec(ECParameterSpec.class);
    }

    private static PrivateKey secret(byte[] secret) throws GeneralSecurityException {
        BigInteger d = new BigInteger(1, secret);
        if (secret.length != 32 || d.signum() == 0 || d.compareTo(ORDER) >= 0) throw new IllegalArgumentException("key");
        return KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(d, curve()));
    }

    private static PublicKey point(BigInteger x, BigInteger y) throws GeneralSecurityException {
        return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(x, y), curve()));
    }

    private static byte[] signed(PrivateKey k, byte[] message) throws GeneralSecurityException {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(k);
        s.update(message);
        return s.sign();
    }

    private static boolean fits(PublicKey k, byte[] message, byte[] signature) throws GeneralSecurityException {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initVerify(k);
        s.update(message);
        return s.verify(signature);
    }

    static boolean verify(byte[] key, byte[] message, byte[] signature) {
        try {
            return fits(point(new BigInteger(1, Arrays.copyOf(key, 32)), new BigInteger(1, Arrays.copyOfRange(key, 32, 64))), message, signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** x || y */
    static byte[] publicKey(byte[] secret) {
        try {
            ECParameterSpec c = curve();
            PrivateKey k = secret(secret);
            KeyAgreement a = KeyAgreement.getInstance("ECDH");
            a.init(k);
            a.doPhase(point(c.getGenerator().getAffineX(), c.getGenerator().getAffineY()), true);
            byte[] first = a.generateSecret(), sample = signed(k, TRY);
            BigInteger p = ((ECFieldFp) c.getCurve().getField()).getP(), x = new BigInteger(1, first);
            BigInteger y = x.pow(3).add(c.getCurve().getA().multiply(x)).add(c.getCurve().getB()).mod(p)
                .modPow(p.add(BigInteger.ONE).shiftRight(2), p);       // a square root, since p is 3 modulo 4
            for (BigInteger one : new BigInteger[] {y, p.subtract(y)})
                if (fits(point(x, one), TRY, sample)) return Bytes.join(number(x), number(one));
            throw new IllegalStateException("no key fits");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A signature in DER, as sites expect it.  One that a fault has spoiled could give the key away, so it goes nowhere. */
    static byte[] sign(byte[] secret, byte[] message) {
        try {
            byte[] out = signed(secret(secret), message);
            if (!verify(publicKey(secret), message, out)) throw new IllegalStateException("a fault");
            return out;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] number(BigInteger n) {
        byte[] raw = n.toByteArray(), out = new byte[32];
        int size = Math.min(32, raw.length);
        System.arraycopy(raw, raw.length - size, out, 32 - size, size);
        return out;
    }
}
