package org.avilalabs.allodialkey;

import android.app.KeyguardManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import android.security.keystore.UserNotAuthenticatedException;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;

import org.avilalabs.allodialkey.core.Asked;
import org.avilalabs.allodialkey.core.Bytes;
import org.avilalabs.allodialkey.core.Keep;
import org.avilalabs.allodialkey.core.Trouble;
import org.avilalabs.allodialkey.core.Trouble.What;

/** What the app keeps, open or sealed.  Two files: `secrets`, sealed by a key that Android holds and lets this app use
 * for a minute after the person unlocked it, and `list`, sealed by the everyday key as on a computer.  Main thread
 * only. */
final class Vault {
    static final int SECONDS = 60;
    private static final String ALIAS = "secrets", STORE = "AndroidKeyStore";
    private static final byte[] AAD = Bytes.ascii("allodial-key phone 1");

    static Keep keep;       // null while locked
    static final Set<Runnable> LOCKED = new LinkedHashSet<>();      // who hears that it was locked
    private static final Handler LATER = new Handler(Looper.getMainLooper());
    private static final Runnable LOCK = Vault::lock;
    private static int open;        // how many of our windows can be seen
    private static long left;
    private static BroadcastReceiver dark;      // hears that the screen went off

    private Vault() { }

    // -- locking

    static void enter(Context c) {
        if (dark == null) {
            dark = new BroadcastReceiver() {
                @Override public void onReceive(Context c, Intent i) { lock(); }
            };
            IntentFilter off = new IntentFilter(Intent.ACTION_SCREEN_OFF);
            Context app = c.getApplicationContext();
            if (Build.VERSION.SDK_INT >= 33) app.registerReceiver(dark, off, Context.RECEIVER_NOT_EXPORTED);
            else app.registerReceiver(dark, off);       // only Android itself can send this one
        }
        LATER.removeCallbacks(LOCK);
        if (open++ == 0 && keep != null && SystemClock.elapsedRealtime() - left > SECONDS * 1000) lock();
    }

    /** The clock may stand still while the phone sleeps, so enter() looks at the time too. */
    static void leave() {
        if (--open > 0) return;
        left = SystemClock.elapsedRealtime();
        LATER.postDelayed(LOCK, SECONDS * 1000);
    }

    static void lock() {
        if (keep != null) keep.wipe();
        keep = null;
        for (Runnable r : new ArrayList<>(LOCKED)) r.run();
    }

    // -- the files

    private static File file(Context c, String name) { return new File(c.getNoBackupFilesDir(), name); }

    /** What Messages had signed.  It outlasts the lock, and there is nothing in it to seal. */
    static Asked asked(Context c) throws Trouble { return new Asked(file(c, "asked")); }

    static boolean exists(Context c) { return file(c, "secrets").exists(); }

    static boolean hasScreenLock(Context c) { return c.getSystemService(KeyguardManager.class).isDeviceSecure(); }

    private static void write(File f, byte[] data) throws IOException {
        File next = new File(f.getPath() + ".next");
        try (FileOutputStream out = new FileOutputStream(next)) {
            out.write(data);
            out.getFD().sync();
        }
        if (!next.renameTo(f)) throw new IOException("rename");
    }

    /** Open it, which needs the person to have unlocked it just now. */
    static void open(Context c) throws Trouble, UserNotAuthenticatedException {
        byte[] plain = null;
        try {
            byte[] raw = Files.readAllBytes(file(c, "secrets").toPath());
            Cipher g = Cipher.getInstance("AES/GCM/NoPadding");
            Key key = key();
            if (key == null) throw new Trouble(What.KEY_LOST);
            g.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, raw, 0, 12));
            g.updateAAD(AAD);
            plain = g.doFinal(raw, 12, raw.length - 12);
            Keep k = Keep.read(plain);
            byte[] list = list(c, k);
            if (list != null) k.load(list);
            if (file(c, "synced").exists()) k.synced(Files.readAllBytes(file(c, "synced").toPath()));
            keep = k;
        } catch (UserNotAuthenticatedException e) {
            throw e;
        } catch (KeyPermanentlyInvalidatedException | AEADBadTagException e) {      // or it is a new key
            throw new Trouble(What.KEY_LOST);
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            throw new Trouble(What.INSIDE, e.toString());
        } finally {
            Bytes.wipe(plain);
        }
    }

    /** The list; or, if the app was stopped between its two files, the one that was about to take its place.  Null if
     * there is none. */
    private static byte[] list(Context c, Keep k) throws IOException {
        File f = file(c, "list");
        byte[] now = f.exists() ? Files.readAllBytes(f.toPath()) : null;
        File due = file(c, "list.due");
        if (due.exists()) {
            byte[] later = Files.readAllBytes(due.toPath());
            // the older one may still open too, and lacks which seeds were replaced
            if (k.opens(later) && (now == null || !k.opens(now) || k.isOfNow(later) && !k.isOfNow(now))) return later;
        }
        return now;
    }

    /** Null if there is none. */
    private static Key key() throws GeneralSecurityException, IOException {
        KeyStore s = KeyStore.getInstance(STORE);
        s.load(null);
        return s.getKey(ALIAS, null);
    }

    private static Key make(boolean strong) throws GeneralSecurityException {
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        g.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(SECONDS,
                KeyProperties.AUTH_DEVICE_CREDENTIAL | KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setIsStrongBoxBacked(strong).build());
        try {
            return g.generateKey();
        } catch (StrongBoxUnavailableException e) {
            if (strong) return make(false);
            throw e;
        }
    }

    /** Keep both files.  The person has to have unlocked the app in the last minute, or has to do so again. */
    static void save(Context c) throws Trouble, UserNotAuthenticatedException {
        byte[] list = keep.sites() == null ? null : keep.sealedList(), plain = keep.secrets();
        try {
            Cipher g = Cipher.getInstance("AES/GCM/NoPadding");
            Key key = key();
            g.init(Cipher.ENCRYPT_MODE, key != null ? key : make(true));
            g.updateAAD(AAD);
            byte[] sealed = Bytes.join(g.getIV(), g.doFinal(plain));
            if (list != null) write(file(c, "list.due"), list);
            write(file(c, "secrets"), sealed);
            if (list != null && !file(c, "list.due").renameTo(file(c, "list"))) throw new IOException("rename");
            keep.kept();
        } catch (UserNotAuthenticatedException e) {
            throw e;
        } catch (KeyPermanentlyInvalidatedException e) {
            throw new Trouble(What.KEY_LOST);
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            throw new Trouble(What.NOT_KEPT, e.toString());
        } finally {
            Bytes.wipe(plain);
        }
    }

    /** Keep a change to the list.  If that fails there was none: what is shown is what is kept. */
    static void saveList(Context c) throws Trouble {
        try {
            saveSyncedList(c);
        } catch (Trouble t) {
            try {
                if (t.what == What.NOT_KEPT) keep.goBack(list(c, keep));
            } catch (IOException x) {       // nor can it be read now
            }
            throw t;
        }
    }

    /** Keep the list as a sync left it.  If that fails it stays as it is, and can be tried again. */
    static void saveSyncedList(Context c) throws Trouble {
        try {
            write(file(c, "list"), keep.sealedList());
        } catch (IOException e) {
            throw new Trouble(What.NOT_KEPT, e.toString());
        }
    }

    /** Keep how the list here and the device's stand. */
    static void saveSynced(Context c) throws Trouble {
        try {
            write(file(c, "synced"), keep.synced().write());
        } catch (IOException e) {
            throw new Trouble(What.NOT_KEPT, e.toString());
        }
    }

    /** What the person has seen or put away: nothing that has to be sealed. */
    static SharedPreferences seen(Context c) { return c.getSharedPreferences("seen", Context.MODE_PRIVATE); }

    /** Forget everything on this phone.  Without the key what was in the files is gone, whatever the storage does. */
    static void forget(Context c) throws Trouble {
        try {
            KeyStore s = KeyStore.getInstance(STORE);
            s.load(null);
            s.deleteEntry(ALIAS);
        } catch (GeneralSecurityException | IOException e) {
            throw new Trouble(What.INSIDE, e.toString());
        }
        for (String name : Arrays.asList("secrets", "secrets.next", "list", "list.next", "list.due", "list.due.next",
            "synced", "synced.next", "asked")) file(c, name).delete();
        seen(c).edit().clear().apply();
        lock();
    }
}
