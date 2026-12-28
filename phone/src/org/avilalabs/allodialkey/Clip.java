package org.avilalabs.allodialkey;

import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PersistableBundle;

/** A copied password is taken back after half a minute, or when the screen goes off.  A service, so that Android does not stop the app before that
 * when the person goes to paste it. */
public final class Clip extends Service {
    static final int SECONDS = 30;
    private static final String MARK = "copied";
    private static boolean runs;
    private static long at;         // when ours was put there, by which it is told from what others copy.  0: not known
    private final Handler later = new Handler(Looper.getMainLooper());
    // only heard while the app is in front, but then it says that something else was copied
    private final ClipboardManager.OnPrimaryClipChangedListener other = () -> {
        if (when(this) != 0 && when(this) != at) done(this);
    };
    private final BroadcastReceiver dark = new BroadcastReceiver() {        // the clock may stand still from then on
        @Override public void onReceive(Context c, Intent i) { clear(); }
    };

    /** When what is on the clipboard was put there.  0 if Android does not say, as while another app is in front. */
    private static long when(Context c) {
        ClipDescription d = c.getSystemService(ClipboardManager.class).getPrimaryClipDescription();
        return d == null ? 0 : d.getTimestamp();
    }

    static void copy(Context c, String password) {
        ClipData d = ClipData.newPlainText("", password);
        PersistableBundle b = new PersistableBundle();
        b.putBoolean("android.content.extra.IS_SENSITIVE", true);       // EXTRA_IS_SENSITIVE, known since Android 13
        d.getDescription().setExtras(b);
        c.getSystemService(ClipboardManager.class).setPrimaryClip(d);
        at = when(c);
        Vault.seen(c).edit().putLong(MARK, at).commit();
        c.startService(new Intent(c, Clip.class));
    }

    /** If Android stopped the app before the half minute was over, take it back now.  Called when a window of ours is in
     * front, where Android says what is on the clipboard. */
    static void sweep(Context c) {
        if (runs || !Vault.seen(c).contains(MARK)) return;
        take(c, Vault.seen(c).getLong(MARK, 0));
    }

    private static void take(Context c, long mark) {
        long now = when(c);
        if (now == 0 || mark == 0 || now == mark) c.getSystemService(ClipboardManager.class).clearPrimaryClip();
        Vault.seen(c).edit().remove(MARK).apply();
    }

    private static void done(Clip c) {
        Vault.seen(c).edit().remove(MARK).apply();
        c.stopSelf();
    }

    @Override public void onCreate() {
        runs = true;
        getSystemService(ClipboardManager.class).addPrimaryClipChangedListener(other);
        IntentFilter off = new IntentFilter(Intent.ACTION_SCREEN_OFF);
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(dark, off, Context.RECEIVER_NOT_EXPORTED);
        else registerReceiver(dark, off);       // only Android itself can send this one
    }

    @Override public int onStartCommand(Intent i, int flags, int id) {
        later.removeCallbacksAndMessages(null);
        later.postDelayed(this::clear, SECONDS * 1000);
        return START_NOT_STICKY;
    }

    private void clear() {
        getSystemService(ClipboardManager.class).removePrimaryClipChangedListener(other);
        take(this, at);
        stopSelf();
    }

    @Override public void onTaskRemoved(Intent i) { clear(); }

    @Override public void onDestroy() {
        runs = false;
        unregisterReceiver(dark);
        later.removeCallbacksAndMessages(null);
        getSystemService(ClipboardManager.class).removePrimaryClipChangedListener(other);
    }

    @Override public IBinder onBind(Intent i) { return null; }
}
