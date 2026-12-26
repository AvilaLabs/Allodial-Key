package org.avilalabs.allodialkey;

import android.app.Service;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PersistableBundle;

/** A copied password is taken back after half a minute.  A service, so that Android does not stop the app before that
 * when the person goes to paste it. */
public final class Clip extends Service {
    static final int SECONDS = 30;
    private final Handler later = new Handler(Looper.getMainLooper());
    // only heard while the app is in front, but then it says that something else was copied
    private final ClipboardManager.OnPrimaryClipChangedListener other = () -> {
        ClipDescription d = getSystemService(ClipboardManager.class).getPrimaryClipDescription();
        if (d != null && !getPackageName().contentEquals(String.valueOf(d.getLabel()))) stopSelf();
    };

    static void copy(Context c, String password) {
        ClipData d = ClipData.newPlainText(c.getPackageName(), password);
        PersistableBundle b = new PersistableBundle();
        b.putBoolean("android.content.extra.IS_SENSITIVE", true);       // EXTRA_IS_SENSITIVE, known since Android 13
        d.getDescription().setExtras(b);
        c.getSystemService(ClipboardManager.class).setPrimaryClip(d);
        c.startService(new Intent(c, Clip.class));
    }

    @Override public void onCreate() { getSystemService(ClipboardManager.class).addPrimaryClipChangedListener(other); }

    @Override public int onStartCommand(Intent i, int flags, int id) {
        later.removeCallbacksAndMessages(null);
        later.postDelayed(this::clear, SECONDS * 1000);
        return START_NOT_STICKY;
    }

    private void clear() {
        getSystemService(ClipboardManager.class).removePrimaryClipChangedListener(other);
        getSystemService(ClipboardManager.class).clearPrimaryClip();
        stopSelf();
    }

    @Override public void onTaskRemoved(Intent i) { clear(); }

    @Override public void onDestroy() {
        later.removeCallbacksAndMessages(null);
        getSystemService(ClipboardManager.class).removePrimaryClipChangedListener(other);
    }

    @Override public IBinder onBind(Intent i) { return null; }
}
