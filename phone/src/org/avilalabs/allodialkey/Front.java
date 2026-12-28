package org.avilalabs.allodialkey;

import android.app.Activity;
import android.os.Bundle;
import android.os.SystemClock;
import android.view.MotionEvent;
import android.widget.Toast;

/** A window that takes touches only while the person can see what they press.  Another app may open this one with an
 * animation that hides it while touches go to it already, or have something of its own over the words beside a button. */
abstract class Front extends Activity {
    private static final int LOOK_MS = 400;         // to see what is there
    private static final int LONGEST_MS = 7000;     // no animation takes longer.  For when Android never says that it ended
    private long focused, entered;      // since when it is in front, and since when it is there entirely.  0: not now
    private boolean taken;

    @Override protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Object before = getLastNonConfigurationInstance();       // turned round, or the language changed: it was there
        if (before != null) entered = (long) before;
    }

    @Override public Object onRetainNonConfigurationInstance() {
        return entered == 0 ? null : entered;
    }

    @Override public void onWindowFocusChanged(boolean has) {
        super.onWindowFocusChanged(has);
        focused = has ? SystemClock.uptimeMillis() : 0;
    }

    @Override public void onEnterAnimationComplete() {
        super.onEnterAnimationComplete();
        entered = SystemClock.uptimeMillis();
    }

    @Override protected void onStop() {
        super.onStop();
        if (!isChangingConfigurations()) entered = 0;
    }

    private boolean isPlain(MotionEvent e) {
        long now = SystemClock.uptimeMillis();
        if (focused == 0 || now - (entered == 0 ? focused + LONGEST_MS - LOOK_MS : Math.max(focused, entered)) < LOOK_MS) return false;
        if ((e.getFlags() & (MotionEvent.FLAG_WINDOW_IS_OBSCURED | MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) == 0) return true;
        Toast.makeText(this, R.string.covered_by, Toast.LENGTH_LONG).show();
        return false;
    }

    @Override public boolean dispatchTouchEvent(MotionEvent e) {
        if (e.getActionMasked() == MotionEvent.ACTION_DOWN) taken = isPlain(e);
        return !taken || super.dispatchTouchEvent(e);
    }
}
