package org.avilalabs.allodialkey;

import android.app.PendingIntent;
import android.content.Intent;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbManager;
import android.os.Handler;
import android.os.Looper;
import android.widget.TextView;
import java.io.IOException;

import org.avilalabs.allodialkey.core.Device;
import org.avilalabs.allodialkey.core.Keep;
import org.avilalabs.allodialkey.core.Line;
import org.avilalabs.allodialkey.core.Trouble;
import org.avilalabs.allodialkey.core.Trouble.What;

/** Something only the device can give.  It waits for the cable, the PIN and the approval, and says which is due.  The
 * list and the device's are made the same after it, whatever it was for. */
final class Cable extends Page {
    interface Work { void run(Keep k, Device d, boolean otherSeed, boolean over) throws Exception; }

    private final int why, approve;
    private final Work work;        // null: there is only the list to sync
    private final Runnable then;
    private boolean otherSeed, over;        // what the person said to go on with
    private boolean due;            // what came is not kept yet
    private Talk talk;
    private Trouble failed, unsynced;
    private int came;               // how many sites from the device

    Cable(MainActivity on, int why, int approve, Work work, Runnable then) {
        super(on);
        this.why = why;
        this.approve = approve;
        this.work = work;
        this.then = then;
    }

    /** Get an everyday key.  `copy`: the saved copy of the list that needs it, if one does. */
    static Cable key(MainActivity on, int why, Trouble.NeedsKey need, byte[] copy, Runnable then) {
        return new Cable(on, why, R.string.approve_key, (k, d, other, over) -> {
            if (!k.lacks(need, copy)) return;       // it came before something failed
            if (need.how != null) k.fetchKey(d, need.how);
            else k.fetchKey(d, copy, other);
        }, then);
    }

    /** Get the one that the computer told of. */
    static Cable paired(MainActivity on, int why, Runnable then) {
        return new Cable(on, why, R.string.approve_key, (k, d, other, over) -> {
            if (k.missing() >= 0) k.fetchPaired(d, other, over);
        }, then);
    }

    static void sync(MainActivity on) { on.go(new Cable(on, R.string.sync_why, 0, null, () -> { })); }

    @Override void draw() {
        title(on.getText(R.string.cable));
        TextView words = say(on.getText(why));
        if (failed == null) keepOn(words);
        if (failed != null) {
            say(on.words(failed), R.color.red,
                24).setAccessibilityLiveRegion(android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE);
            boolean seed = failed.what == What.OTHER_SEED, list = (failed.what == What.OTHER_LIST || failed.what == What.NEWER_APP)
                && Vault.keep.sites() != null && !Vault.keep.sites().shown().isEmpty();       // or nothing would take its place
            if (list) say(on.getText(R.string.list_over_why), R.color.red, 10);
            else if (failed.what == What.OTHER_LIST) say(on.getText(R.string.list_none_here), R.color.red, 10);
            if (seed || list) {
                pill(Look.Pill.SOFT, seed ? R.string.seed_on_purpose : R.string.list_over, 24, () -> {
                    otherSeed |= seed;
                    over |= list;
                    begin();
                });
            }
            pill(Look.Pill.FULL, R.string.again, seed || list ? 10 : 24, this::begin);
        } else {
            say(on.getText(talk == null ? R.string.plug : talk.step), R.color.ink, 24)
                .setAccessibilityLiveRegion(android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE);
            if (talk == null || talk.step == R.string.plug) say(on.getText(R.string.plug_dark), R.color.mid, 12);
            pill(Look.Pill.PLAIN, R.string.cancel, 24, on::onBackPressed);
        }
    }

    @Override void shown() { begin(); }

    /** While only the list is still under way, to stop is to stop that. */
    @Override boolean back() {
        if (talk == null || !talk.worked) return false;
        talk.end();
        return true;
    }

    @Override void gone() {
        if (talk != null) talk.end();
        talk = null;
        // a key that could not be kept: back to what is, or the list would be sealed with a key that is not
        if (Vault.keep != null && Vault.keep.unkept()) Vault.lock();
    }

    /** It could not be kept: trying again means only that. */
    @Override void trouble(Trouble t) {
        due = true;
        failed = t;
        redraw();
    }

    private void begin() {
        failed = null;
        if (due) {
            keep();
            return;
        }
        talk = new Talk(Vault.keep);
        talk.start();
        redraw();
    }

    private void ended(Exception e, Exception sync, int n) {
        talk = null;
        failed = e == null ? null : Device.spoken(e);
        unsynced = sync == null ? null : Device.spoken(sync);
        came = n;
        if (Vault.keep.hasKey()) keep();
        else redraw();
    }

    /** Whatever came, also before something failed. */
    private void keep() {
        if (Vault.keep.sites() == null) Vault.keep.startEmpty();
        if (Vault.keep.unkept()) {
            Trouble before = failed;
            on.save(this, () -> {
                failed = before;
                kept();
            });
            return;
        }
        try {
            Vault.saveSyncedList(on);
        } catch (Trouble t) {
            trouble(t);
            return;
        }
        kept();
    }

    private void kept() {
        due = false;
        try {
            Vault.saveSynced(on);
        } catch (Trouble t) {       // then the lists are only compared once more
        }
        if (failed != null) {
            redraw();
            return;
        }
        on.leave(this);
        then.run();
        Page p = on.top();
        if (unsynced != null && (p instanceof Pages.Ready || unsynced.what != What.OLD_SOFTWARE
            && unsynced.what != What.NEWER_APP && unsynced.what != What.TOO_LONG
            && unsynced.what != What.LATER))      // the list's page says those
            p.trouble(new Trouble(What.NOT_SYNCED, on.words(unsynced).toString()));
        else if (work == null)
            p.note(came == 0 ? on.getText(R.string.synced_nothing) : Take.taken(on, came));
    }

    /** One conversation. */
    private final class Talk extends Thread {
        private final Handler main = new Handler(Looper.getMainLooper());
        private final UsbManager usb = on.getSystemService(UsbManager.class);
        private final Keep k;
        int step = R.string.plug;
        private volatile boolean stopped, worked;       // worked: only the list is still under way
        private volatile Device device;      // closed under the lock of this

        Talk(Keep k) { this.k = k; }

        private void step(int words) {
            main.post(() -> {
                if (talk != this) return;
                step = words;
                redraw();
            });
        }

        private Line line() throws IOException, Trouble, InterruptedException {
            boolean asked = false;
            for (int answered = 0; ; ) {
                if (stopped) throw new Trouble(What.CANCELLED);
                Line extra = Extra.line();
                if (extra != null) return extra;
                UsbDevice d = UsbLine.find(usb);
                if (d != null && usb.hasPermission(d)) return new UsbLine(usb, d);
                if (d != null && !asked) {
                    step(R.string.allow_usb);
                    Intent back = new Intent("usb").setPackage(on.getPackageName());
                    usb.requestPermission(d, PendingIntent.getBroadcast(on, 0, back, PendingIntent.FLAG_IMMUTABLE));
                    asked = true;
                }
                if (asked && d == null) throw new IOException("unplugged");
                // Android's question is not there any more
                answered = asked && on.hasWindowFocus() ? answered + 1 : 0;
                if (answered > 10) throw new Trouble(What.USB_REFUSED);
                sleep(200);
            }
        }

        @Override public void run() {
            Exception end = null, unsynced = null;
            int n = 0;
            try (Device d = new Device(line())) {
                device = d;
                if (stopped) throw new Trouble(What.CANCELLED);
                step(R.string.waiting);
                k.unlock(d, () -> step(R.string.enter_pin));
                if (work != null) {
                    step(approve);
                    work.run(k, d, otherSeed, over);
                    worked = true;
                }
                step(R.string.syncing);
                try {
                    n = k.sync(d, otherSeed, over, () -> step(R.string.approve_key));
                } catch (Exception e) {
                    if (work == null) throw e;
                    unsynced = e;
                }
            } catch (Exception e) {
                end = e;
            } finally {
                synchronized (this) { device = null; }
            }
            Exception e = end, s = unsynced;
            int came = n;
            main.post(() -> { if (talk == this) ended(e, s, came); });
        }

        void end() {
            stopped = true;
            Device now = device;
            if (now != null) k.stop(now);       // from here on the thread changes nothing that is kept
            new Thread(() -> {      // writing to a line that does not answer can take a while
                synchronized (this) { if (device != null) device.cancel(); }
            }).start();
        }
    }
}
