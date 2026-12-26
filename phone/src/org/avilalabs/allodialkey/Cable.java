package org.avilalabs.allodialkey;

import android.app.PendingIntent;
import android.content.Intent;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbManager;
import android.os.Handler;
import android.os.Looper;
import java.io.IOException;

import org.avilalabs.allodialkey.core.Device;
import org.avilalabs.allodialkey.core.Keep;
import org.avilalabs.allodialkey.core.Line;
import org.avilalabs.allodialkey.core.Trouble;
import org.avilalabs.allodialkey.core.Trouble.What;

/** Something only the device can give.  It waits for the cable, the PIN and the approval, and says which is due. */
final class Cable extends Page {
    interface Work { void run(Keep k, Device d) throws Exception; }

    private final int why, approve;
    private final Work work;
    private final Runnable then;
    private final boolean keep;     // whether what comes back belongs with the secrets
    private boolean otherSeed, got;     // got: the device gave it, and it is only to be kept
    private Talk talk;
    private Trouble failed;

    /** Get an everyday key, and keep it. */
    Cable(MainActivity on, int why, int generation, Runnable then) {
        super(on);
        this.why = why;
        this.then = then;
        approve = R.string.approve_key;
        keep = true;
        work = (k, d) -> k.fetchKey(d, generation, otherSeed);
    }

    /** Get something else. */
    Cable(MainActivity on, int why, Work work, Runnable then) {
        super(on);
        this.why = why;
        this.work = work;
        this.then = then;
        approve = R.string.approve_password;
        keep = false;
    }

    @Override void draw() {
        title(on.getText(R.string.cable));
        say(on.getText(why)).setKeepScreenOn(true);
        if (failed != null) {
            say(on.words(failed), R.color.red,
                24).setAccessibilityLiveRegion(android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE);
            if (failed.what == What.OTHER_SEED) {
                pill(Look.Pill.SOFT, R.string.seed_on_purpose, 24, () -> {
                    otherSeed = true;
                    begin();
                });
            }
            pill(Look.Pill.FULL, R.string.again, failed.what == What.OTHER_SEED ? 10 : 24, this::begin);
            pill(Look.Pill.PLAIN, R.string.back, 6, () -> on.leave(this));
        } else {
            say(on.getText(talk == null ? R.string.plug : talk.step), R.color.ink, 24)
                .setAccessibilityLiveRegion(android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE);
            if (talk == null || talk.step == R.string.plug) say(on.getText(R.string.plug_dark), R.color.mid, 12);
            pill(Look.Pill.PLAIN, R.string.cancel, 24, () -> on.leave(this));
        }
    }

    @Override void shown() { begin(); }

    @Override void gone() {
        if (talk != null) talk.end();
        talk = null;
    }

    /** It could not be kept: trying again means only that. */
    @Override void trouble(Trouble t) {
        failed = t;
        redraw();
    }

    private void begin() {
        gone();
        failed = null;
        if (got) {
            on.save(this, this::done);
            return;
        }
        talk = new Talk(Vault.keep);
        talk.start();
        redraw();
    }

    private void ended(Exception e) {
        talk = null;
        if (e != null) {
            failed = Device.spoken(e);
            redraw();
        } else if (keep) {
            got = true;
            on.save(this, this::done);
        } else {
            done();
        }
    }

    private void done() {
        on.leave(this);
        then.run();
    }

    /** One conversation. */
    private final class Talk extends Thread {
        private final Handler main = new Handler(Looper.getMainLooper());
        private final UsbManager usb = on.getSystemService(UsbManager.class);
        private final Keep k;
        int step = R.string.plug;
        private volatile boolean stopped;
        private Device device;      // guarded by this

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
            Exception end = null;
            try (Device d = new Device(line())) {
                synchronized (this) {
                    if (stopped) throw new Trouble(What.CANCELLED);
                    device = d;
                }
                step(R.string.waiting);
                k.unlock(d, () -> step(R.string.enter_pin));
                step(approve);
                work.run(k, d);
            } catch (Exception e) {
                end = e;
            } finally {
                synchronized (this) { device = null; }
            }
            Exception e = end;
            main.post(() -> { if (talk == this) ended(e); });
        }

        void end() {
            stopped = true;
            new Thread(() -> {      // writing to a line that does not answer can take a while
                synchronized (this) { if (device != null) device.cancel(); }
            }).start();
        }
    }
}
