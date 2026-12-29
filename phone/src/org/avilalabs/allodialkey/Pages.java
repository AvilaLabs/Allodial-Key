package org.avilalabs.allodialkey;

import android.security.keystore.UserNotAuthenticatedException;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;

import org.avilalabs.allodialkey.core.Brought;
import org.avilalabs.allodialkey.core.Keep;
import org.avilalabs.allodialkey.core.Pairing;
import org.avilalabs.allodialkey.core.Passwords;
import org.avilalabs.allodialkey.core.Sites;
import org.avilalabs.allodialkey.core.Trouble;
import org.avilalabs.allodialkey.core.Trouble.What;

/** The small pages: the first steps, unlocking, adding a site, and what is rarely needed. */
final class Pages {
    private Pages() { }

    private static void mark(Page p) {
        ImageView v = new ImageView(p.on);
        v.setImageResource(R.drawable.mark);
        v.setScaleType(ImageView.ScaleType.FIT_START);
        v.setImportantForAccessibility(android.view.View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        p.add(v, 24);
    }

    /** Scan what the computer shows to connect a phone. */
    static void connect(MainActivity on, Page from) {
        if (!Vault.hasScreenLock(on)) {
            from.trouble(new Trouble(What.NO_SCREEN_LOCK));
            return;
        }
        on.go(new Scan(on, R.string.scan_connect, R.string.scan_connect_text, (scan, raw) -> {
            Pairing p;
            try {
                Brought b = Brought.read(raw);
                if (b != null) {        // of a computer that has the seed itself
                    on.leave(scan);
                    on.go(new Without.Characters(on, b));
                    return;
                }
                p = Pairing.read(raw);
            } catch (Trouble t) {
                on.leave(scan, t);
                return;
            }
            Keep before = Vault.keep;
            try {
                if (before == null) Vault.keep = Keep.of(p);
                else before.pair(p);
            } catch (Trouble t) {
                on.leave(scan, t);
                return;
            }
            on.leave(scan);
            on.save(on.top(), () -> {
                on.start();
                if (before == null || !before.hasKey()) return;
                on.top().note(on.getText(R.string.connected));
                if (before.missing() >= 0) on.go(Cable.paired(on, R.string.key_newer, on::start));
            });
        }));
    }

    static final class Start extends Page {
        Start(MainActivity on) { super(on); }

        @Override void draw() {
            mark(this);
            title(on.getText(R.string.start));
            say(on.getText(R.string.start_text));
            steps(R.string.start_1, R.string.start_2);
            pill(Look.Pill.FULL, R.string.connect, 28, () -> connect(on, this));
            pill(Look.Pill.SOFT, R.string.start_without, 10, () -> locked(() -> new Without.Choose(on)));
            pill(Look.Pill.PLAIN, R.string.new_device, 6, () -> locked(() -> new Without.NewDevice(on)));
        }

        private void locked(java.util.function.Supplier<Page> next) {
            if (Vault.hasScreenLock(on)) on.go(next.get());
            else trouble(new Trouble(What.NO_SCREEN_LOCK));
        }
    }

    static final class Unlock extends Page {
        private boolean asking;

        Unlock(MainActivity on) { super(on); }

        @Override void draw() {
            mark(this);
            title(on.getText(R.string.locked));
            say(on.getText(R.string.locked_text));
            pill(Look.Pill.FULL, R.string.unlock, 28, this::shown);
        }

        @Override void shown() {
            if (asking || !on.isSeen()) return;
            if (!Vault.hasScreenLock(on)) {     // Android cannot ask then, and threw the key away with the lock
                on.go(new Lost(on, new Trouble(What.KEY_LOST)));
                return;
            }
            asking = true;
            org.avilalabs.allodialkey.Unlock.ask(on, R.string.unlock_open, this::open, () -> asking = false);
        }

        private void open() {
            asking = false;
            try {
                Vault.open(on);
                on.start();
            } catch (UserNotAuthenticatedException e) {
                trouble(new Trouble(What.INSIDE, on.getString(R.string.not_unlocked)));
            } catch (Trouble t) {
                on.go(new Lost(on, t));
            }
        }
    }

    /** What was kept cannot be opened, for good or this time. */
    static final class Lost extends Page {
        private final Trouble why;

        Lost(MainActivity on, Trouble why) {
            super(on);
            this.why = why;
        }

        @Override void draw() {
            title(on.getText(R.string.lost));
            say(on.words(why), R.color.ink, 12);
            say(on.getText(R.string.lost_text));
            say(on.getText(R.string.lost_more));
            boolean again = why.what != What.KEY_LOST;
            if (again) pill(Look.Pill.FULL, R.string.again, 28, () -> {
                on.leave(this);
                on.top().shown();
            });
            pill(again ? Look.Pill.SOFT : Look.Pill.FULL, R.string.start_over, again ? 10 : 28, () -> forget(on, this));
        }
    }

    private static void forget(MainActivity on, Page p) {
        try {
            Vault.forget(on);       // which starts from the beginning
        } catch (Trouble t) {
            p.trouble(t);
        }
    }

    static final class FirstKey extends Page {
        FirstKey(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.first_key));
            say(on.getText(R.string.first_key_text));
            steps(R.string.first_key_1, R.string.first_key_2, R.string.first_key_3);
            pill(Look.Pill.FULL, R.string.go_on, 28, () -> on.go(Cable.paired(on, R.string.first_key_why, () -> {
                on.start();
                on.go(new Ready(on));
            })));
            pill(Look.Pill.PLAIN, R.string.scan_again, 6, () -> connect(on, this));
        }
    }

    /** Set up: what can be done now, and how. */
    static final class Ready extends Page {
        Ready(MainActivity on) { super(on); }

        @Override void head(LinearLayout all) { }

        @Override void draw() {
            mark(this);
            title(on.getText(R.string.ready));
            drawNote();
            boolean device = Vault.keep == null || Vault.keep.hasDevice();
            item(R.string.ready_1, device ? R.string.ready_1_text : R.string.ready_1_without, 22);
            if (Filling.state(on) != Filling.NONE) {
                item(R.string.ready_2, R.string.ready_2_text, 18);
                if (Filling.state(on) == Filling.OFF) soft(flow(10), R.string.filling_turn_on,
                    () -> Filling.turnOn(on));
            }
            item(device ? R.string.ready_3 : R.string.ready_4, device ? R.string.ready_3_text : R.string.ready_4_text, 18);
            pill(Look.Pill.FULL, R.string.ready_open, 28, () -> on.leave(this));
        }

        private void item(int words, int more, int above) {
            heading(words, above);
            say(on.getText(more), R.color.mid, 2);
        }
    }

    /** Chrome has a switch of its own for it. */
    static final class Chrome extends Page {
        Chrome(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.chrome));
            say(on.getText(R.string.chrome_text));
            steps(R.string.chrome_1, R.string.chrome_2, R.string.chrome_3);
            say(on.getText(R.string.chrome_restart), R.color.mid, 20);
        }
    }

    static final class Help extends Page {
        Help(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.help));
            int[] all = {R.string.help_1, R.string.help_1_text, R.string.help_2, R.string.help_2_text, R.string.help_3,
                R.string.help_3_text, R.string.help_4, R.string.help_4_text, R.string.help_5, R.string.help_5_text,
                R.string.help_6, R.string.help_6_text, R.string.help_7, R.string.help_7_text};
            for (int i = 0; i < all.length; i += 2) {
                heading(all[i], i == 0 ? 18 : 22);
                say(on.getText(all[i + 1]), R.color.mid, 3);
            }
        }
    }

    static final class Add extends Page {
        private String site, login = "";
        private boolean device;

        Add(MainActivity on, String site) {
            super(on);
            this.site = site;
        }

        @Override void draw() {
            title(on.getText(R.string.add));
            EditText a = field(R.string.site_hint, 20), b = field(R.string.login_hint, 10);
            a.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
            a.setText(site);
            b.setText(login);
            CheckBox c = new CheckBox(on);
            c.setText(R.string.device_only_ask);
            c.setTextSize(16);
            c.setTextColor(on.getColor(R.color.ink));
            c.setPadding(Look.dp(on, 6), 0, 0, 0);
            c.setMinHeight(Look.dp(on, 48));
            c.setChecked(device);
            if (Vault.keep.hasDevice()) {
                add(c, 10);
                small(on.getText(R.string.device_only_text), R.color.dim, 0);
            }
            pill(Look.Pill.FULL, R.string.add_it, 24, () -> {
                site = a.getText().toString();
                login = b.getText().toString();
                device = c.isChecked();
                add();
            });
        }

        private void add() {
            try {
                Sites.Entry e = Vault.keep.add(Passwords.siteName(site), login, device);
                Vault.saveList(on);
                on.leave(this);
                on.go(new SitePage(on, e.id));
                on.top().note(on.getText(R.string.added));
            } catch (Trouble t) {
                trouble(t);
            }
        }
    }

    /** Connect once more, as after the device was set up anew. */
    static final class Again extends Page {
        Again(MainActivity on) { super(on); }

        @Override void draw() {
            boolean device = Vault.keep.hasDevice();
            title(on.getText(device ? R.string.connect_again : R.string.connect_device));
            say(on.getText(device ? R.string.connect_again_text : R.string.connect_device_text));
            steps(R.string.start_1, R.string.start_2);
            pill(Look.Pill.FULL, R.string.connect, 28, () -> connect(on, this));
        }
    }

    static final class Forget extends Page {
        Forget(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.forget));
            say(on.getText(R.string.forget_text));
            say(on.getText(R.string.forget_more));
            pill(Look.Pill.FULL, R.string.forget_yes, 28, () -> forget(on, this));
        }
    }
}
