package org.avilalabs.allodialkey;

import android.os.Handler;
import android.os.Looper;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.avilalabs.allodialkey.core.Brought;
import org.avilalabs.allodialkey.core.Errand;
import org.avilalabs.allodialkey.core.Keep;
import org.avilalabs.allodialkey.core.Many;
import org.avilalabs.allodialkey.core.Seed;
import org.avilalabs.allodialkey.core.SignIn;
import org.avilalabs.allodialkey.core.Trouble;
import org.avilalabs.allodialkey.core.Trouble.What;

/** A phone for somebody who has no device: its everyday key comes from the computer that has the seed, or from the seed's
 * words. */
final class Without {
    private Without() { }

    /** What such a phone cannot do comes before the choice. */
    static final class Choose extends Page {
        Choose(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.without));
            say(on.getText(R.string.without_text));
            heading(R.string.without_cannot, 22);
            say(on.getText(R.string.without_1), R.color.mid, 4);
            say(on.getText(R.string.without_2), R.color.mid, 8);
            say(on.getText(R.string.without_3), R.color.mid, 8);
            say(on.getText(R.string.without_4), R.color.mid, 8);
            pill(Look.Pill.FULL, R.string.from_computer, 28, () -> on.go(new FromComputer(on)));
            pill(Look.Pill.SOFT, R.string.from_words, 10, () -> on.go(new Words(on)));
        }
    }

    static final class FromComputer extends Page {
        FromComputer(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.from_computer));
            steps(R.string.from_computer_1, R.string.from_computer_2, R.string.from_computer_3);
            pill(Look.Pill.FULL, R.string.scan, 28, () -> Pages.connect(on, this));
        }
    }

    /** The code has been read.  What opens it is on the computer's screen only now. */
    static final class Characters extends Page {
        private final Brought code;
        private String typed = "";
        private boolean busy;

        Characters(MainActivity on, Brought code) {
            super(on);
            this.code = code;
        }

        @Override void draw() {
            title(on.getText(R.string.characters));
            say(on.getText(R.string.characters_text));
            EditText f = field(R.string.characters_hint, 20);
            f.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                | android.text.InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS);
            f.setText(typed);
            f.setEnabled(!busy);
            if (busy) {
                say(on.getText(R.string.characters_busy), R.color.ink, 20);
                return;
            }
            pill(Look.Pill.FULL, R.string.go_on, 20, () -> {
                typed = f.getText().toString();
                open();
            });
            small(on.getText(R.string.characters_seen), R.color.mid, 20);
        }

        /** Takes about a second, so not on the thread that draws. */
        private void open() {
            busy = true;
            redraw();
            Handler main = new Handler(Looper.getMainLooper());
            new Thread(() -> {
                Brought.Inside got = null;
                Trouble bad = null;
                long begun = android.os.SystemClock.elapsedRealtime();
                try {
                    got = code.open(typed);
                } catch (Trouble t) {
                    bad = t;
                } catch (RuntimeException e) {
                    bad = new Trouble(What.INSIDE, e.getClass().getSimpleName());
                }
                Extra.opened(android.os.SystemClock.elapsedRealtime() - begun);
                Brought.Inside inside = got;
                Trouble t = bad;
                main.post(() -> opened(inside, t));
            }).start();
        }

        private void opened(Brought.Inside got, Trouble t) {
            busy = false;
            if (on.top() != this) return;
            if (t != null) {
                trouble(t);
                return;
            }
            boolean first = Vault.keep == null || !Vault.keep.hasKey();
            int[] n = {0};
            try {
                if (Vault.keep == null) Vault.keep = Keep.of(got);
                else n[0] = Vault.keep.bring(got);
            } catch (Trouble x) {
                trouble(x);
                return;
            }
            keep(on, this, () -> {
                on.start();
                if (first) on.go(new Pages.Ready(on));
                else on.top().note(n[0] == 0 ? on.getText(R.string.list_known) : Take.taken(on, n[0]));
            });
        }

        @Override void gone() {
            typed = "";
            dropUnkept();
        }
    }

    /** Keep a key that just came.  If that fails it can be tried again as long as the page is there. */
    private static void keep(MainActivity on, Page p, Runnable then) {
        on.save(p, () -> {
            try {
                Vault.saveSynced(on);
            } catch (Trouble t) {       // nothing depends on it
            }
            then.run();
        });
    }

    /** A key that could not be kept must not seal a list that is. */
    private static void dropUnkept() {
        if (Vault.keep != null && Vault.keep.unkept()) Vault.lock();
    }

    // -- the words of the seed

    private static List<String> list;

    private static List<String> list(MainActivity on) throws IOException {
        if (list == null) {
            try (InputStream in = on.getAssets().open("bip39-english.txt")) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] b = new byte[8192];
                for (int n; (n = in.read(b)) > 0; ) out.write(b, 0, n);
                list = Seed.list(out.toByteArray());
            }
        }
        return list;
    }

    /** Entering them.  The letters are on the page itself: a keyboard is another app, and would hear the whole seed. */
    static final class Words extends Page {
        private static final String[] ROWS = {"qwertyuiop", "asdfghjkl", "zxcvbnm"};
        private static final int OFFERED = 6;
        private interface Use { void of(Seed s) throws Trouble; }

        private final Use use;      // null: for a phone that has no key yet
        private final Runnable then;
        private final List<Integer> words = new ArrayList<>();
        private String begun = "";
        private CharSequence why;

        private Words(MainActivity on, Use use, Runnable then) {
            super(on);
            this.use = use;
            this.then = then;
            why = on.getText(use == null ? R.string.words_text : R.string.words_again);
        }

        Words(MainActivity on) { this(on, (Use) null, null); }

        /** For an earlier key, that a password or a saved copy needs. */
        Words(MainActivity on, Trouble.NeedsKey need, byte[] copy, Runnable then) {
            this(on, s -> Vault.keep.fetchKey(s, need, copy), then);
        }

        Words(MainActivity on, Errand errand, Runnable then) { this(on, s -> Vault.keep.fetchGiven(s, errand), then); }

        /** To make an account at a site, which the owner keys sign.  `to` gets the answer. */
        static Words forAccount(MainActivity on, SignIn asked, String[] to, Runnable then) {
            Words w = new Words(on, s -> to[0] = Vault.keep.signUp(s, asked), then);
            w.why = on.getString(R.string.words_account, asked.context);
            return w;
        }

        /** To move the contacts of an old seed to the device, which it signs too. */
        static Words forMove(MainActivity on, Many many, Runnable then) {
            Words w = new Words(on, many::type, then);
            w.why = on.getText(R.string.words_move);
            return w;
        }

        /** Where the words that begin so are in the list. */
        private int[] fits(List<String> all, String with) {
            int from = Collections.binarySearch(all, with), to;
            if (from < 0) from = -from - 1;
            for (to = from; to < all.size() && all.get(to).startsWith(with); ) to++;
            return new int[] {from, to};
        }

        @Override void draw() {
            List<String> all;
            try {
                all = list(on);
            } catch (IOException e) {
                say(on.words(new Trouble(What.INSIDE, "words")), R.color.red, 12);
                return;
            }
            title(on.getText(R.string.words));
            say(why);
            StringBuilder so = new StringBuilder();
            for (int i = 0; i < words.size(); i++) so.append(i == 0 ? "" : "   ").append(i + 1).append("\u00a0").append(all.get(words.get(i)));
            if (so.length() > 0) say(so, R.color.ink, 16);
            if (words.size() < 24) {
                boolean whole = begun.isEmpty() && Seed.isLength(words.size());       // as many words as some seeds have
                TextView now = say(on.getString(whole ? R.string.words_whole : R.string.words_number, words.size() + 1, begun), R.color.ink, 16);
                Look.weight(now, 600);
                now.setAccessibilityLiveRegion(android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE);
                int[] at = fits(all, begun);
                Look.Flow offer = flow(8);
                if (!begun.isEmpty() && at[1] - at[0] <= OFFERED) for (int i = at[0]; i < at[1]; i++) {
                    int word = i;
                    offer.addView(Look.pill(on, Look.Pill.SOFT, all.get(i), () -> {
                        words.add(word);
                        begun = "";
                        redraw();
                    }));
                }
                for (String row : ROWS) {
                    LinearLayout l = add(Look.row(on), row.equals(ROWS[0]) ? 12 : 4);
                    for (char c : row.toCharArray()) {
                        int[] next = fits(all, begun + c);
                        TextView k = Look.add(l, Look.pill(on, Look.Pill.PLAIN, "" + c, () -> {
                            begun += c;
                            redraw();
                        }), 0, 0, 1);
                        k.setPadding(0, k.getPaddingTop(), 0, k.getPaddingBottom());
                        k.setTextSize(20);
                        k.setEnabled(next[1] > next[0]);
                        if (!k.isEnabled()) k.setTextColor(on.getColor(R.color.line));
                    }
                }
            }
            if (!words.isEmpty() || !begun.isEmpty()) pill(Look.Pill.PLAIN, R.string.words_back, 4, () -> {
                if (begun.isEmpty()) words.remove(words.size() - 1);
                else begun = begun.substring(0, begun.length() - 1);
                redraw();
            });
            if (begun.isEmpty() && Seed.isLength(words.size())) pill(Look.Pill.FULL, R.string.go_on, 16, this::enough);
        }

        private Seed seed() throws Trouble {
            int[] w = new int[words.size()];
            for (int i = 0; i < w.length; i++) w[i] = words.get(i);
            return Seed.of(w, list);
        }

        private void enough() {
            try (Seed s = seed()) {
                if (use != null) {
                    use.of(s);
                    keep(on, this, () -> {
                        on.leave(this);
                        then.run();
                    });
                    return;
                }
            } catch (Trouble t) {
                trouble(t);
                return;
            }
            on.go(new Number(on, this));
        }

        @Override void gone() {
            words.clear();
            begun = "";
            if (use != null) dropUnkept();
        }
    }

    /** The words do not tell which everyday key is in use. */
    private static final class Number extends Page {
        private final Words from;

        Number(MainActivity on, Words from) {
            super(on);
            this.from = from;
        }

        @Override void draw() {
            title(on.getText(R.string.used));
            say(on.getText(R.string.used_text));
            pill(Look.Pill.SOFT, R.string.used_no, 24, () -> take(Seed.FIRST));
            pill(Look.Pill.SOFT, R.string.used_yes, 10, () -> {
                on.leave(this);
                on.leave(from);
                on.go(new FromComputer(on));
            });
            pill(Look.Pill.SOFT, R.string.used_lost, 10, () -> take(Seed.AFTER_LOSS));
        }

        private void take(int generation) {
            try (Seed s = from.seed()) {
                Vault.keep = Keep.of(s, generation);
            } catch (Trouble t) {
                trouble(t);
                return;
            }
            Vault.keep.startEmpty();
            keep(on, this, () -> {
                on.start();
                on.go(new Pages.Ready(on));
            });
        }

        @Override void gone() { dropUnkept(); }
    }

    /** A device that has the software and no key yet. */
    static final class NewDevice extends Page {
        NewDevice(MainActivity on) { super(on); }

        @Override void draw() {
            title(on.getText(R.string.new_device));
            say(on.getText(R.string.new_device_text));
            steps(R.string.new_device_1, R.string.new_device_2, R.string.new_device_3);
            pill(Look.Pill.FULL, R.string.go_on, 28, () -> on.go(Cable.fresh(on, () -> {
                on.start();
                on.go(new Pages.Ready(on));
            })));
        }
    }
}
