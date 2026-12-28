package org.avilalabs.allodialkey;

import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import org.avilalabs.allodialkey.core.Trouble;

/** One screen of the app.  It is drawn anew when something changes. */
abstract class Page {
    private static final int BUSY_MS = 300_000;
    final MainActivity on;
    private LinearLayout box;       // what is drawn into
    private CharSequence note;
    private boolean bad;
    private TextView said;          // the note, as it is drawn
    private ScrollView scroll;

    Page(MainActivity on) { this.on = on; }

    /** What it looks like: calls title(), say(), pill() and so on. */
    abstract void draw();

    /** It comes to the front, or leaves for good. */
    void shown() { }

    void gone() { }

    /** A press of Back it takes for itself. */
    boolean back() { return false; }

    final View view() {
        LinearLayout all = Look.column(on);
        all.setLayoutParams(new ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.MATCH_PARENT));
        head(all);
        all.addView(middle(), new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        foot(all);
        return all;
    }

    /** What stays above the page: the way back, unless there is none. */
    void head(LinearLayout all) {
        if (!on.isAbove(this)) return;
        TextView t = Look.add(all, Look.pill(on, Look.Pill.PLAIN, on.getText(R.string.back_arrow) + "  "
            + on.getText(R.string.back), on::onBackPressed), 4, ViewGroup.LayoutParams.WRAP_CONTENT, 0);
        t.setContentDescription(on.getText(R.string.back));
        ((LinearLayout.LayoutParams) t.getLayoutParams()).setMarginStart(Look.dp(on, 12));
    }

    /** What stays below it. */
    void foot(LinearLayout all) { }

    /** The page itself, drawn anew where it was scrolled to, or where there is something to read. */
    View middle() {
        box = column();
        said = null;
        draw();
        drawNote();
        int at = scroll == null ? 0 : scroll.getScrollY();
        ScrollView s = scroll = Look.scroll(box);
        View read = said;
        s.addOnLayoutChangeListener(new View.OnLayoutChangeListener() {
            @Override public void onLayoutChange(View v, int l, int t, int r, int b, int l0, int t0, int r0, int b0) {
                s.removeOnLayoutChangeListener(this);
                int low = read == null ? 0 : read.getBottom() + Look.dp(on, 24) - s.getHeight();
                s.scrollTo(0, read == null ? at : Math.max(low, Math.min(at, read.getTop())));
            }
        });
        return s;
    }

    LinearLayout column() {
        LinearLayout l = Look.column(on);
        int side = Look.dp(on, 24);
        l.setPadding(side, Look.dp(on, on.isAbove(this) ? 8 : 28), side, side);
        return l;
    }

    final void into(LinearLayout l) { box = l; }

    final void redraw() { on.redraw(this); }

    /** Below everything, unless the page asks for it sooner. */
    final void drawNote() {
        if (note == null) return;
        TextView t = Look.add(box, Look.text(on, note, 15, bad ? R.color.red : R.color.ink), 18);
        t.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        said = t;
        note = null;
    }

    final boolean hasNote() { return note != null; }

    final void note(CharSequence words) {
        note = words;
        bad = false;
        redraw();
    }

    void trouble(Trouble t) {
        note = on.words(t);
        bad = true;
        redraw();
    }

    /** The screen stays on while the person is busy with something beside the phone, but not all night. */
    static void keepOn(View v) {
        v.setKeepScreenOn(true);
        v.postDelayed(() -> v.setKeepScreenOn(false), BUSY_MS);
    }

    // -- what it is made of

    final void title(CharSequence words) { Look.add(box, Look.title(on, words), 0); }

    final TextView say(CharSequence words) { return say(words, R.color.mid, 12); }

    final TextView say(CharSequence words, int color, int above) { return Look.add(box,
        Look.text(on, words, 16, color), above); }

    final TextView small(CharSequence words, int color, int above) { return Look.add(box,
        Look.text(on, words, 14, color), above); }

    /** A few bold words, and more below them. */
    final TextView heading(int words, int above) {
        TextView t = say(on.getText(words), R.color.ink, above);
        Look.weight(t, 600);
        t.setAccessibilityHeading(true);
        return t;
    }

    /** Things to press, beside each other if there is room. */
    final Look.Flow flow(int above) { return add(new Look.Flow(on), above); }

    final void soft(Look.Flow in, int words, Runnable tap) {
        in.addView(Look.pill(on, Look.Pill.SOFT, on.getText(words), tap));
    }

    /** Steps with their numbers. */
    final void steps(int... words) {
        for (int i = 0; i < words.length; i++) {
            LinearLayout row = Look.add(box, Look.row(on), i == 0 ? 20 : 12);
            row.setGravity(android.view.Gravity.TOP);
            Look.add(row, Look.text(on, Integer.toString(i + 1), 16, R.color.dim), 0, Look.dp(on, 26), 0);
            Look.add(row, Look.text(on, on.getText(words[i]), 16, R.color.ink), 0, 0, 1);
        }
    }

    final TextView pill(Look.Pill kind, int words, int above, Runnable tap) {
        return Look.add(box, Look.pill(on, kind, on.getText(words), tap), above);
    }

    /** One that is only words: it lines up with the text above it. */
    final TextView pill(Look.Pill kind, CharSequence words, int above, Runnable tap) {
        return Look.add(box, Look.pill(on, kind, words, tap), above);
    }

    final TextView link(CharSequence words, Runnable tap) {
        TextView t = Look.pill(on, Look.Pill.PLAIN, words, tap);
        t.setGravity(android.view.Gravity.CENTER_VERTICAL | android.view.Gravity.START);
        Look.add(box, t, 0);
        LinearLayout.LayoutParams p = (LinearLayout.LayoutParams) t.getLayoutParams();
        p.leftMargin = p.rightMargin = -t.getPaddingLeft();
        return t;
    }

    final EditText field(int hint, int above) { return Look.add(box, Look.field(on, hint), above); }

    final void line(int above) {
        View v = Look.line(on);
        ((ViewGroup.MarginLayoutParams) v.getLayoutParams()).topMargin = Look.dp(on, above);
        box.addView(v);
    }

    final <V extends View> V add(V v, int above) { return Look.add(box, v, above); }
}
