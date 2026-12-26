package org.avilalabs.allodialkey;

import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import org.avilalabs.allodialkey.core.Trouble;

/** One screen of the app.  It is drawn anew when something changes. */
abstract class Page {
    final MainActivity on;
    private LinearLayout box;       // what is drawn into
    private CharSequence note;
    private boolean bad;

    Page(MainActivity on) { this.on = on; }

    /** What it looks like: calls title(), say(), pill() and so on. */
    abstract void draw();

    /** It comes to the front, or leaves for good. */
    void shown() { }

    void gone() { }

    /** A press of Back it takes for itself. */
    boolean back() { return false; }

    View view() {
        box = column();
        draw();
        drawNote();
        return Look.scroll(box);
    }

    LinearLayout column() {
        LinearLayout l = Look.column(on);
        int side = Look.dp(on, 24);
        l.setPadding(side, Look.dp(on, 28), side, side);
        return l;
    }

    final void into(LinearLayout l) { box = l; }

    final void redraw() { on.redraw(this); }

    /** Below everything, unless the page asks for it sooner. */
    final void drawNote() {
        if (note == null) return;
        TextView t = Look.add(box, Look.text(on, note, 15, bad ? R.color.red : R.color.ink), 18);
        t.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        note = null;
    }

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

    // -- what it is made of

    final void title(CharSequence words) { Look.add(box, Look.title(on, words), 0); }

    final TextView say(CharSequence words) { return say(words, R.color.mid, 12); }

    final TextView say(CharSequence words, int color, int above) { return Look.add(box,
        Look.text(on, words, 16, color), above); }

    final TextView small(CharSequence words, int color, int above) { return Look.add(box,
        Look.text(on, words, 14, color), above); }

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
