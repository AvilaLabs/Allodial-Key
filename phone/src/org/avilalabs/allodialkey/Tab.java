package org.avilalabs.allodialkey;

import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

/** One of the two pages everything else is above: the name on top, the tabs at the bottom. */
abstract class Tab extends Page {
    Tab(MainActivity on) { super(on); }

    @Override final void head(LinearLayout all) {
        LinearLayout bar = Look.add(all, Look.row(on), 0);
        bar.setPadding(Look.dp(on, 24), Look.dp(on, 6), Look.dp(on, 14), Look.dp(on, 2));
        ImageView mark = new ImageView(on);
        mark.setImageResource(R.drawable.mark);
        bar.addView(mark, new LinearLayout.LayoutParams(Look.dp(on, 22), Look.dp(on, 22)));
        TextView name = Look.add(bar, Look.text(on, on.getText(R.string.app), 15, R.color.ink), 0, 0, 1);
        Look.weight(name, 500);
        ((LinearLayout.LayoutParams) name.getLayoutParams()).setMarginStart(Look.dp(on, 10));
        TextView ask = Look.pill(on, Look.Pill.PLAIN, "?", () -> on.go(new Pages.Help(on)));
        GradientDrawable ring = new GradientDrawable();
        ring.setShape(GradientDrawable.OVAL);
        ring.setStroke(Look.dp(on, 1), on.getColor(R.color.dim));
        ask.setForeground(new InsetDrawable(ring, Look.dp(on, 8)));
        ask.setPadding(0, 0, 0, 0);
        ask.setTextSize(android.util.TypedValue.COMPLEX_UNIT_DIP, 16);      // it is as large as its ring
        ask.setLineSpacing(0, 1);
        ask.setContentDescription(on.getText(R.string.help));
        bar.addView(ask, new LinearLayout.LayoutParams(Look.dp(on, 48), Look.dp(on, 48)));
    }

    @Override final void foot(LinearLayout all) {
        LinearLayout foot = Look.add(all, Look.column(on), 0);
        foot.setTag(Look.FOOT);
        foot.addView(Look.line(on));
        above(foot);
        LinearLayout tabs = Look.add(foot, Look.row(on), 0);
        int side = Look.dp(on, 16);
        tabs.setPadding(side, Look.dp(on, 4), side, Look.dp(on, 4));
        tab(tabs, 0, R.string.passwords);
        tab(tabs, 1, R.string.this_phone);
    }

    /** What the page has right above the tabs. */
    void above(LinearLayout foot) { }

    private void tab(LinearLayout tabs, int i, int words) {
        boolean now = on.tab() == i;
        TextView t = Look.small(Look.pill(on, now ? Look.Pill.SOFT : Look.Pill.PLAIN, on.getText(words),
            () -> on.tab(i)));
        t.setTextColor(on.getColor(now ? R.color.ink : R.color.mid));
        t.setMaxLines(1);
        t.setAutoSizeTextTypeUniformWithConfiguration(12, 15, 1, android.util.TypedValue.COMPLEX_UNIT_SP);
        t.setGravity(Gravity.CENTER);
        t.setSelected(now);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1);
        if (i > 0) p.setMarginStart(Look.dp(on, 8));
        tabs.addView(t, p);
    }

    static void hide(View v, boolean hidden) { v.setVisibility(hidden ? View.GONE : View.VISIBLE); }
}
