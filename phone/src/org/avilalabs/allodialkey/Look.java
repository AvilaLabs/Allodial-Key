package org.avilalabs.allodialkey;

import android.app.Activity;
import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup.LayoutParams;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** The few shapes everything is made of, as in the desktop app. */
final class Look {
    enum Pill { FULL, SOFT, PLAIN }

    static final String FOOT = "foot";

    private Look() { }

    static int dp(Context c, float n) { return Math.round(n * c.getResources().getDisplayMetrics().density); }

    /** No pictures of the window, no touches through another app's, and room for the bars and the keyboard. */
    static void window(Activity a, View root) {
        if (!Extra.pictures()) a.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        // nor anything of another app over what is read and pressed here
        if (Build.VERSION.SDK_INT >= 31) a.getWindow().setHideOverlayWindows(true);
        a.getWindow().setDecorFitsSystemWindows(false);
        root.setFilterTouchesWhenObscured(true);        // Front does more
        root.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        root.setOnApplyWindowInsetsListener((v, in) -> {
            android.graphics.Insets i = in.getInsets(
                WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
            v.setPadding(i.left, i.top, i.right, i.bottom);
            View foot = v.findViewWithTag(FOOT);        // it makes room while something is typed
            if (foot != null) foot.setVisibility(in.isVisible(WindowInsets.Type.ime()) ? View.GONE : View.VISIBLE);
            return WindowInsets.CONSUMED;
        });
        a.setContentView(root);
    }

    static LinearLayout column(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    static LinearLayout row(Context c) {
        LinearLayout l = new LinearLayout(c);
        l.setGravity(Gravity.CENTER_VERTICAL);
        l.setBaselineAligned(false);
        return l;
    }

    /** A page's column in something that scrolls. */
    static ScrollView scroll(LinearLayout column) {
        ScrollView s = new ScrollView(column.getContext());
        s.setFillViewport(true);
        s.setClipToPadding(false);
        s.addView(column);
        return s;
    }

    static <V extends View> V add(LinearLayout to, V v, int above) { return add(to, v, above,
        LayoutParams.MATCH_PARENT, 0); }

    static <V extends View> V add(LinearLayout to, V v, int above, int width, float weight) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(width, LayoutParams.WRAP_CONTENT, weight);
        p.topMargin = dp(to.getContext(), above);
        to.addView(v, p);
        return v;
    }

    static TextView text(Context c, CharSequence words, int size, int color) {
        TextView t = new TextView(c);
        t.setText(words);
        t.setTextSize(size);
        t.setTextColor(c.getColor(color));
        t.setLineSpacing(0, 1.2f);
        return t;
    }

    static void weight(TextView t, int n) { t.setFontVariationSettings("'wght' " + n); }

    static TextView title(Context c, CharSequence words) {
        TextView t = text(c, words, 28, R.color.ink);
        t.setLetterSpacing(-0.02f);
        t.setLineSpacing(0, 1.05f);
        t.setAccessibilityHeading(true);
        return t;
    }

    static TextView pill(Context c, Pill kind, CharSequence words, Runnable tap) {
        TextView t = text(c, words, 16, kind == Pill.FULL ? R.color.main : R.color.ink);
        weight(t, 500);
        t.setGravity(Gravity.CENTER);
        t.setMinHeight(dp(c, 48));
        int side = dp(c, kind == Pill.PLAIN ? 12 : 22), up = dp(c, 10);
        t.setPadding(side, up, side, up);
        GradientDrawable shape = new GradientDrawable(), mask = new GradientDrawable();
        shape.setCornerRadius(dp(c, 24));
        shape.setColor(kind == Pill.PLAIN ? 0 : c.getColor(kind == Pill.FULL ? R.color.ink : R.color.on));
        mask.setCornerRadius(dp(c, 24));
        mask.setColor(-1);
        t.setBackground(new RippleDrawable(ColorStateList.valueOf(c.getColor(R.color.dim) & 0x40ffffff), shape, mask));
        t.setOnClickListener(v -> tap.run());
        t.setAccessibilityDelegate(new View.AccessibilityDelegate() {
            @Override public void onInitializeAccessibilityNodeInfo(View v,
                android.view.accessibility.AccessibilityNodeInfo i) {
                super.onInitializeAccessibilityNodeInfo(v, i);
                i.setClassName("android.widget.Button");
            }
        });
        return t;
    }

    /** Made to look smaller, where many stand together.  It is as easy to hit. */
    static TextView small(TextView pill) {
        int side = dp(pill.getContext(), 16), up = dp(pill.getContext(), 5);
        pill.setBackground(new InsetDrawable(pill.getBackground(), 0, up, 0, up));
        pill.setPadding(side, up, side, up);
        pill.setTextSize(15);
        return pill;
    }

    /** What stands beside each other as long as there is room, and else below. */
    static final class Flow extends ViewGroup {
        private final int gap;

        Flow(Context c) {
            super(c);
            gap = dp(c, 8);
        }

        /** Where everything goes; how high it is together. */
        private int place(int width, boolean now) {
            int x = 0, y = 0, high = 0;
            for (int i = 0; i < getChildCount(); i++) {
                View v = getChildAt(i);
                if (x > 0 && x + v.getMeasuredWidth() > width) {
                    x = 0;
                    y += high + gap;
                    high = 0;
                }
                int left = getLayoutDirection() == LAYOUT_DIRECTION_RTL ? width - x - v.getMeasuredWidth() : x;
                if (now) v.layout(left, y, left + v.getMeasuredWidth(), y + v.getMeasuredHeight());
                x += v.getMeasuredWidth() + gap;
                high = Math.max(high, v.getMeasuredHeight());
            }
            return y + high;
        }

        @Override protected void onMeasure(int w, int h) {
            int width = MeasureSpec.getSize(w);
            measureChildren(MeasureSpec.makeMeasureSpec(width, MeasureSpec.AT_MOST),
                MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED));
            setMeasuredDimension(width, place(width, false));
        }

        @Override protected void onLayout(boolean changed, int l, int t, int r, int b) { place(r - l, true); }
    }

    static EditText field(Context c, int hint) {
        EditText e = new EditText(c);
        e.setHint(hint);
        e.setTextSize(16);
        e.setTextColor(c.getColor(R.color.ink));
        e.setSingleLine();
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        e.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING | EditorInfo.IME_ACTION_DONE);
        e.setMinHeight(dp(c, 48));
        e.setPadding(dp(c, 18), dp(c, 10), dp(c, 18), dp(c, 10));
        GradientDrawable shape = new GradientDrawable();
        shape.setCornerRadius(dp(c, 24));
        shape.setStroke(dp(c, 1), c.getColor(R.color.line));
        e.setBackground(shape);
        return e;
    }

    static View line(Context c) {
        View v = new View(c);
        v.setBackgroundColor(c.getColor(R.color.line));
        v.setLayoutParams(new LinearLayout.LayoutParams(LayoutParams.MATCH_PARENT, dp(c, 1)));
        return v;
    }
}
