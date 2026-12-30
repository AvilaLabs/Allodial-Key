package org.avilalabs.allodialkey.testpage;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Rect;
import android.os.Bundle;
import android.text.InputType;
import android.util.SparseArray;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewStructure;
import android.view.autofill.AutofillManager;
import android.view.autofill.AutofillValue;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

/** Stands in for a browser, or for an app, when the filling in of passwords is tried on an emulator.  am start ...
 *   --es url https://shop.example [--es frame https://other.example]    a page, with the password in a frame
 *   --es web https://shop.example [--es frame https://other.example]    the same in Android's own WebView
 *   nothing                                                             two fields of an app
 *   --es ask key [--eia earlier 0,1]                                    what Allodial Drive asks for
 *   --es ask device --es request HEX                                    and Messages
 * What is filled in, or comes back, is shown. */
public final class Page extends Activity {
    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        onNewIntent(getIntent());
    }

    @Override protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        getSystemService(AutofillManager.class).cancel();
        String url = i.getStringExtra("url"), frame = i.getStringExtra("frame");
        if (i.hasExtra("ask")) {
            ask(i);
            return;
        }
        if (i.hasExtra("web")) {
            setContentView(webView(i.getStringExtra("web"), frame));
            return;
        }
        if (url != null) {
            setContentView(new Web(this, url, frame == null ? url : frame));
            return;
        }
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(40, 300, 40, 0);
        EditText name = new EditText(this), word = new EditText(this);
        name.setHint("User name");
        word.setHint("Password");
        word.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        l.addView(name);
        l.addView(word);
        setContentView(l);
    }

    private void ask(Intent i) {
        Intent ask = new Intent("org.avilalabs.allodialkey.ASK").setPackage("org.avilalabs.allodialkey");
        ask.putExtra("version", 1).putExtra("action", i.getStringExtra("ask"));
        if (i.hasExtra("earlier")) ask.putExtra("earlier", i.getIntArrayExtra("earlier"));
        if (i.hasExtra("id")) ask.putExtra("id", bytes(i.getStringExtra("id"))).putExtra("label", i.getStringExtra("label"));
        // the public key of the secret 5, which everybody knows
        if (i.hasExtra("request")) ask.putExtra("request", bytes(i.getStringExtra("request")));
        else ask.putExtra("to", bytes("022f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4"));
        tell("waiting");
        if (i.hasExtra("unnamed")) startActivity(ask);      // Android then does not say who calls
        else startActivityForResult(ask, 1);
    }

    private static byte[] bytes(String hex) {
        byte[] b = new byte[hex.length() / 2];
        for (int k = 0; k < b.length; k++) b[k] = (byte) Integer.parseInt(hex.substring(2 * k, 2 * k + 2), 16);
        return b;
    }

    private void tell(String text) {
        TextView t = new TextView(this);
        t.setPadding(40, 300, 40, 0);
        t.setText(text);
        setContentView(t);
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        byte[] answer = data == null ? null : data.getByteArrayExtra("answer");
        StringBuilder s = new StringBuilder(result == RESULT_OK ? "yes" : "no");
        if (answer != null) for (byte b : answer) s.append(String.format(s.length() < 4 ? " %02x" : "%02x", b));
        tell(s.toString());
    }

    /** Each address is answered here, so nothing goes out. */
    private WebView webView(String url, String frame) {
        String style = "style='font-size:24px;width:90%'",
            form = "<form><input name=user autocomplete=username placeholder=User " + style + "><br><br>"
            + "<input name=pass type=password autocomplete=current-password placeholder=Password " + style + "></form>";
        String page = "<meta name=viewport content='width=device-width'><br><br><br><br>"
            + (frame == null ? form : "<iframe style='border:0;width:100%;height:300px' src='" + frame + "'></iframe>");
        WebView w = new WebView(this);
        w.setWebViewClient(new WebViewClient() {
            @Override public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest r) {
                byte[] text = (r.isForMainFrame() ? page : form).getBytes(StandardCharsets.UTF_8);
                return new WebResourceResponse("text/html", "utf-8", new ByteArrayInputStream(text));
            }
        });
        w.loadUrl(url);
        return w;
    }

    private static final class Web extends View {
        private final String[] at, value = {"", ""};
        private final Paint paint = new Paint();

        Web(Context c, String url, String frame) {
            super(c);
            at = new String[] {url, frame};
            paint.setTextSize(44);
            setFocusable(true);
            setFocusableInTouchMode(true);
            setImportantForAutofill(IMPORTANT_FOR_AUTOFILL_YES);
            show();
        }

        private void show() {
            setContentDescription("user [" + value[0] + "] password [" + value[1] + "]");
            invalidate();
        }

        private Rect place(int i) { return new Rect(40, 300 + i * 200, getWidth() - 40, 440 + i * 200); }

        @Override protected void onDraw(Canvas c) {
            for (int i = 0; i < 2; i++) {
                Rect r = place(i);
                paint.setStyle(Paint.Style.STROKE);
                c.drawRect(r, paint);
                paint.setStyle(Paint.Style.FILL);
                c.drawText((i == 0 ? "User: " : "Password: ") + value[i], r.left + 20, r.top + 85, paint);
            }
            c.drawText(at[0] + (at[1].equals(at[0]) ? "" : ", password in " + at[1]), 40, 240, paint);
        }

        @Override public boolean onTouchEvent(MotionEvent e) {
            if (e.getAction() != MotionEvent.ACTION_DOWN) return true;
            for (int i = 0; i < 2; i++) {
                if (!place(i).contains((int) e.getX(), (int) e.getY())) continue;
                AutofillManager m = getContext().getSystemService(AutofillManager.class);
                for (int k = 0; k < 2; k++) if (k != i) m.notifyViewExited(this, k + 10);
                focus = i;
                m.notifyViewEntered(this, i + 10, place(i));
            }
            return true;
        }

        private int focus = -1;

        @Override public int getAutofillType() { return AUTOFILL_TYPE_NONE; }

        @Override public void onProvideAutofillVirtualStructure(ViewStructure s, int flags) {
            s.setClassName("android.webkit.WebView");
            s.setWebDomain(at[0]);
            s.setChildCount(2);
            for (int i = 0; i < 2; i++) {
                ViewStructure v = s.newChild(i);
                v.setAutofillId(s.getAutofillId(), i + 10);
                v.setAutofillType(AUTOFILL_TYPE_TEXT);
                v.setClassName("android.widget.EditText");
                v.setWebDomain(at[i]);
                v.setFocused(focus == i);
                v.setVisibility(VISIBLE);
                v.setEnabled(true);
                v.setAutofillValue(AutofillValue.forText(value[i]));
                v.setHtmlInfo(v.newHtmlInfoBuilder("input").addAttribute("type", i == 0 ? "text"
                    : "password").addAttribute("name", i == 0 ? "user" : "pass").build());
                Rect r = place(i);
                v.setDimens(r.left, r.top, 0, 0, r.width(), r.height());
            }
        }

        @Override public void autofill(SparseArray<AutofillValue> all) {
            for (int i = 0; i < all.size(); i++) value[all.keyAt(i) - 10] = all.valueAt(i).getTextValue().toString();
            show();
        }
    }
}
