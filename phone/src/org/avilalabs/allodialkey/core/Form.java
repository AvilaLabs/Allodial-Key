package org.avilalabs.allodialkey.core;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** The fields on a screen that asks for a password, as Android tells an autofill service of them. */
public final class Form<T> {
    // as host/browser/extension/page.js
    private static final Pattern NOT_LOGIN = words("search|newsletter|subscri|coupon|captcha|one-time-code"),
        LOGIN = words("user|login|log.?in|sign.?in|account|ident|e.?mail|phone"),
            NOT_PASSWORD = words("one-time-code|otp|cvv|cvc|security.?code|\\bpin\\b"),
        NEW = words("new|create|choose|confirm|repeat|again|verify|re-?(type|enter)|second"),
        OLD = words("(^|[^a-z])old|old.?pass|current|existing|previous");

    private static Pattern words(String s) { return Pattern.compile(s, Pattern.CASE_INSENSITIVE); }

    private static final class Field<T> {
        T id;
        String scheme, domain, words;
        boolean password, focused;
    }

    private final List<Field<T>> fields = new ArrayList<>();
    private String scheme, domain;      // of the page itself, which comes before what is inside it
    private boolean web;
    public T login, password;

    /** A page or a frame begins, or an app's own view says that it shows one. */
    public void page(String scheme, String domain) {
        if (web) return;
        web = true;
        this.scheme = scheme;
        this.domain = domain;
    }

    /** A field that can be filled.  `scheme` and `domain` are those of the page or frame it is in, null in an app. */
    public void field(T id, String scheme, String domain, boolean password, boolean focused, String words) {
        Field<T> f = new Field<>();
        f.id = id;
        f.scheme = scheme;
        f.domain = domain;
        f.password = password;
        f.focused = focused;
        f.words = words;
        fields.add(f);
    }

    public boolean isWeb() { return web; }

    /** The host of the page, or null if nothing may be filled in there. */
    public String host() { return Address.host(scheme, domain); }

    /** Find the fields for the name and the password the site has.  False if there is none for a password, or if the
     * person is in a frame of another site. */
    public boolean find() {
        List<Field<T>> here = new ArrayList<>();
        for (Field<T> f : fields) {
            boolean ours = web ? domain != null && domain.equals(f.domain) && scheme != null && scheme.equals(f.scheme)
                : f.domain == null;
            if (ours) here.add(f);
            else if (f.focused) return false;
        }
        int at = -1, best = 0;
        for (int i = 0; i < here.size(); i++) {
            Field<T> f = here.get(i);
            if (!f.password || NOT_PASSWORD.matcher(f.words).find()) continue;
            boolean fresh = NEW.matcher(f.words).find() && !OLD.matcher(f.words).find();
            // the one the person is in, or else one for the password there is
            int good = f.focused ? 3 : fresh ? 1 : 2;
            if (good > best) {
                at = i;
                best = good;
            }
        }
        if (at < 0) return false;
        password = here.get(at).id;
        for (int i = at - 1; i >= 0 && !here.get(i).password; i--) {
            Field<T> f = here.get(i);
            if (NOT_LOGIN.matcher(f.words).find()) continue;
            if (login == null || LOGIN.matcher(f.words).find()) login = f.id;
            if (LOGIN.matcher(f.words).find()) break;
        }
        return true;
    }
}
