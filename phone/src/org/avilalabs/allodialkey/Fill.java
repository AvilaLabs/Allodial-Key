package org.avilalabs.allodialkey;

import android.app.PendingIntent;
import android.app.assist.AssistStructure;
import android.app.assist.AssistStructure.ViewNode;
import android.content.Intent;
import android.os.CancellationSignal;
import android.service.autofill.AutofillService;
import android.service.autofill.Dataset;
import android.service.autofill.FillCallback;
import android.service.autofill.FillContext;
import android.service.autofill.FillRequest;
import android.service.autofill.FillResponse;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveRequest;
import android.text.InputType;
import android.util.Pair;
import android.view.View;
import android.view.ViewStructure;
import android.view.autofill.AutofillId;
import android.widget.RemoteViews;
import java.util.Arrays;
import java.util.List;

import org.avilalabs.allodialkey.core.Form;

/** Android asks here when a password field is in front.  The answer is one line that opens FillActivity, which asks
 * who is there and what to fill in: nothing about the list is said before that. */
public final class Fill extends AutofillService {
    static final String LOGIN = "login", PASSWORD = "password", APP = "app", HOST = "host";
    private static final List<String> TOLD = Arrays.asList("id", "name", "autocomplete", "placeholder", "label", "aria-label");
    private static int count;

    @Override public void onFillRequest(FillRequest request, CancellationSignal stop, FillCallback back) {
        List<FillContext> all = request.getFillContexts();
        AssistStructure s = all.get(all.size() - 1).getStructure();
        String app = s.getActivityComponent() == null ? null : Apps.name(this,
            s.getActivityComponent().getPackageName());
        if (app == null || app.startsWith(getPackageName() + " ")) {
            back.onSuccess(null);
            return;
        }
        Form<AutofillId> form = new Form<>();
        for (int i = 0; i < s.getWindowNodeCount(); i++) read(form, s.getWindowNodeAt(i).getRootViewNode(), null, null,
            0);
        boolean browser = Apps.isBrowser(this, app);
        // a page in any app has to be one over https, and in a browser it has to be a page
        if (!form.find() || form.isWeb() && form.host() == null || browser && !form.isWeb()) {
            back.onSuccess(null);
            return;
        }
        Intent i = new Intent(this, FillActivity.class).putExtra(PASSWORD, form.password).putExtra(LOGIN, form.login)
            .putExtra(APP, browser ? null : app).putExtra(HOST, form.host());
        PendingIntent open = PendingIntent.getActivity(this, count++, i,
            PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_CANCEL_CURRENT);
        RemoteViews row = new RemoteViews(getPackageName(), R.layout.fill);
        row.setTextViewText(R.id.site, form.isWeb() ? form.host() : getText(R.string.fill_app));
        Dataset.Builder d = new Dataset.Builder(row).setValue(form.password, null);
        if (form.login != null) d.setValue(form.login, null);
        d.setAuthentication(open.getIntentSender());
        back.onSuccess(new FillResponse.Builder().addDataset(d.build()).build());
    }

    @Override public void onSaveRequest(SaveRequest request, SaveCallback back) { back.onSuccess(); }

    /** `scheme` and `domain` are those of the page or frame a view is in. */
    private void read(Form<AutofillId> form, ViewNode v, String scheme, String domain, int depth) {
        if (depth > 200) return;
        if (v.getWebDomain() != null) {
            scheme = v.getWebScheme();
            domain = v.getWebDomain();
            form.page(scheme, domain);
        }
        if (v.getAutofillType() == View.AUTOFILL_TYPE_TEXT && v.getAutofillId() != null
            && v.getVisibility() == View.VISIBLE && v.isEnabled()) {
            StringBuilder words = new StringBuilder();
            for (Object o : new Object[] {v.getIdEntry(), v.getHint()}) words.append(o == null ? "" : o).append(' ');
            if (v.getAutofillHints() != null) words.append(String.join(" ", v.getAutofillHints())).append(' ');
            ViewStructure.HtmlInfo html = v.getHtmlInfo();
            boolean secret = secret(v.getInputType());
            if (html != null && domain == null) form.page(null, null);     // a page that does not say which
            if (html != null && html.getAttributes() != null) {
                for (Pair<String, String> a : html.getAttributes()) {
                    if ("type".equals(a.first)) secret |= "password".equalsIgnoreCase(a.second);
                    if (a.second != null && TOLD.contains(a.first)) words.append(a.second).append(' ');
                }
            }
            form.field(v.getAutofillId(), scheme, domain, secret, v.isFocused(), words.toString());
        }
        for (int i = 0; i < v.getChildCount(); i++) read(form, v.getChildAt(i), scheme, domain, depth + 1);
    }

    private static boolean secret(int type) {
        int of = type & InputType.TYPE_MASK_CLASS, how = type & InputType.TYPE_MASK_VARIATION;
        return of == InputType.TYPE_CLASS_TEXT && (how == InputType.TYPE_TEXT_VARIATION_PASSWORD
            || how == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
            || how == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
    }
}
