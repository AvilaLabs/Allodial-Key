package org.avilalabs.allodialkey;

import android.app.PendingIntent;
import android.app.slice.Slice;
import android.app.slice.SliceSpec;
import android.content.Intent;
import android.credentials.ClearCredentialStateException;
import android.credentials.CreateCredentialException;
import android.credentials.GetCredentialException;
import android.graphics.drawable.Icon;
import android.net.Uri;
import android.os.CancellationSignal;
import android.os.OutcomeReceiver;
import android.service.credentials.BeginCreateCredentialRequest;
import android.service.credentials.BeginCreateCredentialResponse;
import android.service.credentials.BeginGetCredentialOption;
import android.service.credentials.BeginGetCredentialRequest;
import android.service.credentials.BeginGetCredentialResponse;
import android.service.credentials.CallingAppInfo;
import android.service.credentials.ClearCredentialStateRequest;
import android.service.credentials.CreateEntry;
import android.service.credentials.CredentialEntry;
import android.service.credentials.CredentialProviderService;
import java.util.List;

/** Android 14 and later ask here when a page wants a passkey.  The answer is one line that opens PasskeyActivity, which asks
 * who is there: nobody has unlocked anything yet, so it does not say whether there is a passkey for the site.
 *
 * Android has no words of its own for what such a line holds.  The names are those that Google's library androidx.credentials
 * gives them, and Android's own list reads them. */
public final class PasskeyOffer extends CredentialProviderService {
    static final String TYPE = "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL", NEW = "new", USE = "use";
    private static final String ENTRY = "androidx.credentials.provider.credentialEntry.SLICE_HINT_",
        CREATE = "androidx.credentials.provider.createEntry.SLICE_HINT_";

    /** Only a browser that is known says truly which page asks. */
    private boolean isKnown(CallingAppInfo from) {
        String name = from == null ? null : Apps.name(this, from.getPackageName());
        return name != null && Apps.isBrowser(this, name) && Vault.exists(this);
    }

    /** Android adds the request to it, so it has to be one that can be added to.  It opens this app's own page and nothing else. */
    private PendingIntent open(String what) {
        return PendingIntent.getActivity(this, what.equals(NEW) ? 1 : 2, new Intent(this, PasskeyActivity.class).setAction(what),
            PendingIntent.FLAG_MUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private Icon icon() { return Icon.createWithResource(this, R.mipmap.icon); }

    @Override public void onBeginGetCredential(BeginGetCredentialRequest request, CancellationSignal stop,
        OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException> back) {
        BeginGetCredentialResponse.Builder all = new BeginGetCredentialResponse.Builder();
        for (BeginGetCredentialOption o : request.getBeginGetCredentialOptions()) {
            if (!TYPE.equals(o.getType()) || !isKnown(request.getCallingAppInfo())) continue;
            Slice.Builder s = new Slice.Builder(Uri.EMPTY, new SliceSpec(TYPE, 1));
            text(s, ENTRY + "OPTION_ID", o.getId());
            text(s, ENTRY + "DEDUPLICATION_ID", getText(R.string.app));
            text(s, ENTRY + "IS_DEFAULT_ICON_PREFERRED", "false");
            text(s, ENTRY + "TYPE_DISPLAY_NAME", getText(R.string.passkey));
            text(s, ENTRY + "USER_NAME", getText(R.string.app));
            text(s, ENTRY + "AUTO_ALLOWED", "false");
            s.addIcon(icon(), null, List.of(ENTRY + "PROFILE_ICON"));
            s.addAction(open(USE), new Slice.Builder(s).addHints(List.of(ENTRY + "PENDING_INTENT")).build(), null);
            all.addCredentialEntry(new CredentialEntry(o, s.build()));
        }
        back.onResult(all.build());
    }

    @Override public void onBeginCreateCredential(BeginCreateCredentialRequest request, CancellationSignal stop,
        OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException> back) {
        BeginCreateCredentialResponse.Builder all = new BeginCreateCredentialResponse.Builder();
        if (TYPE.equals(request.getType()) && isKnown(request.getCallingAppInfo())) {
            Slice.Builder s = new Slice.Builder(Uri.EMPTY, new SliceSpec("CreateEntry", 1));
            text(s, CREATE + "USER_PROVIDER_ACCOUNT_NAME", getText(R.string.app));
            text(s, CREATE + "AUTO_SELECT_ALLOWED", "false");
            s.addIcon(icon(), null, List.of(CREATE + "PROFILE_ICON"));
            s.addAction(open(NEW), new Slice.Builder(s).addHints(List.of(CREATE + "PENDING_INTENT")).build(), null);
            all.addCreateEntry(new CreateEntry(s.build()));
        }
        back.onResult(all.build());
    }

    private static void text(Slice.Builder s, String hint, CharSequence text) { s.addText(text, null, List.of(hint)); }

    /** An app signs its person out.  Nothing here remembers who was in. */
    @Override public void onClearCredentialState(ClearCredentialStateRequest request, CancellationSignal stop,
        OutcomeReceiver<Void, ClearCredentialStateException> back) {
        back.onResult(null);
    }
}
