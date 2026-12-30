package org.avilalabs.allodialkey;

import android.content.Intent;
import android.credentials.CreateCredentialException;
import android.credentials.CreateCredentialResponse;
import android.credentials.Credential;
import android.credentials.CredentialOption;
import android.credentials.GetCredentialResponse;
import android.os.Bundle;
import android.service.credentials.CallingAppInfo;
import android.service.credentials.CreateCredentialRequest;
import android.service.credentials.CredentialProviderService;
import android.service.credentials.GetCredentialRequest;
import java.io.IOException;

import org.avilalabs.allodialkey.core.Address;
import org.avilalabs.allodialkey.core.PasskeyRequest;
import org.avilalabs.allodialkey.core.Trouble;
import org.avilalabs.allodialkey.core.Trouble.What;

/** What a page asks for, in front of the browser.  Android opens it after the person chose this app, and gives its result to
 * the browser. */
public final class PasskeyActivity extends MainActivity {
    private static final String KEY = "androidx.credentials.BUNDLE_KEY_",
        HAVE = "androidx.credentials.TYPE_CREATE_PUBLIC_KEY_CREDENTIAL_DOM_EXCEPTION/androidx.credentials.TYPE_INVALID_STATE_ERROR";
    private static Address addresses;
    private PasskeyRequest asked;
    private Trouble bad;

    @Override protected void onCreate(Bundle b) {
        guests++;
        setResult(RESULT_CANCELED);     // Android then shows its list again
        try {
            asked = read(getIntent());
        } catch (Trouble t) {
            bad = t;
        } catch (IOException | RuntimeException e) {     // something in it that cannot even be unpacked
            bad = new Trouble(What.NOT_A_LINK);
        }
        super.onCreate(b);
    }

    private PasskeyRequest read(Intent i) throws Trouble, IOException {
        CallingAppInfo from;
        Bundle data;
        boolean isNew = PasskeyOffer.NEW.equals(i.getAction());
        if (isNew) {
            CreateCredentialRequest r = i.getParcelableExtra(CredentialProviderService.EXTRA_CREATE_CREDENTIAL_REQUEST, CreateCredentialRequest.class);
            from = r.getCallingAppInfo();
            data = PasskeyOffer.TYPE.equals(r.getType()) ? r.getData() : null;
        } else {
            GetCredentialRequest r = i.getParcelableExtra(CredentialProviderService.EXTRA_GET_CREDENTIAL_REQUEST, GetCredentialRequest.class);
            from = r.getCallingAppInfo();
            data = null;
            for (CredentialOption o : r.getCredentialOptions()) if (PasskeyOffer.TYPE.equals(o.getType())) data = o.getCredentialRetrievalData();
        }
        String app = Apps.name(this, from.getPackageName());
        if (app == null || !Apps.isBrowser(this, app) || from.getOrigin() == null) throw new Trouble(What.NO_PASSKEYS_HERE);
        if (data == null) throw new Trouble(What.NOT_A_LINK);
        if (addresses == null) addresses = new Address(getAssets().open("public_suffix_list.dat"));
        return PasskeyRequest.read(isNew, data.getString(KEY + "REQUEST_JSON"), from.getOrigin(), data.getByteArray(KEY + "CLIENT_DATA_HASH"),
            addresses);
    }

    @Override protected void onDestroy() {
        guests--;
        super.onDestroy();
    }

    @Override void start() {
        if (isFinishing()) return;
        if (bad != null) only(new Handed.Bad(this, bad));
        else super.start();
    }

    @Override void home() { go(new Passkeys.Asked(this, asked)); }

    void answer(String json) {
        Bundle b = new Bundle();
        b.putString(KEY + (asked.isNew ? "REGISTRATION" : "AUTHENTICATION") + "_RESPONSE_JSON", json);
        setResult(RESULT_OK, asked.isNew
            ? new Intent().putExtra(CredentialProviderService.EXTRA_CREATE_CREDENTIAL_RESPONSE, new CreateCredentialResponse(b))
            : new Intent().putExtra(CredentialProviderService.EXTRA_GET_CREDENTIAL_RESPONSE, new GetCredentialResponse(new Credential(PasskeyOffer.TYPE, b))));
        finish();
    }

    /** The account has one of this device already, and the page hears just that. */
    void have() {
        setResult(RESULT_OK, new Intent().putExtra(CredentialProviderService.EXTRA_CREATE_CREDENTIAL_EXCEPTION,
            new CreateCredentialException(HAVE, "")));
        finish();
    }
}
