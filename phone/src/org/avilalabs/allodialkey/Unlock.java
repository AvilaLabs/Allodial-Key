package org.avilalabs.allodialkey;

import android.app.Activity;
import android.hardware.biometrics.BiometricManager.Authenticators;
import android.hardware.biometrics.BiometricPrompt;
import android.os.CancellationSignal;

/** Android's own question of who is there: a finger, a face it holds to be safe, or the screen lock. */
final class Unlock {
    private Unlock() { }

    static void ask(Activity a, int why, Runnable yes, Runnable no) {
        new BiometricPrompt.Builder(a).setTitle(a.getText(R.string.app)).setDescription(a.getText(why))
            .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG | Authenticators.DEVICE_CREDENTIAL)
            .setConfirmationRequired(false).build()
            .authenticate(new CancellationSignal(), a.getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) { yes.run(); }

                @Override public void onAuthenticationError(int code, CharSequence words) { no.run(); }
            });
    }
}
