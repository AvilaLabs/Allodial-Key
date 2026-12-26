package org.avilalabs.allodialkey.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Which sites of the list an address belongs to (host/browser/address.py). */
public final class Address {
    // Names that anybody can have a page below, the first few with accounts of their own.  There the site is the name
    // itself, and what is below it is someone else's.  The long list is the one browsers use too
    private static final Set<String> SHARED = new HashSet<>(Arrays.asList(("neocities.org tumblr.com wordpress.com "
        + "blogspot.com substack.com itch.io livejournal.com weebly.com wixsite.com webflow.io carrd.co altervista.org "
        + "fandom.com myshopify.com github.io gitlab.io pages.dev workers.dev netlify.app vercel.app web.app "
        + "firebaseapp.com herokuapp.com onrender.com glitch.me replit.app fly.dev azurewebsites.net cloudfront.net "
        + "amazonaws.com appspot.com co.uk org.uk com.au co.jp co.nz com.br co.za co.in").split(" ")));

    private final Set<String> rules = new HashSet<>();

    /** With the public suffix list, https://publicsuffix.org/list/ */
    public Address(InputStream list) throws IOException {
        try (BufferedReader in = new BufferedReader(new InputStreamReader(list, StandardCharsets.UTF_8))) {
            for (String line; (line = in.readLine()) != null; ) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("//")) continue;
                try {
                    rules.add(line.chars().allMatch(c -> c < 128) ? line : IDN.toASCII(line, IDN.ALLOW_UNASSIGNED));
                } catch (IllegalArgumentException e) {      // a name no address can have
                }
            }
        }
        if (rules.size() < 5000) throw new IOException("the list of shared names is not whole");
    }

    /** The host, if it is one a browser gives and the page came over https.  Null otherwise. */
    public static String host(String scheme, String domain) {
        if (!"https".equals(scheme) || domain == null || domain.length() > 300) return null;
        String host = domain.endsWith(".") ? domain.substring(0, domain.length() - 1) : domain;
        return host.matches("[a-z0-9_-]+(\\.[a-z0-9_-]+)*") ? host : null;
    }

    boolean shared(String site) {
        return SHARED.contains(site) || rules.contains("*." + site)     // each name right below it is one of those
            || (rules.contains(site) || rules.contains("*." + site.substring(site.indexOf('.') + 1)))
                && !rules.contains("!" + site);
    }

    /** Whether a site in the list is the one at this host: the same name, or one above it. */
    boolean covers(String site, String host) {
        return host.equals(site) || host.equals("www." + site)
            || host.endsWith("." + site) && site.indexOf('.') >= 0 && !host.matches("(.*\\.)?[0-9]+") && !shared(site);
    }

    /** The entries for this host.  If sites above one another are in the list, the nearest. */
    public List<Sites.Entry> closest(List<Sites.Entry> entries, String host) {
        List<Sites.Entry> out = new ArrayList<>();
        for (Sites.Entry e : entries) {
            if (!covers(e.site, host)) continue;
            if (!out.isEmpty() && e.site.length() > out.get(0).site.length()) out.clear();
            if (out.isEmpty() || e.site.length() == out.get(0).site.length()) out.add(e);
        }
        return out;
    }
}
