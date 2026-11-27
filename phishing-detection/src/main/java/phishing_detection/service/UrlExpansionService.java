package com.phishing.detection.service;

import java.net.URI;
import java.util.Set;

import org.springframework.stereotype.Service;

@Service
public class UrlExpansionService {

    private static final Set<String> SHORTENER_DOMAINS = Set.of(
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "is.gd",
            "shorturl.at"
    );

    public boolean isShortenedUrl(String url) {

        if (url == null || url.isBlank()) {
            return false;
        }

        try {
            URI uri = URI.create(url.trim());
            String host = uri.getHost();

            if (host == null) {
                return false;
            }

            host = host.toLowerCase();

            for (String domain : SHORTENER_DOMAINS) {

                if (host.equals(domain)
                        || host.endsWith("." + domain)) {
                    return true;
                }
            }

        } catch (IllegalArgumentException e) {
            return false;
        }

        return false;
    }

    public String expandUrl(String url) {

        if (!isShortenedUrl(url)) {
            return url;
        }

        throw new UnsupportedOperationException(
                "Secure URL expansion is not configured yet."
        );
    }
}