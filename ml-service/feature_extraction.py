import re
import ipaddress
from urllib.parse import urlparse


SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "shorturl.at",
    "ow.ly",
    "buff.ly"
]


SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "password",
    "account",
    "secure",
    "update",
    "banking",
    "signin",
    "confirm",
    "wallet"
]


def extract_features(url):

    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string")

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    parsed = urlparse(url)

    hostname = parsed.hostname or ""

    if not hostname:
        raise ValueError("Invalid URL: hostname is missing")

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "uses_https": 1 if parsed.scheme == "https" else 0,
        "has_at_symbol": 1 if "@" in url else 0,
        "has_ip_address": has_ip,
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "slash_count": url.count("/"),
        "question_mark_count": url.count("?"),
        "equal_count": url.count("="),
        "underscore_count": url.count("_"),
        "percent_count": url.count("%"),
        "digit_count": sum(c.isdigit() for c in url),
        "subdomain_count": max(0, len(hostname.split(".")) - 2),
        "has_port": 1 if parsed.port is not None else 0,
        "is_shortened": 1 if hostname.lower() in SHORTENERS else 0,
        "has_punycode": 1 if "xn--" in hostname.lower() else 0,
        "has_suspicious_word": 1 if any(
            word in url.lower() for word in SUSPICIOUS_WORDS
        ) else 0,
        "has_https_word_in_domain": 1 if "https" in hostname.lower() else 0,
        "has_double_slash_in_path": 1 if "//" in parsed.path else 0
    }

    return features
