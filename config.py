"""Central configuration: paths, word lists, and scoring weights.

Every other module imports from here so all the tunable numbers live in one
place. Nothing here touches the network.
"""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
SAMPLE_DIR = os.path.join(BASE_DIR, "samples")

EMAILS_CSV = os.path.join(DATA_DIR, "emails.csv")
MODEL_PATH = os.path.join(DATA_DIR, "model.joblib")
GEO_CACHE = os.path.join(DATA_DIR, "geo_cache.json")
GEOLITE_DB = os.path.join(DATA_DIR, "GeoLite2-City.mmdb")  # optional; used if present

# Brands commonly impersonated in phishing (for look-alike domain detection).
KNOWN_BRANDS = [
    "paypal", "microsoft", "office365", "outlook", "google", "gmail", "apple",
    "icloud", "amazon", "netflix", "facebook", "instagram", "linkedin",
    "hdfc", "sbi", "icici", "axis", "kotak", "paytm", "phonepe",
    "bank", "dhl", "fedex", "irs",
]

# Registrable domains these brands genuinely own. Checked FIRST, so a real
# domain is never reported as its own look-alike. Real products maintain exactly
# this kind of allowlist - heuristics alone produce false positives, and a
# security tool that cries wolf on hdfcbank.com gets switched off in week one.
BRAND_DOMAINS = {
    "paypal.com", "paypalobjects.com",
    "microsoft.com", "microsoftonline.com", "office.com", "office365.com",
    "outlook.com", "live.com", "msn.com", "sharepoint.com", "azure.com",
    "google.com", "googlemail.com", "gmail.com", "youtube.com", "goo.gl",
    "apple.com", "icloud.com", "me.com",
    "amazon.com", "amazon.in", "amazonaws.com", "amazon.co.uk",
    "netflix.com", "facebook.com", "instagram.com", "linkedin.com",
    "hdfcbank.com", "onlinesbi.sbi", "sbi.co.in", "icicibank.com",
    "axisbank.com", "kotak.com", "paytm.com", "phonepe.com",
    "dhl.com", "fedex.com", "irs.gov",
}

# Suffixes that turn a brand-prefixed label into a credential-harvesting lure:
# "appleid" and "paypal-verify" are hostile, "hdfcbank" and "amazonaws" are not.
# Kept deliberately tight - a loose list re-introduces false positives.
LURE_SUFFIXES = {
    "id", "verify", "verification", "login", "signin", "secure", "security",
    "alert", "unlock", "confirm", "recovery", "recover", "reset", "billing",
}

# Visually confusable substitutions used in homoglyph attacks: "paypa1" for
# "paypal", "arnazon" for "amazon" ("rn" reads as "m" at a glance).
HOMOGLYPHS = [
    ("rn", "m"), ("vv", "w"), ("nn", "m"),
    ("1", "l"), ("0", "o"), ("5", "s"), ("3", "e"), ("4", "a"), ("7", "t"),
    ("|", "l"), ("!", "i"), ("$", "s"),
]

# Shared-hosting / multi-tenant parents. Two hosts under one of these are NOT the same
# organisation (a.github.io and b.github.io belong to different people), so a shared parent
# here is never treated as organisational alignment by header_analysis.
SHARED_HOSTING_SUFFIXES = {
    "github.io", "gitlab.io", "blogspot.com", "herokuapp.com", "azurewebsites.net", "cloudfront.net",
    "appspot.com", "web.app", "firebaseapp.com", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
    "wordpress.com", "weebly.com", "wixsite.com", "myshopify.com", "amazonaws.com", "sharepoint.com",
    "onmicrosoft.com", "googleusercontent.com", "fly.dev", "onrender.com", "ngrok.io", "duckdns.org",
    "no-ip.org", "ddns.net", "000webhostapp.com", "business.site", "sites.google.com",
}

# Free mail providers (a "CEO" writing from one of these is a BEC red flag).
FREEMAIL_DOMAINS = [
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com",
    "protonmail.com", "mail.com", "yandex.com", "gmx.com", "rediffmail.com",
]

# URL shorteners hide the true destination.
URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
]

# Words that signal urgency / payment pressure (used by the BEC heuristic).
URGENCY_WORDS = [
    "urgent", "immediately", "asap", "right away", "act now", "final notice",
    "expire", "expires", "suspended", "suspend", "verify", "confirm",
    "unusual activity", "locked", "unauthorized", "time-sensitive", "today",
]
PAYMENT_WORDS = [
    "wire transfer", "wire the", "payment", "invoice", "gift card",
    "gift cards", "bank details", "beneficiary", "remit", "remittance",
    "bitcoin", "crypto", "iban", "swift",
]
EXEC_WORDS = ["ceo", "cfo", "director", "president", "chairman", "managing director"]

# --- Risk scoring -----------------------------------------------------------
# Each signal is a 0..1 factor multiplied by its weight; the weights sum to 100.
#
# "extortion_pattern" was added for sextortion/extortion detection (deterministic,
# see extortion_detection.py). Rationale for the rebalance: extortion content is
# every bit as dangerous as a classic phishing link, so it gets a weight close to
# ml_phish itself (35 vs 38) - but it is NOT the largest single weight, because a
# weighted-average alone is the wrong mechanism for "this is dangerous regardless
# of what else is present." That job belongs to the override in risk.score(): a
# high-confidence extortion finding floors the verdict at High even if its 35
# points alone would not cross that band. The other five weights were scaled down
# proportionally (by a 65/82 factor) from their previous values so the total stays
# at exactly 100 and no existing signal lost its relative ranking.
WEIGHTS = {
    "ml_phish": 30,            # ML phishing probability            (was 38)
    "auth_fail": 12,           # SPF/DKIM/DMARC failures            (was 15)
    "header_anomaly": 10,      # domain mismatches, display-name spoof (was 12)
    "suspicious_url": 10,      # shorteners, IP-literal hosts, look-alikes (was 12)
    "origin_risk": 4,          # Tor / VPN / proxy / hosting origin (was 5)
    "bec_pattern": 14,         # Business-Email-Compromise impersonation (was 18)
    "extortion_pattern": 20,   # deterministic sextortion/extortion detector (new)
}

# A detected extortion/sextortion pattern at or above this rule confidence
# forces the overall verdict to at least this level, regardless of the
# weighted score, ml probability, or auth results. This is what lets a
# $3,000 private-photo threat with a 48.6% ML score still come out "High" -
# see risk.score()'s override step. The floor is "High", not "Critical":
# Critical is reserved for cases where the weighted score itself is severe
# (e.g. extortion AND auth failure AND malicious links together).
EXTORTION_OVERRIDE_MIN_CONFIDENCE = 0.80
EXTORTION_OVERRIDE_LEVEL = "High"
# A detected-but-uncertain finding (needs_review: quoted/attributed threat, or no explicit payment demand) is not
# asserted (confidence < override threshold) but must never read as Low risk next to a "manual review" action.
EXTORTION_REVIEW_LEVEL = "Medium"

# Verdict bands, checked high-to-low; the first threshold met wins.
RISK_LEVELS = [
    (75, "Critical", "#b71c1c"),
    (55, "High", "#e65100"),
    (30, "Medium", "#f9a825"),
    (0, "Low", "#2e7d32"),
]

# --- Authentication trust -----------------------------------------------------
# authserv-ids (the first token of an Authentication-Results header) of the mail
# servers YOUR deployment receives mail through, e.g. {"mx.google.com"}. An
# authentication result is treated as verified only when it was stamped under one of
# these ids AND sits in the receiving server's own header block. Empty by default:
# the app cannot know your mail provider, so every result is "unverified" until you
# configure this (or set ALGORITHMISTIC_TRUSTED_AUTHSERV, comma-separated).
TRUSTED_AUTHSERV_IDS = set()


# --- Offline mode ---------------------------------------------------------------
# Set SIH26106_OFFLINE=1 to stop the scan path from making optional outbound lookups (live IP geolocation, Tor exit-list
# refresh). Scanning then relies on local caches/GeoLite files and degrades to "unknown" where they have nothing. Default: off
# (normal online behaviour is unchanged). Community intelligence and contributions have their own opt-in flags.
def offline_mode():
    import os
    return os.environ.get("SIH26106_OFFLINE", "").strip().lower() in ("1", "true", "yes", "on")
