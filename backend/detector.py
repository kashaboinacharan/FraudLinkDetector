"""Rule-based cybersecurity analyzer for FraudLink Detector.

IMPORTANT:
- This module uses deterministic, rule-based pattern matching (NOT Machine Learning).
- It NEVER connects to, fetches, resolves, or opens any URL. All inspection is
  performed purely on text and URL structure.
- A "Low Risk" result means no obvious known phishing indicators were matched;
  it does NOT guarantee that a link or message is 100% safe.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse


# Regex to find URLs inside SMS, WhatsApp, or social media messages.
URL_IN_TEXT_PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\]\)]+",
    re.IGNORECASE,
)

# Common URL shorteners frequently abused to hide the real destination.
URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "tiny.cc",
    "shorturl.at",
    "rebrand.ly",
    "clck.ru",
    "surl.li",
    "v.gd",
}

# Top-level domains (TLDs) heavily seen in disposable phishing campaigns.
SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "click",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "club",
    "work",
    "cam",
    "loan",
    "win",
    "bid",
    "icu",
    "rest",
    "zip",
    "mov",
    "buzz",
    "quest",
    "sbs",
    "cfd",
}

# Executable / archive extensions commonly used to deliver malware.
RISKY_EXTENSIONS = (
    ".apk",
    ".exe",
    ".bat",
    ".cmd",
    ".scr",
    ".vbs",
    ".ps1",
    ".msi",
    ".dmg",
    ".iso",
    ".zip",
    ".rar",
)

# Well-known brands often impersonated, mapped to their official domains.
BRAND_OFFICIAL_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amzn.to"),
    "google": ("google.com", "accounts.google.com", "goo.gl"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "outlook.com"),
    "apple": ("apple.com", "icloud.com"),
    "netflix": ("netflix.com",),
    "whatsapp": ("whatsapp.com", "wa.me"),
    "instagram": ("instagram.com",),
    "facebook": ("facebook.com", "fb.com"),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "chase": ("chase.com",),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "fedex": ("fedex.com",),
    "dhl": ("dhl.com",),
    "ups": ("ups.com",),
}

# Phishing-related keywords often placed in fake URLs.
URL_PHISHING_KEYWORDS = {
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "update",
    "secure",
    "security",
    "account",
    "kyc",
    "otp",
    "password",
    "wallet",
    "claim",
    "reward",
    "prize",
    "bonus",
    "urgent",
    "suspended",
    "unlock",
    "confirm",
    "refund",
    "billing",
    "webscr",
    "recover",
}

# Message-level social engineering phrases grouped by scam tactic.
URGENCY_PHRASES = (
    "urgent",
    "immediately",
    "act now",
    "within 24 hours",
    "within 12 hours",
    "expires today",
    "final warning",
    "last warning",
    "account suspended",
    "account blocked",
    "will be closed",
    "will be deactivated",
    "unauthorized login",
    "unusual activity",
    "legal action",
)

CREDENTIAL_PHRASES = (
    "share otp",
    "enter otp",
    "one time password",
    "verify your kyc",
    "kyc update",
    "update kyc",
    "update pan",
    "cvv",
    "atm pin",
    "card pin",
    "seed phrase",
    "recovery phrase",
    "bank details",
    "card number",
    "confirm your password",
    "reset your password",
)

LURE_PHRASES = (
    "congratulations",
    "you have won",
    "you won",
    "claim your prize",
    "claim reward",
    "free gift",
    "lottery",
    "jackpot",
    "guaranteed return",
    "double your money",
    "earn daily",
    "part-time job",
    "work from home",
    "airdrop",
    "crypto giveaway",
)

IMPERSONATION_PHRASES = (
    "package is held",
    "parcel held",
    "customs fee",
    "delivery failed",
    "missed delivery",
    "redelivery",
    "dear customer",
    "customer care",
    "official support",
    "tax refund",
)

DISCLAIMER_TEXT = (
    "This analysis uses rule-based cybersecurity checks (not Machine Learning) "
    "and inspects text/URL structure without opening or visiting any link. "
    "A Low Risk score never guarantees that a link or message is 100% safe."
)


@dataclass
class Indicator:
    """Represents a single detected fraud or phishing warning sign."""

    title: str
    category: str
    severity: str  # "high", "medium", or "low"
    points: int
    detail: str


def extract_urls_from_text(text: str) -> List[str]:
    """Extract unique URL-like strings from a message in order of appearance."""
    if not text:
        return []

    found = URL_IN_TEXT_PATTERN.findall(text)
    cleaned: List[str] = []
    seen = set()

    for raw in found:
        # Trim common trailing punctuation from sentences.
        url = raw.rstrip(".,;:!?\"')")
        if url and url not in seen:
            seen.add(url)
            cleaned.append(url)

    return cleaned


def _normalize_url_for_parsing(raw_url: str) -> Tuple[str, bool]:
    """Prepare a URL string for safe structural parsing without making network calls.

    Returns (normalized_url, had_explicit_scheme).
    """
    stripped = raw_url.strip()
    has_scheme = "://" in stripped
    if not has_scheme:
        return f"http://{stripped}", False
    return stripped, True


def _normalize_homoglyphs(text: str) -> str:
    """Convert common lookalike characters (leetspeak) back to standard letters."""
    replacements = (
        ("0", "o"),
        ("1", "l"),
        ("3", "e"),
        ("4", "a"),
        ("5", "s"),
        ("7", "t"),
        ("@", "a"),
        ("rn", "m"),
        ("vv", "w"),
    )
    normalized = text.lower()
    for src, dst in replacements:
        normalized = normalized.replace(src, dst)
    return normalized


def _is_official_domain(host: str, official_domains: Tuple[str, ...]) -> bool:
    """Check if host matches or is a direct subdomain of an official domain."""
    host = host.lower().rstrip(".")
    for official in official_domains:
        if host == official or host.endswith(f".{official}"):
            return True
    return False


def _is_ip_address(host: str) -> bool:
    """Return True if the host is a raw IPv4 or IPv6 address."""
    clean_host = host.strip("[]")
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        return False


def _matches_brand_impersonation(
    host: str, normalized_host_leetspeak: str, brand: str
) -> bool:
    """Detect brand names in deceptive hosts without false positives on normal words."""
    host_tokens = [t for t in re.split(r"[.-]", host) if t]
    norm_tokens = [t for t in re.split(r"[.-]", normalized_host_leetspeak) if t]

    if brand in host_tokens or brand in norm_tokens:
        return True

    # For longer brand names (5+ chars), also catch glued lookalikes like 'paypa1login'
    # or 'appleid-verify', while avoiding short-word false positives like 'ups' in 'startups'.
    if len(brand) >= 5:
        for token in (*host_tokens, *norm_tokens):
            if token.startswith(brand):
                return True
        distinctive_brands = {
            "paypal",
            "amazon",
            "google",
            "microsoft",
            "netflix",
            "whatsapp",
            "instagram",
            "facebook",
            "binance",
            "coinbase",
            "fedex",
        }
        if brand in distinctive_brands and (
            brand in host or brand in normalized_host_leetspeak
        ):
            return True

    return False


def _analyze_single_url(raw_url: str) -> List[Indicator]:
    """Run rule-based structural checks on one URL string."""
    indicators: List[Indicator] = []
    normalized_url, had_scheme = _normalize_url_for_parsing(raw_url)
    parsed = urlparse(normalized_url)

    scheme = (parsed.scheme or "").lower()
    netloc = (parsed.netloc or "").lower()
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path or ''} {parsed.query or ''}".lower()

    # 1. Dangerous non-web schemes (javascript:, data:, file:)
    if had_scheme and scheme not in ("http", "https"):
        indicators.append(
            Indicator(
                title="Non-standard or dangerous link scheme",
                category="url",
                severity="high",
                points=35,
                detail=(
                    f"The link starts with '{scheme}://' instead of 'https://', "
                    "which can be used to trigger scripts or unsafe actions."
                ),
            )
        )
        return indicators

    # 2. Unencrypted HTTP check (only flag if the user/message explicitly used http://)
    if had_scheme and scheme == "http":
        indicators.append(
            Indicator(
                title="Unencrypted connection (HTTP instead of HTTPS)",
                category="url",
                severity="medium",
                points=12,
                detail=(
                    "This link uses plain 'http://' instead of encrypted 'https://'. "
                    "Legitimate banks and login pages almost always use HTTPS."
                ),
            )
        )

    # 3. '@' credential trick in URL
    if "@" in netloc:
        indicators.append(
            Indicator(
                title="Deceptive '@' symbol in web address",
                category="url",
                severity="high",
                points=30,
                detail=(
                    "A '@' in a URL tricks people into reading the fake name before '@', "
                    "while the browser actually goes to the address after '@'."
                ),
            )
        )

    if not host:
        indicators.append(
            Indicator(
                title="Malformed or incomplete web address",
                category="url",
                severity="medium",
                points=20,
                detail="The link does not contain a clear, valid website domain name.",
            )
        )
        return indicators

    # 4. Raw IP address instead of domain name
    if _is_ip_address(host):
        indicators.append(
            Indicator(
                title="Raw IP address used instead of domain name",
                category="url",
                severity="high",
                points=32,
                detail=(
                    f"The link points directly to a numbered server ({host}) rather than "
                    "a normal company domain name, a common tactic in phishing."
                ),
            )
        )

    # 5. Punycode / Homograph domain (xn--)
    labels = [part for part in host.split(".") if part]
    if any(label.startswith("xn--") for label in labels):
        indicators.append(
            Indicator(
                title="Punycode (xn--) internationalized domain",
                category="url",
                severity="high",
                points=25,
                detail=(
                    "Domains starting with 'xn--' can disguise special lookalike letters "
                    "to imitate trusted websites."
                ),
            )
        )

    # 6. URL Shortener check
    if host in URL_SHORTENERS or any(host.endswith(f".{s}") for s in URL_SHORTENERS):
        indicators.append(
            Indicator(
                title="Shortened URL hides final destination",
                category="url",
                severity="medium",
                points=22,
                detail=(
                    f"'{host}' is a link shortener. Scammers use short links so you cannot "
                    "see the real website before clicking."
                ),
            )
        )

    # 7. Suspicious TLD check
    if labels:
        tld = labels[-1]
        if tld in SUSPICIOUS_TLDS:
            indicators.append(
                Indicator(
                    title=f"High-risk top-level domain (.{tld})",
                    category="url",
                    severity="medium",
                    points=18,
                    detail=(
                        f"The ending '.{tld}' is inexpensive and frequently abused for "
                        "temporary scam and phishing websites."
                    ),
                )
            )

    # 8. Brand impersonation / typosquatting check
    normalized_host_leetspeak = _normalize_homoglyphs(host)
    matched_brand_impersonation = False
    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if _is_official_domain(host, official_domains):
            continue
        if _matches_brand_impersonation(host, normalized_host_leetspeak, brand):
            matched_brand_impersonation = True
            indicators.append(
                Indicator(
                    title=f"Possible brand impersonation ({brand.title()})",
                    category="url",
                    severity="high",
                    points=35,
                    detail=(
                        f"The address '{host}' mentions or imitates '{brand}', "
                        f"but is NOT an official {brand.title()} domain ({', '.join(official_domains)})."
                    ),
                )
            )
            break

    # Also check if a brand name appears misleadingly in the URL path on an unrelated host.
    if not matched_brand_impersonation:
        for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
            if not _is_official_domain(host, official_domains) and re.search(
                rf"\b{re.escape(brand)}\b", path_and_query
            ):
                indicators.append(
                    Indicator(
                        title=f"Brand name '{brand.title()}' inside unrelated link path",
                        category="url",
                        severity="medium",
                        points=18,
                        detail=(
                            f"The link mentions '{brand}' in its path/query while hosted on '{host}', "
                            "which is not an official domain for that brand."
                        ),
                    )
                )
                break

    # 9. Excessive subdomains (e.g., login.secure.account.verify.example.com)
    if not _is_ip_address(host) and len(labels) >= 4:
        indicators.append(
            Indicator(
                title="Excessive subdomains in web address",
                category="url",
                severity="medium",
                points=15,
                detail=(
                    f"The host '{host}' has {len(labels)} dot-separated parts. "
                    "Phishers pile up fake words at the start to hide the real domain at the end."
                ),
            )
        )

    # 10. Excessive hyphens in domain
    hyphen_count = host.count("-")
    if hyphen_count >= 3:
        indicators.append(
            Indicator(
                title="Many hyphens in domain name",
                category="url",
                severity="medium",
                points=14,
                detail=(
                    f"The domain contains {hyphen_count} hyphens (e.g., 'secure-login-update-...'), "
                    "a common pattern in fake lookalike domains."
                ),
            )
        )

    # 11. Non-standard port
    try:
        port = parsed.port
    except ValueError:
        port = None
        indicators.append(
            Indicator(
                title="Invalid port number in URL",
                category="url",
                severity="medium",
                points=15,
                detail="The URL contains a malformed port number.",
            )
        )

    if port is not None and port not in (80, 443):
        indicators.append(
            Indicator(
                title=f"Unusual network port (:{port})",
                category="url",
                severity="medium",
                points=16,
                detail=(
                    f"Standard websites rarely ask normal users to visit custom ports like :{port}."
                ),
            )
        )

    # 12. Risky downloadable file extension
    lower_path = (parsed.path or "").lower()
    if any(lower_path.endswith(ext) for ext in RISKY_EXTENSIONS):
        indicators.append(
            Indicator(
                title="Link points to a downloadable executable or archive",
                category="url",
                severity="high",
                points=30,
                detail=(
                    "The URL ends in a file type that can install software or hide malware "
                    "(such as .apk, .exe, or .zip)."
                ),
            )
        )

    # 13. Phishing keywords inside URL (token-matched to avoid false positives like 'cybersecurity')
    combined_url_text = f"{host} {path_and_query}"
    url_tokens = set(re.split(r"[^a-z0-9]+", combined_url_text)) | set(
        re.split(r"[^a-z0-9-]+", combined_url_text)
    )
    url_tokens.discard("")
    matched_keywords = sorted(
        {kw for kw in URL_PHISHING_KEYWORDS if kw in url_tokens}
    )
    if matched_keywords:
        kw_points = min(22, 8 + (len(matched_keywords) - 1) * 5)
        severity = "high" if len(matched_keywords) >= 3 else "medium"
        indicators.append(
            Indicator(
                title="Sensitive or urgent words inside URL",
                category="url",
                severity=severity,
                points=kw_points,
                detail=(
                    "Found phishing-style keywords in the link: "
                    f"{', '.join(matched_keywords[:6])}."
                ),
            )
        )

    # 14. Very long or heavily encoded URL
    if len(raw_url) > 100 or raw_url.count("%") >= 4:
        indicators.append(
            Indicator(
                title="Unusually long or encoded URL",
                category="url",
                severity="low",
                points=10,
                detail=(
                    "Very long links or heavy '%XX' encoding can be used to hide "
                    "suspicious parameters or redirect targets."
                ),
            )
        )

    return indicators


def _analyze_message_text(message: str) -> List[Indicator]:
    """Run rule-based social-engineering checks on message text."""
    indicators: List[Indicator] = []
    lower_msg = message.lower()

    def _find_matches(phrases: Tuple[str, ...]) -> List[str]:
        return [p for p in phrases if p in lower_msg]

    urgency_hits = _find_matches(URGENCY_PHRASES)
    if urgency_hits:
        indicators.append(
            Indicator(
                title="Urgency or fear pressure language",
                category="message",
                severity="medium",
                points=min(24, 14 + (len(urgency_hits) - 1) * 4),
                detail=(
                    "The message tries to rush or scare you into acting fast "
                    f"(matched: {', '.join(urgency_hits[:4])})."
                ),
            )
        )

    credential_hits = _find_matches(CREDENTIAL_PHRASES)
    if credential_hits:
        indicators.append(
            Indicator(
                title="Asks for private codes, KYC, or passwords",
                category="message",
                severity="high",
                points=min(32, 22 + (len(credential_hits) - 1) * 5),
                detail=(
                    "Legitimate companies do not ask for OTPs, PINs, passwords, or urgent KYC "
                    f"updates via chat links (matched: {', '.join(credential_hits[:4])})."
                ),
            )
        )

    lure_hits = _find_matches(LURE_PHRASES)
    if lure_hits:
        indicators.append(
            Indicator(
                title="Too-good-to-be-true prize, money, or job lure",
                category="message",
                severity="medium",
                points=min(25, 16 + (len(lure_hits) - 1) * 4),
                detail=(
                    "Unexpected prizes, easy daily money, or giveaways are classic scam bait "
                    f"(matched: {', '.join(lure_hits[:4])})."
                ),
            )
        )

    impersonation_hits = _find_matches(IMPERSONATION_PHRASES)
    if impersonation_hits:
        indicators.append(
            Indicator(
                title="Delivery or support impersonation pattern",
                category="message",
                severity="medium",
                points=15,
                detail=(
                    "Generic greetings or fake parcel/support notices are common in SMS and "
                    f"WhatsApp phishing (matched: {', '.join(impersonation_hits[:4])})."
                ),
            )
        )

    # Excessive exclamation marks or shouting uppercase words
    uppercase_words = re.findall(r"\b[A-Z]{4,}\b", message)
    if message.count("!") >= 3 or len(uppercase_words) >= 3:
        indicators.append(
            Indicator(
                title="Aggressive formatting (ALL CAPS or many '!')",
                category="message",
                severity="low",
                points=8,
                detail=(
                    "Scam messages frequently use shouting capital letters or multiple "
                    "exclamation marks to create panic or excitement."
                ),
            )
        )

    return indicators


def _build_recommendations(
    risk_level: str, indicators: List[Indicator], has_urls: bool
) -> List[str]:
    """Generate clear, beginner-friendly safety recommendations."""
    tips: List[str] = []
    titles_text = " ".join(ind.title.lower() for ind in indicators)

    if risk_level == "High Risk":
        tips.append("Do NOT click or open any link in this message.")
        tips.append("Do NOT enter passwords, OTP codes, PINs, or bank card details.")
        tips.append("Block the sender and report the message inside WhatsApp/SMS.")
    elif risk_level == "Suspicious":
        tips.append("Do not click the link directly from the message.")
        tips.append(
            "Verify independently by opening the official app or typing the company's real website yourself."
        )
    else:
        tips.append(
            "No obvious rule-based phishing signs were matched, but always double-check who sent the message before trusting it."
        )
        if has_urls:
            tips.append(
                "Hover or preview the domain spelling carefully—never assume a Low Risk score guarantees 100% safety."
            )

    if "shortened url" in titles_text:
        tips.append(
            "Be extra cautious with shortened links (like bit.ly)—they hide where the link really goes."
        )

    if "impersonation" in titles_text or "kyc" in titles_text or "otp" in titles_text:
        tips.append(
            "Contact your bank or service provider using the phone number on their official website or the back of your card."
        )

    if "downloadable" in titles_text:
        tips.append(
            "Never install .apk, .exe, or unknown files sent through chat messages."
        )

    return tips


def analyze_submission(url: Optional[str] = None, message: Optional[str] = None) -> Dict:
    """Analyze a URL, a suspicious message, or both using rule-based checks.

    Returns a dictionary ready to be serialized as JSON by Flask.
    """
    clean_url = (url or "").strip()
    clean_message = (message or "").strip()

    urls_to_analyze: List[str] = []
    if clean_url:
        urls_to_analyze.append(clean_url)

    for extracted in extract_urls_from_text(clean_message):
        if extracted not in urls_to_analyze:
            urls_to_analyze.append(extracted)

    indicators: List[Indicator] = []
    seen_titles = set()

    for target_url in urls_to_analyze:
        for ind in _analyze_single_url(target_url):
            if ind.title not in seen_titles:
                seen_titles.add(ind.title)
                indicators.append(ind)

    if clean_message:
        for ind in _analyze_message_text(clean_message):
            if ind.title not in seen_titles:
                seen_titles.add(ind.title)
                indicators.append(ind)

    # Extra risk if a message uses social-engineering tactics AND includes a suspicious URL.
    has_message_red_flag = any(ind.category == "message" for ind in indicators)
    has_url_red_flag = any(ind.category == "url" for ind in indicators)
    if has_message_red_flag and has_url_red_flag:
        indicators.append(
            Indicator(
                title="Combined scam pattern (social engineering + risky link)",
                category="combined",
                severity="high",
                points=12,
                detail=(
                    "The message combines persuasive/urgent wording with a suspicious link, "
                    "which strongly matches real-world phishing attacks."
                ),
            )
        )

    raw_score = sum(ind.points for ind in indicators)
    risk_score = min(100, raw_score)

    if risk_score >= 60:
        risk_level = "High Risk"
        classification = "potentially_fraudulent"
        verdict = "Potentially Fraudulent"
    elif risk_score >= 25:
        risk_level = "Suspicious"
        classification = "suspicious"
        verdict = "Suspicious"
    else:
        risk_level = "Low Risk"
        classification = "low_risk"
        verdict = "Low Risk (No Obvious Fraud Indicators Found)"

    if indicators:
        explanation = (
            f"Rule-based inspection assigned a risk score of {risk_score}/100 ({risk_level}) "
            f"because {len(indicators)} warning indicator(s) were detected across the "
            "submitted text and/or URL structure."
        )
    else:
        explanation = (
            f"Rule-based inspection assigned a risk score of {risk_score}/100 ({risk_level}). "
            "None of the built-in phishing or scam rules matched, though new or disguised "
            "scams can still exist."
        )

    # Sort indicators highest-points first so the most important warnings appear at the top.
    indicators.sort(key=lambda item: item.points, reverse=True)

    recommendations = _build_recommendations(
        risk_level=risk_level,
        indicators=indicators,
        has_urls=bool(urls_to_analyze),
    )

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "verdict": verdict,
        "classification": classification,
        "explanation": explanation,
        "indicators": [asdict(ind) for ind in indicators],
        "recommendations": recommendations,
        "analyzed_urls": urls_to_analyze,
        "analysis_type": "rule-based",
        "disclaimer": DISCLAIMER_TEXT,
    }
