"""Deterministic URL feature extraction for lexical, structural, query, and entropy signals."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Dict, List
from urllib.parse import parse_qs, urlparse

import pandas as pd

SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "confirm",
    "paypal",
    "wallet",
    "urgent",
    "suspend",
    "suspended",
    "token",
    "reset",
    "password",
    "credential",
    "auth",
    "webscr",
    "unlock",
    "invoice",
    "wire",
    "bonus",
    "claim",
)

FEATURE_LABELS: Dict[str, str] = {
    "url_length": "Total URL Length",
    "domain_length": "Domain Length",
    "subdomain_count": "Subdomain Count",
    "dot_count": "Dot Count (.)",
    "hyphen_count": "Hyphen Count (-)",
    "special_char_count": "Special Character Count",
    "digit_count": "Digit Count",
    "has_ip_address": "IP Address in Host",
    "suspicious_keyword_count": "Suspicious Keyword Count",
    "is_https": "Uses HTTPS",
    "path_length": "Path Length",
    "path_depth": "Path Segment Depth",
    "query_length": "Query String Length",
    "query_param_count": "Query Parameter Count",
    "query_special_count": "Query Special Chars",
    "url_entropy": "URL Shannon Entropy",
    "domain_entropy": "Domain Shannon Entropy",
    "digit_ratio": "Digit Character Ratio",
    "letter_ratio": "Letter Character Ratio",
    "special_char_ratio": "Special Character Ratio",
}

FEATURE_NAMES: List[str] = list(FEATURE_LABELS.keys())

_IPV4_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)$"
)
_EMBEDDED_IP_RE = re.compile(r"(?:\d{1,3}[.-]){3}\d{1,3}")
_HEX_IP_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
_SPECIAL_CHARS = set("@?=_%&/\\-+~!*$,;:'\"()[]{}#")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return float(-sum((c / length) * math.log2(c / length) for c in counts.values()))


def _detect_ip_address(hostname: str) -> int:
    """Return 1 if hostname is or embeds an IPv4/hex/IPv6 address, else 0."""
    if not hostname:
        return 0
    clean = hostname.strip("[]").lower()
    if _IPV4_RE.match(clean) or _HEX_IP_RE.match(clean) or ":" in clean:
        return 1
    if _EMBEDDED_IP_RE.search(clean):
        return 1
    return 0


def _count_subdomains(hostname: str, has_ip: int) -> int:
    """Estimate subdomain count outside the registrable root domain + TLD."""
    if not hostname or has_ip:
        return 0
    parts = [p for p in hostname.split(".") if p]
    if len(parts) <= 2:
        return 0
    return len(parts) - 2


def extract_url_features(url: str) -> Dict[str, float]:
    """Extract numeric ML features from a single URL string."""
    raw_url = (url or "").strip()
    lower_url = raw_url.lower()

    has_scheme = "://" in raw_url
    parsed_target = raw_url if has_scheme else f"http://{raw_url}"
    parsed = urlparse(parsed_target)

    scheme = parsed.scheme.lower() if has_scheme else ""
    is_https = 1.0 if scheme == "https" else 0.0

    netloc = parsed.netloc.lower()
    # Strip optional userinfo and port for domain measurements
    host_only = netloc.split("@")[-1].split(":")[0] if netloc else ""
    path = parsed.path or ""
    query = parsed.query or ""

    url_length = float(len(raw_url))
    domain_length = float(len(host_only))
    has_ip = _detect_ip_address(host_only)
    subdomain_count = float(_count_subdomains(host_only, has_ip))

    dot_count = float(raw_url.count("."))
    hyphen_count = float(raw_url.count("-"))
    digit_count = float(sum(ch.isdigit() for ch in raw_url))
    letter_count = float(sum(ch.isalpha() for ch in raw_url))
    special_char_count = float(
        sum(1 for ch in raw_url if not ch.isalnum() and ch not in {" ", "\t"})
    )

    suspicious_keyword_count = float(
        sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_url)
    )

    path_length = float(len(path))
    path_depth = float(len([seg for seg in path.split("/") if seg]))

    query_length = float(len(query))
    query_param_count = float(len(parse_qs(query, keep_blank_values=True)))
    query_special_count = float(sum(1 for ch in query if ch in _SPECIAL_CHARS))

    denom = max(len(raw_url), 1)
    url_entropy = round(shannon_entropy(raw_url), 6)
    domain_entropy = round(shannon_entropy(host_only), 6)
    digit_ratio = round(digit_count / denom, 6)
    letter_ratio = round(letter_count / denom, 6)
    special_char_ratio = round(special_char_count / denom, 6)

    return {
        "url_length": url_length,
        "domain_length": domain_length,
        "subdomain_count": subdomain_count,
        "dot_count": dot_count,
        "hyphen_count": hyphen_count,
        "special_char_count": special_char_count,
        "digit_count": digit_count,
        "has_ip_address": float(has_ip),
        "suspicious_keyword_count": suspicious_keyword_count,
        "is_https": is_https,
        "path_length": path_length,
        "path_depth": path_depth,
        "query_length": query_length,
        "query_param_count": query_param_count,
        "query_special_count": query_special_count,
        "url_entropy": url_entropy,
        "domain_entropy": domain_entropy,
        "digit_ratio": digit_ratio,
        "letter_ratio": letter_ratio,
        "special_char_ratio": special_char_ratio,
    }


def extract_features_dataframe(urls: List[str]) -> pd.DataFrame:
    """Batch-extract ordered feature DataFrame from a list of URLs."""
    rows = [extract_url_features(u) for u in urls]
    return pd.DataFrame(rows, columns=FEATURE_NAMES)
