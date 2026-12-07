"""Synthetic URL dataset generator and swappable CSV loader for training."""

from __future__ import annotations

import random
import string
from pathlib import Path
from typing import Tuple

import pandas as pd

DATA_DIR = Path(__file__).resolve().parent / "data"
DEFAULT_CSV_PATH = DATA_DIR / "sample_urls.csv"

_BENIGN_DOMAINS = [
    "github.com",
    "google.com",
    "microsoft.com",
    "wikipedia.org",
    "python.org",
    "stackoverflow.com",
    "aws.amazon.com",
    "developer.mozilla.org",
    "nytimes.com",
    "bbc.co.uk",
    "cloudflare.com",
    "stripe.com",
    "linkedin.com",
    "coursera.org",
    "mit.edu",
    "nasa.gov",
    "npmjs.com",
    "pypi.org",
    "fastapi.tiangolo.com",
    "reactjs.org",
]

_BENIGN_PATHS = [
    "",
    "/docs",
    "/about",
    "/pricing",
    "/blog/engineering-update",
    "/search?q=python+fastapi",
    "/products/cloud-security",
    "/research/2026/overview",
    "/help/getting-started",
    "/releases/v2-1",
    "/articles/zero-trust-architecture",
    "/contact",
]

_BRANDS = [
    "paypal",
    "microsoft",
    "apple",
    "chase",
    "wellsfargo",
    "coinbase",
    "binance",
    "office365",
    "amazon",
    "dhl",
    "fedex",
    "netflix",
]

_MALICIOUS_KEYWORDS = [
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "confirm",
    "banking",
    "wallet",
    "suspend",
    "unlock",
    "credential",
    "reset",
    "token",
]

_RISKY_TLDS = ["tk", "xyz", "top", "ru", "pw", "cc", "info", "biz", "club", "online"]


def _rand_token(rng: random.Random, length: int = 8) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(rng.choice(alphabet) for _ in range(length))


def generate_synthetic_dataset(
    n_samples: int = 2400, seed: int = 42, output_path: Path = DEFAULT_CSV_PATH
) -> pd.DataFrame:
    """Create a balanced synthetic labeled URL dataset and save to CSV."""
    rng = random.Random(seed)
    half = n_samples // 2
    records: list[dict[str, object]] = []

    # Generate benign URLs (including realistic query params, OAuth/login paths, and subdomains)
    for idx in range(half):
        domain = rng.choice(_BENIGN_DOMAINS)
        scheme = "https" if rng.random() < 0.88 else "http"
        subdomain = f"{rng.choice(['www', 'docs', 'api', 'blog', 'status', 'auth', 'accounts'])}." if rng.random() < 0.42 else ""
        if idx % 7 == 0:
            # Legitimate enterprise SSO/login/reset URLs that overlap structurally with phishing lures
            kw = rng.choice(["login", "account", "verify", "token", "reset", "auth"])
            path = f"/{kw}/callback?client_id={_rand_token(rng, 10)}&redirect_uri=https%3A%2F%2F{domain}%2Fapp&state={_rand_token(rng, 8)}"
        elif idx % 9 == 0:
            # Legitimate hyphenated documentation or marketing URL
            path = f"/blog/security-update-2026-account-protection?ref={_rand_token(rng, 6)}&page={rng.randint(1, 5)}"
        else:
            path = rng.choice(_BENIGN_PATHS)
            if rng.random() < 0.28 and "?" not in path:
                path = f"{path}?page={rng.randint(1, 20)}&lang=en"
        url = f"{scheme}://{subdomain}{domain}{path}"
        records.append({"url": url, "label": 0})

    # Generate diverse malicious/phishing URLs across common attack patterns (including stealthy HTTPS)
    for idx in range(n_samples - half):
        pattern = idx % 5
        scheme = "http" if rng.random() < 0.72 else "https"
        kw1 = rng.choice(_MALICIOUS_KEYWORDS)
        kw2 = rng.choice(_MALICIOUS_KEYWORDS)
        brand = rng.choice(_BRANDS)
        tld = rng.choice(_RISKY_TLDS)

        if pattern == 0:
            # IP-based or hyphenated-IP credential harvester
            ip = f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            if rng.random() < 0.45:
                host = f"{brand}-{kw1}.{ip.replace('.', '-')}.{tld}"
            else:
                host = ip
            url = f"{scheme}://{host}/{kw1}/{kw2}.php?session={_rand_token(rng, 14)}&uid={rng.randint(1000, 99999)}"
        elif pattern == 1:
            # Deeply nested subdomain typosquatting
            url = (
                f"{scheme}://{brand}.{kw1}-{kw2}.{_rand_token(rng, 6)}.{tld}"
                f"/auth/{kw1}?next=https%3A%2F%2F{brand}.com&token={_rand_token(rng, 18)}"
            )
        elif pattern == 2:
            # Long obfuscated query string with @ or special characters
            url = (
                f"{scheme}://{brand}-{kw1}-alert.{tld}/webscr/{kw2}"
                f"?email=user%40corp.com&{kw1}=true&ref={_rand_token(rng, 24)}&cmd=_login-submit"
            )
        elif pattern == 3:
            # High-entropy randomized malware delivery / phishing path
            url = (
                f"{scheme}://{_rand_token(rng, 5)}-{brand}-{kw1}.{tld}"
                f"/{_rand_token(rng, 10)}/{kw2}/{_rand_token(rng, 12)}.html?id={rng.randint(10000, 999999)}&verify=1"
            )
        else:
            # Stealthy shorter HTTPS phishing lure mimicking normal SaaS domains
            url = f"https://{brand}-support.{tld}/{kw1}?id={rng.randint(100, 999)}"

        records.append({"url": url, "label": 1})

    rng.shuffle(records)
    df = pd.DataFrame(records)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    return df


def load_url_dataset(csv_path: str | Path | None = None) -> Tuple[pd.DataFrame, str]:
    """Load an existing CSV (`url`, `label` columns) or generate the synthetic sample dataset."""
    if csv_path is not None:
        path = Path(csv_path)
        if not path.exists():
            raise FileNotFoundError(f"Dataset CSV not found: {path}")
        df = pd.read_csv(path)
        if not {"url", "label"}.issubset(df.columns):
            raise ValueError("CSV dataset must contain 'url' and 'label' columns.")
        df = df[["url", "label"]].dropna().copy()
        df["label"] = df["label"].astype(int)
        return df, path.name

    if not DEFAULT_CSV_PATH.exists():
        df = generate_synthetic_dataset(output_path=DEFAULT_CSV_PATH)
    else:
        df = pd.read_csv(DEFAULT_CSV_PATH)
    return df, DEFAULT_CSV_PATH.name
