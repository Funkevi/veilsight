"""String statistics for domain names: entropy and how "random" a name looks."""
from __future__ import annotations

import ipaddress
import math
from collections import Counter

# Public suffixes with two labels that are common enough to matter. Swap in the
# full Public Suffix List (e.g. via tldextract) for production use.
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in", "net.in",
    "org.in", "gov.in", "ac.in", "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "com.mx",
    "co.nz", "co.za", "com.sg", "com.tr", "co.kr", "com.hk", "com.tw", "cloudfront.net",
    "amazonaws.com", "azurewebsites.net", "github.io", "herokuapp.com", "appspot.com",
}

VOWELS = set("aeiou")
HEX = set("0123456789abcdef")


def entropy(s: str) -> float:
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def split_domain(name: str) -> tuple[str, str]:
    """Return (subdomain, registered_domain) for a query name."""
    name = (name or "").strip(".").lower()
    if not name or is_ip(name):
        return "", name
    labels = name.split(".")
    if len(labels) <= 2:
        return "", name
    n = 3 if ".".join(labels[-2:]) in MULTI_PART_SUFFIXES else 2
    return ".".join(labels[:-n]), ".".join(labels[-n:])


def max_consonant_run(s: str) -> int:
    best = run = 0
    for ch in s:
        if ch.isalpha() and ch not in VOWELS:
            run += 1
            best = max(best, run)
        else:
            run = 0
    return best


def name_stats(label: str) -> dict[str, float]:
    s = label.replace(".", "")
    n = len(s)
    if n == 0:
        return {"entropy": 0.0, "length": 0, "digit_ratio": 0.0, "hex_ratio": 0.0,
                "vowel_ratio": 0.0, "consonant_run": 0}
    letters = [c for c in s if c.isalpha()]
    return {
        "entropy": entropy(s),
        "length": n,
        "digit_ratio": sum(c.isdigit() for c in s) / n,
        "hex_ratio": sum(c in HEX for c in s) / n,
        "vowel_ratio": (sum(c in VOWELS for c in letters) / len(letters)) if letters else 0.0,
        "consonant_run": max_consonant_run(s),
    }
