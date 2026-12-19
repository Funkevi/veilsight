"""JA4 TLS client fingerprint (FoxIO spec), computed from ClientHello fields.

In production the Zeek ``ja4`` package writes the fingerprint into ssl.log and
this module is only used to compute it for lab tooling and tests. JA4 (the TLS
client fingerprint) is BSD-3 licensed by FoxIO; the other JA4+ methods are not,
so only JA4 itself is implemented here.
"""
from __future__ import annotations

import hashlib
from typing import Iterable, Sequence

GREASE = {0x0A0A + 0x1010 * i for i in range(16)}  # 0x0a0a, 0x1a1a, ... 0xfafa

_VERSIONS = {
    0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10",
    0x0300: "s3", 0x0002: "s2", 0xFEFF: "d1", 0xFEFD: "d2", 0xFEFC: "d3",
}


def _hash12(items: Sequence[str]) -> str:
    if not items:
        return "000000000000"
    return hashlib.sha256(",".join(items).encode()).hexdigest()[:12]


def _hex4(v: int) -> str:
    return f"{v:04x}"


def _alpn_chars(alpn: str | None) -> str:
    if not alpn:
        return "00"
    first, last = alpn[0], alpn[-1]
    if first.isascii() and first.isalnum() and last.isascii() and last.isalnum():
        return first + last
    h = alpn.encode().hex()
    return h[0] + h[-1]


def ja4(
    ciphers: Iterable[int],
    extensions: Iterable[int],
    signature_algorithms: Iterable[int] = (),
    *,
    version: int = 0x0303,
    supported_versions: Iterable[int] = (),
    sni: bool = True,
    alpn: Sequence[str] = (),
    transport: str = "t",
) -> str:
    """Return the JA4 string ``a_b_c`` for one ClientHello.

    ``transport`` is ``t`` (TCP), ``q`` (QUIC) or ``d`` (DTLS). Lists are given
    in wire order; GREASE values are removed here.
    """
    ciphers = [c for c in ciphers if c not in GREASE]
    exts = [e for e in extensions if e not in GREASE]
    sigs = [s for s in signature_algorithms if s not in GREASE]
    sv = [v for v in supported_versions if v not in GREASE]
    ver = _VERSIONS.get(max(sv) if sv else version, "00")

    a = (f"{transport}{ver}{'d' if sni else 'i'}"
         f"{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{_alpn_chars(alpn[0] if alpn else None)}")
    b = _hash12(sorted(_hex4(c) for c in ciphers))
    ext_sorted = sorted(_hex4(e) for e in exts if e not in (0x0000, 0x0010))  # SNI, ALPN excluded
    c_src = ",".join(ext_sorted)
    if sigs:
        c_src += "_" + ",".join(_hex4(s) for s in sigs)
    c = hashlib.sha256(c_src.encode()).hexdigest()[:12] if ext_sorted or sigs else "000000000000"
    return f"{a}_{b}_{c}"


def parse(fp: str) -> dict:
    """Split a JA4 string into the human-readable parts used as model features."""
    try:
        a, b, c = fp.split("_")
        return {
            "transport": a[0],
            "tls_version": a[1:3],
            "sni": a[3] == "d",
            "n_ciphers": int(a[4:6]),
            "n_extensions": int(a[6:8]),
            "alpn": a[8:10],
            "cipher_hash": b,
            "ext_hash": c,
        }
    except (ValueError, AttributeError, IndexError):
        return {}
