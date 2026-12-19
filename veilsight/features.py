"""Turn Zeek logs into one feature row per entity per time window.

Two kinds of entity are scored:

* channel: one internal source talking to one destination IP and port (C2, exfiltration)
* dns:     one internal source querying one registered domain (DNS tunnelling, DGA)

Every feature is computed from metadata that stays visible when the payload is
encrypted: sizes, timing, counts, the TLS ClientHello (JA4, SNI) and DNS names.
"""
from __future__ import annotations

import ipaddress
from collections import Counter

import numpy as np
import pandas as pd

from . import beacon, ja4 as ja4mod
from .textstats import is_ip, name_stats, split_domain

CHANNEL_KEYS = ["window", "src", "dst", "dport"]
DNS_KEYS = ["window", "src", "domain"]

CHANNEL_FEATURES = [
    # volume and direction
    "n_conns_log", "orig_bytes_log", "resp_bytes_log", "out_in_ratio_log", "max_orig_bytes_log",
    "orig_bytes_cv", "duration_mean_log", "orig_pkt_size", "resp_pkt_size",
    "failed_frac", "long_conn_frac",
    # packet shape from the first packets of each connection (flow-shape.zeek)
    "spl_out_mean", "spl_in_mean", "spl_small_frac", "spt_median_log",
    # timing between connections, in this window and across the whole capture
    *beacon.KEYS, "persistence", "long_beacon_score", "long_iat_regular",
    # TLS metadata
    "tls_frac", "sni_missing", "sni_is_ip", "sni_entropy", "cert_invalid",
    "tls_legacy", "ja4_n_ciphers", "ja4_n_ext", "ja4_no_alpn", "ja4_distinct",
    # how unusual the destination and fingerprint are across the network
    "dst_prevalence", "ja4_prevalence",
]

DNS_FEATURES = [
    "q_count_log", "unique_sub_log", "unique_sub_ratio",
    "sub_entropy_mean", "sub_entropy_max", "sub_len_mean", "sub_len_max", "label_len_max",
    "sub_digit_ratio", "sub_hex_ratio", "sld_entropy", "sld_len", "sld_vowel_ratio",
    "sld_consonant_run", "txt_null_frac", "nxdomain_frac", "no_answer_frac",
    "q_iat_cv", "q_beacon_score", "domain_prevalence",
]

IGNORE_PORTS = {53, 5353, 137, 138, 1900, 67, 68, 123}
LEGACY_TLS = {"TLSv10", "TLSv11", "SSLv3", "SSLv2"}


def _safe_log(x) -> float:
    return float(np.log10(np.asarray(x, dtype=float) + 1.0))


MIN_HOSTS_FOR_PREVALENCE = 10


def _prevalence(df: pd.DataFrame, col: str, n_src: int) -> pd.Series:
    """Share of internal hosts that use each value. Unknown (NaN) on networks too small for
    rarity to mean anything: in a capture of one or two machines every destination is "rare",
    and a model would learn the size of the capture instead of the behaviour."""
    prev = df.groupby(col)["src"].nunique() / n_src
    return prev if n_src >= MIN_HOSTS_FOR_PREVALENCE else prev * np.nan


def _not_a_channel(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_multicast or a.is_unspecified or str(a) == "255.255.255.255" or (
        a.version == 4 and str(a).endswith(".255"))


def _str_array(col: pd.Series) -> np.ndarray:
    return np.array([v if isinstance(v, str) and v else None for v in col], dtype=object)


def _spl_stats(spl_lists) -> tuple[float, float, float]:
    sizes = [v for lst in spl_lists if isinstance(lst, list) for v in lst]
    if not sizes:
        return np.nan, np.nan, np.nan
    arr = np.asarray(sizes, dtype=float)
    out_, in_ = arr[arr > 0], -arr[arr < 0]
    return (float(out_.mean()) if len(out_) else 0.0,
            float(in_.mean()) if len(in_) else 0.0,
            float(np.mean(np.abs(arr) < 100)))


def _spt_median(spt_lists) -> float:
    gaps = [v for lst in spt_lists if isinstance(lst, list) for v in lst[1:]]
    return float(np.log10(np.median(gaps) + 1)) if gaps else np.nan


def build_channels(logs: dict[str, pd.DataFrame], window_s: int = 3600) -> pd.DataFrame:
    conn = logs["conn"]
    conn = conn[~conn["dport"].isin(IGNORE_PORTS) & conn["src"].notna() & conn["dst"].notna()]
    # Multicast, broadcast and ICMP are LAN housekeeping, not channels to a server.
    conn = conn[~conn["dst"].map(_not_a_channel) & ~conn["proto"].isin(["icmp", "icmp6"])].copy()
    if conn.empty:
        return pd.DataFrame(columns=CHANNEL_KEYS + CHANNEL_FEATURES)
    ssl = logs.get("ssl")
    if ssl is not None and len(ssl):
        ssl_cols = ssl[["uid", "server_name", "ja4", "version", "validation_status"]].drop_duplicates("uid")
        conn = conn.merge(ssl_cols, on="uid", how="left")
    else:
        for c in ("server_name", "ja4", "version", "validation_status"):
            conn[c] = np.nan
    conn["window"] = (conn["ts"] // window_s).astype(int)
    for c in ("orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "duration"):
        conn[c] = conn[c].fillna(0)

    n_src = max(conn["src"].nunique(), 1)
    dst_prev = _prevalence(conn, "dst", n_src)
    ja4_prev = _prevalence(conn.dropna(subset=["ja4"]), "ja4", n_src)

    # Pull every column out as a numpy array once; per-group pandas calls are
    # ~50x slower than slicing arrays.
    conn = conn.sort_values("ts", kind="stable").reset_index(drop=True)
    ts = conn["ts"].to_numpy(float)
    ob_all, rb_all = conn["orig_bytes"].to_numpy(float), conn["resp_bytes"].to_numpy(float)
    opk, rpk = conn["orig_pkts"].to_numpy(float), conn["resp_pkts"].to_numpy(float)
    dur = conn["duration"].to_numpy(float)
    failed = conn["conn_state"].isin(["S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR"]).to_numpy()
    ja4_a = _str_array(conn["ja4"])
    sni_a = _str_array(conn["server_name"])
    is_tls = (conn["ja4"].notna() | conn["server_name"].notna() | conn["version"].notna()).to_numpy()
    legacy = conn["version"].isin(LEGACY_TLS).to_numpy()
    vknown = conn["validation_status"].notna().to_numpy()
    vbad = vknown & (conn["validation_status"] != "ok").to_numpy()
    spl_a, spt_a = conn["spl"].to_numpy(object), conn["spt"].to_numpy(object)
    parse_cache: dict[str, dict] = {}
    sni_cache: dict[str, tuple[float, float]] = {}

    def top(values) -> str | None:
        vals = [v for v in values if v is not None]
        return Counter(vals).most_common(1)[0][0] if vals else None

    rows = []
    for key, idx in conn.groupby(CHANNEL_KEYS, sort=False).indices.items():
        w = key[0]
        n = len(idx)
        ob, rb, t = ob_all[idx], rb_all[idx], ts[idx]
        tls_idx = idx[is_tls[idx]]
        top_ja4 = top(ja4_a[tls_idx])
        if top_ja4 and top_ja4 not in parse_cache:
            parse_cache[top_ja4] = ja4mod.parse(top_ja4)
        parts = parse_cache.get(top_ja4, {}) if top_ja4 else {}
        sni_top = top(sni_a[tls_idx]) or ""
        if sni_top and sni_top not in sni_cache:
            sni_cache[sni_top] = (float(is_ip(sni_top)),
                                  name_stats(split_domain(sni_top)[0] or sni_top.split(".")[0])["entropy"])
        sni_ip, sni_ent = sni_cache.get(sni_top, (0.0, 0.0))
        spl_out, spl_in, spl_small = _spl_stats(spl_a[idx])
        nv = vknown[tls_idx].sum()
        osum, rsum = ob.sum(), rb.sum()

        row = dict(zip(CHANNEL_KEYS, key))
        row.update(
            n_conns_log=_safe_log(n),
            orig_bytes_log=_safe_log(osum),
            resp_bytes_log=_safe_log(rsum),
            out_in_ratio_log=float(np.log10((osum + 1) / (rsum + 1))),
            max_orig_bytes_log=_safe_log(ob.max()),
            orig_bytes_cv=float(ob.std() / ob.mean()) if ob.mean() > 0 else 0.0,
            duration_mean_log=_safe_log(dur[idx].mean()),
            orig_pkt_size=float(osum / max(opk[idx].sum(), 1)),
            resp_pkt_size=float(rsum / max(rpk[idx].sum(), 1)),
            failed_frac=float(failed[idx].mean()),
            long_conn_frac=float((dur[idx] > 600).mean()),
            spl_out_mean=spl_out, spl_in_mean=spl_in, spl_small_frac=spl_small,
            spt_median_log=_spt_median(spt_a[idx]),
            **beacon.stats(t, ob, window=(w * window_s, (w + 1) * window_s)),
            tls_frac=len(tls_idx) / n,
            sni_missing=float(len(tls_idx) > 0 and not sni_top),
            sni_is_ip=sni_ip,
            sni_entropy=sni_ent,
            cert_invalid=float(vbad[tls_idx].sum() / nv) if nv else np.nan,
            tls_legacy=float(legacy[tls_idx].mean()) if len(tls_idx) else 0.0,
            ja4_n_ciphers=parts.get("n_ciphers", np.nan),
            ja4_n_ext=parts.get("n_extensions", np.nan),
            ja4_no_alpn=float(parts.get("alpn") == "00") if parts else np.nan,
            ja4_distinct=float(len({v for v in ja4_a[tls_idx] if v is not None})),
            dst_prevalence=float(dst_prev.get(key[2], np.nan)),
            ja4_prevalence=float(ja4_prev.get(top_ja4, np.nan)) if top_ja4 else np.nan,
            sni=sni_top, ja4=top_ja4 or "", first_ts=float(t.min()), last_ts=float(t.max()),
            n_conns=n, orig_bytes=float(osum), resp_bytes=float(rsum),
            iat_median=float(np.median(np.diff(t))) if n > 1 else np.nan,
        )
        rows.append(row)
    out = pd.DataFrame(rows)

    # Long horizon: a slow beacon (say every 10 minutes with heavy jitter) has
    # too few check-ins in one window, but shows up in nearly every window of
    # the capture. Score each channel over the full span and broadcast it back.
    n_windows = max(conn["window"].nunique(), 1)
    span = (ts.min(), ts.max())
    long = {}
    for key, idx in conn.groupby(["src", "dst", "dport"], sort=False).indices.items():
        b = beacon.stats(ts[idx], ob_all[idx], window=span, buckets=max(n_windows, 4))
        long[key] = (len(np.unique(conn["window"].to_numpy()[idx])) / n_windows,
                     b["beacon_score"], b["iat_regular_frac"])
    keys = list(zip(out["src"], out["dst"], out["dport"]))
    out["persistence"] = [long[k][0] for k in keys]
    out["long_beacon_score"] = [long[k][1] for k in keys]
    out["long_iat_regular"] = [long[k][2] for k in keys]
    return out


_TUNNEL_QTYPES = {"TXT", "NULL", "CNAME", "MX", "ANY", "PRIVATE"}


def build_dns(logs: dict[str, pd.DataFrame], window_s: int = 3600) -> pd.DataFrame:
    dns = logs["dns"]
    dns = dns[dns["query"].notna() & dns["src"].notna()].copy()
    if dns.empty:
        return pd.DataFrame(columns=DNS_KEYS + DNS_FEATURES)
    dns["window"] = (dns["ts"] // window_s).astype(int)
    split = dns["query"].map(split_domain)
    dns["sub"] = split.map(lambda t: t[0])
    dns["domain"] = split.map(lambda t: t[1])
    dns = dns[dns["domain"] != ""]
    dns = dns[~dns["domain"].str.endswith((".arpa", ".local"))]
    n_src = max(dns["src"].nunique(), 1)
    dom_prev = _prevalence(dns, "domain", n_src)

    rows = []
    for key, g in dns.groupby(DNS_KEYS, sort=False):
        domain = key[2]
        subs = g["sub"].tolist()
        uniq = sorted(set(s for s in subs if s))
        sub_stats = [name_stats(s) for s in uniq] or [name_stats("")]
        sld = domain.split(".")[0]
        sld_s = name_stats(sld)
        answers = g["answers"].map(lambda a: bool(a) and (not isinstance(a, float)))
        b = beacon.stats(g["ts"].to_numpy(), np.full(len(g), np.nan))
        row = dict(zip(DNS_KEYS, key))
        row.update(
            q_count_log=_safe_log(len(g)),
            unique_sub_log=_safe_log(len(uniq)),
            unique_sub_ratio=len(uniq) / len(g),
            sub_entropy_mean=float(np.mean([s["entropy"] for s in sub_stats])),
            sub_entropy_max=float(np.max([s["entropy"] for s in sub_stats])),
            sub_len_mean=float(np.mean([s["length"] for s in sub_stats])),
            sub_len_max=float(np.max([s["length"] for s in sub_stats])),
            label_len_max=float(max((len(lab) for s in uniq for lab in s.split(".")), default=0)),
            sub_digit_ratio=float(np.mean([s["digit_ratio"] for s in sub_stats])),
            sub_hex_ratio=float(np.mean([s["hex_ratio"] for s in sub_stats])),
            sld_entropy=sld_s["entropy"], sld_len=float(sld_s["length"]),
            sld_vowel_ratio=sld_s["vowel_ratio"], sld_consonant_run=float(sld_s["consonant_run"]),
            txt_null_frac=float(g["qtype_name"].isin(_TUNNEL_QTYPES).mean()),
            nxdomain_frac=float((g["rcode_name"] == "NXDOMAIN").mean()),
            no_answer_frac=float(1 - answers.mean()),
            q_iat_cv=b["iat_cv"], q_beacon_score=b["beacon_ts_score"],
            domain_prevalence=float(dom_prev.get(domain, np.nan)),
            first_ts=float(g["ts"].min()), last_ts=float(g["ts"].max()), n_queries=len(g),
            example_query=g["query"].iloc[0],
        )
        rows.append(row)
    return pd.DataFrame(rows)


def attach_labels(df: pd.DataFrame, labels: pd.DataFrame | None, kind: str) -> pd.DataFrame:
    """Add a ``label`` column (``benign`` unless a ground-truth row matches).

    ``labels`` columns: kind, src, dst, label, and optional start / end (epoch
    seconds). For dns rows ``dst`` is a domain; for channel rows an IP or SNI.
    """
    df = df.copy()
    df["label"] = "benign"
    if labels is None or labels.empty or df.empty:
        return df
    lab = labels[labels["kind"] == kind]
    for _, r in lab.iterrows():
        m = df["src"].astype(str) == str(r["src"]) if str(r["src"]) not in ("*", "nan", "ANY") else pd.Series(True, index=df.index)
        if str(r["dst"]) == "*":
            pass
        elif kind == "dns":
            m = m & (df["domain"] == split_domain(str(r["dst"]))[1])
        else:
            sni_dom = df["sni"].fillna("").map(lambda x: split_domain(x)[1]) if "sni" in df else ""
            m = m & ((df["dst"].astype(str) == str(r["dst"])) | (sni_dom == split_domain(str(r["dst"]))[1]))
        if "start" in lab and pd.notna(r.get("start")):
            m = m & (df["last_ts"] >= float(r["start"]))
        if "end" in lab and pd.notna(r.get("end")):
            m = m & (df["first_ts"] <= float(r["end"]))
        df.loc[m, "label"] = r["label"]
    return df
