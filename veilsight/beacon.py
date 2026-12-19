"""Beaconing statistics for one channel (one source talking to one destination).

Malware that "calls home" checks in on a timer: the gaps between connections
are regular (even with jitter added), and the check-ins are about the same size.
People and most software are bursty. The scores follow the approach popularised
by RITA: robust skew and spread of the gaps and of the sizes, plus how evenly
the check-ins cover the observation window.
"""
from __future__ import annotations

import numpy as np

KEYS = (
    "beacon_score", "beacon_ts_score", "beacon_ds_score", "iat_median_log",
    "iat_cv", "iat_bowley", "iat_mad_ratio", "iat_regular_frac",
    "size_bowley", "size_mad_ratio", "coverage",
)


def _bowley(x: np.ndarray) -> float:
    q1, q2, q3 = np.percentile(x, [25, 50, 75])
    return 0.0 if q3 == q1 else float((q3 + q1 - 2 * q2) / (q3 - q1))


def _mad_ratio(x: np.ndarray) -> float:
    med = float(np.median(x))
    if med <= 0:
        return 1.0
    return float(np.median(np.abs(x - med)) / med)


def stats(ts: np.ndarray, sizes: np.ndarray, window: tuple[float, float] | None = None,
          min_conns: int = 4, buckets: int = 24) -> dict[str, float]:
    """Return beaconing features. With fewer than ``min_conns`` connections the
    scores are 0 (not enough evidence) and the shape features are NaN."""
    out = {k: np.nan for k in KEYS}
    out.update(beacon_score=0.0, beacon_ts_score=0.0, beacon_ds_score=0.0, coverage=0.0)
    ts = np.sort(np.asarray(ts, dtype=float))
    if len(ts) < min_conns:
        return out
    gaps = np.diff(ts)
    gaps = gaps[gaps > 0.001]  # parallel connections opened together are one check-in
    if len(gaps) < min_conns - 1:
        return out
    sizes = np.asarray(sizes, dtype=float)
    sizes = sizes[~np.isnan(sizes)]

    med = float(np.median(gaps))
    bowley = _bowley(gaps)
    madr = _mad_ratio(gaps)
    start, end = window if window else (ts[0], ts[-1])
    span = max(end - start, 1e-9)
    hit = np.unique(np.clip(((ts - start) / span * buckets).astype(int), 0, buckets - 1))
    coverage = len(hit) / buckets

    ts_score = float(np.mean([1 - abs(bowley), max(0.0, 1 - madr), coverage]))

    if len(sizes) >= min_conns:
        s_bowley, s_madr = _bowley(sizes), _mad_ratio(sizes)
        mode = float(np.median(sizes))
        small = 1 - min(1.0, mode / 65535)
        ds_score = float(np.mean([1 - abs(s_bowley), max(0.0, 1 - s_madr), small]))
    else:
        s_bowley = s_madr = np.nan
        ds_score = 0.0

    out.update(
        beacon_score=0.65 * ts_score + 0.35 * ds_score,
        beacon_ts_score=ts_score,
        beacon_ds_score=ds_score,
        iat_median_log=float(np.log10(med + 1e-3)),
        iat_cv=float(np.std(gaps) / np.mean(gaps)),
        iat_bowley=bowley,
        iat_mad_ratio=madr,
        iat_regular_frac=float(np.mean(np.abs(gaps - med) <= 0.2 * med)),
        size_bowley=s_bowley,
        size_mad_ratio=s_madr,
        coverage=coverage,
    )
    return out
