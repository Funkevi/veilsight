"""Concept drift: notice when normal traffic has changed enough to retrain.

Traffic changes all the time (a browser update changes its JA4, a new SaaS app
appears, people start working from home). Two things are watched:

* feature drift: Population Stability Index (PSI) and a KS test for every
  feature, current batch vs the training baseline;
* score drift: whether far more entities land in the anomaly tail than the
  ~1% expected from training.

Retraining uses a sliding window: the stored training sample plus the new
batch, with anything that alerted left out so an attacker cannot slowly teach
the model that their traffic is normal.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from scipy.stats import ks_2samp

PSI_MODERATE, PSI_MAJOR = 0.1, 0.25


def reference(X: pd.DataFrame, bins: int = 10, sample: int = 5000) -> dict:
    ref = {"edges": {}, "props": {}, "sample": X.sample(min(len(X), sample), random_state=0)}
    for col in X.columns:
        v = X[col].to_numpy(float)
        edges = np.unique(np.quantile(v, np.linspace(0, 1, bins + 1)))
        if len(edges) < 2:
            edges = np.array([v.min() - 0.5, v.max() + 0.5])
        edges[0], edges[-1] = -np.inf, np.inf
        ref["edges"][col] = edges
        ref["props"][col] = np.histogram(v, edges)[0] / len(v)
    return ref


def psi(expected: np.ndarray, actual: np.ndarray, eps: float = 1e-4) -> float:
    e, a = np.clip(expected, eps, None), np.clip(actual, eps, None)
    return float(np.sum((a - e) * np.log(a / e)))


def report(det, df: pd.DataFrame, scored: pd.DataFrame | None = None) -> dict:
    X = det.matrix(df)
    ref = det.reference
    rows = []
    for col in det.features:
        v = X[col].to_numpy(float)
        actual = np.histogram(v, ref["edges"][col])[0] / max(len(v), 1)
        p = psi(ref["props"][col], actual)
        ks = ks_2samp(ref["sample"][col].to_numpy(float), v) if len(v) > 1 else None
        rows.append({"feature": col, "psi": round(p, 4),
                     "ks_stat": round(float(ks.statistic), 4) if ks else None,
                     "ks_p": float(ks.pvalue) if ks else None,
                     "level": "major" if p >= PSI_MAJOR else "moderate" if p >= PSI_MODERATE else "stable"})
    feats = pd.DataFrame(rows).sort_values("psi", ascending=False)
    major_share = float((feats["level"] == "major").mean())

    if scored is None:
        scored = det.score(df)
    expected_tail = 1 - det.anomaly_tail_start
    tail_rate = float((scored["anomaly"] > det.anomaly_tail_start).mean()) if len(scored) else 0.0
    tail_ratio = tail_rate / expected_tail if expected_tail else 0.0

    reasons = []
    if major_share >= 0.2:
        reasons.append(f"{major_share:.0%} of features shifted strongly (PSI >= {PSI_MAJOR})")
    if tail_ratio >= 3:
        reasons.append(f"{tail_rate:.1%} of entities are in the anomaly tail, {tail_ratio:.1f}x the expected {expected_tail:.0%}")
    return {
        "kind": det.kind,
        "model_version": det.version,
        "n_rows": int(len(df)),
        "major_drift_share": round(major_share, 3),
        "anomaly_tail_rate": round(tail_rate, 4),
        "anomaly_tail_ratio": round(tail_ratio, 2),
        "retrain_recommended": bool(reasons),
        "reasons": reasons,
        "top_features": feats.head(10).to_dict("records"),
    }


def retrain(det, new_df: pd.DataFrame, scored: pd.DataFrame, max_rows: int = 50_000):
    """Sliding-window retrain: old sample + new batch minus alerted rows."""
    keep = new_df.loc[~scored["alert"].to_numpy()].assign(label="benign")
    old = det.reservoir if det.reservoir is not None else keep.iloc[:0]
    combined = pd.concat([old, keep], ignore_index=True)
    if len(combined) > max_rows:  # newest data wins
        combined = pd.concat([old.sample(max_rows - min(len(keep), max_rows // 2), random_state=det.version),
                              keep.tail(max_rows // 2)], ignore_index=True).tail(max_rows)
    return det.fit(combined, combined["label"])
