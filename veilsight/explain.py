"""Make every alert explainable.

Each alert carries
* SHAP values: how much each feature pushed this entity's score up or down,
  from the supervised model when there is one, else from the Isolation Forest;
* plain-English reasons built from the top features and the raw values,
  e.g. "checks in every 60s (88% of gaps within +/-20%)";
* the matching MITRE ATT&CK techniques.
If SHAP is not installed, robust z-scores against the baseline are used instead.
"""
from __future__ import annotations

import math
import warnings

import numpy as np
import pandas as pd

try:
    import shap  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    shap = None

ATTACK = {
    "c2_beacon": [("T1071.001", "Application Layer Protocol: Web Protocols"), ("T1573", "Encrypted Channel")],
    "exfiltration": [("T1041", "Exfiltration Over C2 Channel"), ("T1048", "Exfiltration Over Alternative Protocol")],
    "dns_tunnel": [("T1071.004", "Application Layer Protocol: DNS"), ("T1572", "Protocol Tunneling")],
    "dga": [("T1568.002", "Dynamic Resolution: Domain Generation Algorithms")],
    "anomaly": [],
}


def _techniques(r: pd.Series, kind: str) -> list[tuple[str, str]]:
    """ATT&CK techniques for an alert. A malware-family label (from the typer) is mapped through the
    behaviour it shows, so 'emotet' on a timed channel still gets the C2 techniques."""
    from .models import name_attack
    pred = r.get("predicted")
    if pred in ATTACK:
        return ATTACK[pred]
    if pred in (None, "anomaly"):
        return []
    return ATTACK.get(name_attack(r.to_dict(), kind), [])


def _fmt_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def _reason(feat: str, r: pd.Series) -> str | None:
    g = r.get
    if feat.startswith(("beacon", "iat_", "coverage")) and g("beacon_score", 0) > 0:
        med = g("iat_median")
        frac = g("iat_regular_frac")
        if med and not math.isnan(med) and med >= 1:
            every = f"{med:.0f}s" if med < 120 else f"{med / 60:.0f} min"
            return (f"Checks in every {every} on a timer "
                    f"({(frac or 0):.0%} of gaps within +/-20%, beacon score {g('beacon_score'):.2f})")
    if feat in ("persistence", "long_beacon_score", "long_iat_regular") and (
            g("persistence", 0) >= 0.5 or g("long_beacon_score", 0) >= 0.5):
        return (f"Persistent: active in {g('persistence'):.0%} of the capture's windows "
                f"(day-long beacon score {g('long_beacon_score', 0):.2f})")
    if feat.startswith("size_"):
        return f"Check-ins are near-identical in size (beacon size score {g('beacon_ds_score', 0):.2f})"
    if feat == "dst_prevalence" and g("dst_prevalence", 1) < 0.5:
        return f"Rare destination: only {g('dst_prevalence', 0):.0%} of internal hosts talk to {g('dst')}"
    if feat == "ja4_prevalence" and g("ja4") and g("ja4_prevalence", 1) < 0.5:
        return f"Rare TLS client fingerprint {g('ja4')} (used by {g('ja4_prevalence', 0):.0%} of hosts)"
    if feat in ("ja4_n_ciphers", "ja4_n_ext", "ja4_no_alpn") and g("ja4"):
        return f"Unusual TLS ClientHello shape for this network (JA4 {g('ja4')})"
    if feat in ("out_in_ratio_log", "orig_bytes_log", "max_orig_bytes_log"):
        out, inn = g("orig_bytes", 0), g("resp_bytes", 0)
        if out > 2 * inn and out >= 1024:
            return f"Uploads far more than it downloads: {_fmt_bytes(out)} out, {_fmt_bytes(inn)} in"
        return f"Unusual traffic volume for this network: {_fmt_bytes(out)} out, {_fmt_bytes(inn)} in"
    if feat == "sni_missing" and g("sni_missing"):
        return "TLS with no server name (SNI)"
    if feat == "sni_is_ip" and g("sni_is_ip"):
        return "TLS server name is a bare IP address"
    if feat == "cert_invalid" and (g("cert_invalid") or 0) > 0:
        return "Server certificate failed validation (often self-signed C2)"
    if feat in ("sub_entropy_mean", "sub_entropy_max", "sub_hex_ratio", "sub_digit_ratio") and g("sub_entropy_mean", 0) >= 3:
        return (f"Random-looking subdomains ({g('sub_entropy_mean', 0):.2f} bits/char), "
                f"e.g. {g('example_query', '')}")
    if feat in ("unique_sub_log", "unique_sub_ratio", "q_count_log") and round(10 ** g("unique_sub_log", 0) - 1) >= 10:
        n = round(10 ** g("unique_sub_log", 0) - 1)
        return f"{n} different subdomains of {g('domain')} in one window (data hidden in names)"
    if feat in ("sub_len_mean", "sub_len_max", "label_len_max") and g("label_len_max", 0) >= 30:
        return f"Very long query names (longest label {g('label_len_max', 0):.0f} chars)"
    if feat == "txt_null_frac" and g("txt_null_frac", 0) > 0:
        return f"{g('txt_null_frac'):.0%} of queries ask for TXT/NULL/CNAME records"
    if feat == "nxdomain_frac" and g("nxdomain_frac", 0) > 0:
        return f"{g('nxdomain_frac'):.0%} of lookups failed (NXDOMAIN)"
    if feat in ("sld_entropy", "sld_consonant_run", "sld_vowel_ratio", "sld_len") and g("sld_entropy", 0) >= 3.5:
        return f"The domain {g('domain')} itself looks machine-generated"
    if feat == "domain_prevalence" and g("domain_prevalence", 1) < 0.5:
        return f"Only {g('domain_prevalence', 0):.0%} of hosts look up {g('domain')}"
    if feat == "n_conns_log" and g("n_conns"):
        return f"{g('n_conns')} connections to {g('dst')} in one window"
    if feat in ("long_conn_frac", "duration_mean_log") and g("long_conn_frac", 0) > 0:
        return f"Long-lived sessions ({g('long_conn_frac'):.0%} last over 10 minutes)"
    if feat in ("orig_pkt_size", "resp_pkt_size", "spl_out_mean", "spl_in_mean", "spl_small_frac", "orig_bytes_cv"):
        if g("orig_bytes", 0) > 1e6:
            return (f"Bulk upload pattern: {g('n_conns')} connections averaging "
                    f"{_fmt_bytes(g('orig_bytes', 0) / max(g('n_conns', 1), 1))} out each")
        return (f"Small, uniform packets typical of automated check-ins "
                f"(avg {g('orig_pkt_size', 0):.0f} B out, {g('resp_pkt_size', 0):.0f} B in per packet)")
    if feat == "failed_frac" and g("failed_frac", 0) > 0:
        return f"{g('failed_frac'):.0%} of connection attempts failed"
    if feat == "tls_legacy" and g("tls_legacy", 0) > 0:
        return "Uses an outdated TLS version"
    if feat in ("q_beacon_score", "q_iat_cv") and g("q_beacon_score", 0) >= 0.5:
        return "DNS lookups repeat on a timer (polling)"
    return None


def _tree_explainer(model):
    if shap is None or model is None:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return shap.TreeExplainer(model)
    except Exception:
        return None


def _shap_values(explainer, X: pd.DataFrame) -> np.ndarray:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        vals = explainer.shap_values(X)
    vals = np.asarray(vals[1] if isinstance(vals, list) else vals)
    return vals[..., -1] if vals.ndim == 3 else vals


def _norm(v: np.ndarray) -> np.ndarray:
    pos = np.clip(v, 0, None)
    tot = pos.sum(axis=1, keepdims=True)
    return np.divide(pos, tot, out=np.zeros_like(pos), where=tot > 0)


class Explainer:
    """SHAP for both models, blended by how much each drove the risk score.

    The classifier explains *known* attack behaviour; the Isolation Forest
    explains *why the entity is unusual here*. Each row's contributions are
    normalised and weighted by P(attack) and by the anomaly tail respectively,
    so an alert raised by the anomaly path is explained by the anomaly model.
    """

    def __init__(self, det):
        self.det = det
        self._sup = _tree_explainer(det.clf)
        self._iso = _tree_explainer(det.iforest)
        names = [n for n, e in (("HistGradientBoosting", self._sup), ("IsolationForest", self._iso)) if e is not None]
        self.source = "shap:" + "+".join(names) if names else "zscore"

    def contributions(self, X: pd.DataFrame, scored: pd.DataFrame | None = None) -> np.ndarray:
        """Per-row, per-feature share of the evidence (rows sum to ~1); higher = more suspicious."""
        if self._sup is None and self._iso is None:
            med = pd.Series(self.det.medians)[self.det.features]
            iqr = pd.Series(self.det.iqr)[self.det.features]
            return _norm(np.abs(((X - med) / iqr).to_numpy()))
        n = len(X)
        w_sup = scored["p_attack"].to_numpy(float) if scored is not None and self._sup is not None else np.zeros(n)
        if scored is not None:
            s = self.det.anomaly_tail_start
            w_iso = self.det.novelty_weight * np.clip((scored["anomaly"].to_numpy(float) - s) / (1 - s), 0, 1)
        else:
            w_iso = np.ones(n)
        if self._sup is None:
            w_sup = np.zeros(n)
        if self._iso is None:
            w_iso = np.zeros(n)
        both_zero = (w_sup + w_iso) == 0
        w_iso = np.where(both_zero, 1.0 if self._iso is not None else 0.0, w_iso)
        w_sup = np.where(both_zero & (self._iso is None), 1.0, w_sup)
        out = np.zeros(X.shape)
        if self._sup is not None and w_sup.any():
            out += w_sup[:, None] * _norm(_shap_values(self._sup, X))
        if self._iso is not None and w_iso.any():
            # IsolationForest SHAP explains path length: shorter path = more anomalous
            out += w_iso[:, None] * _norm(-_shap_values(self._iso, X))
        return _norm(out)

    def explain(self, scored: pd.DataFrame, top_k: int = 5) -> list[dict]:
        if scored.empty:
            return []
        X = self.det.matrix(scored)
        contrib = self.contributions(X, scored)
        out = []
        for i, (_, r) in enumerate(scored.iterrows()):
            order = np.argsort(-contrib[i])
            top = [(self.det.features[j], float(contrib[i, j])) for j in order[:top_k] if contrib[i, j] > 0]
            reasons, seen = [], set()
            for feat, _ in top:
                text = _reason(feat, r)
                if text and text not in seen:
                    seen.add(text)
                    reasons.append(text)
            if not reasons:
                reasons = [f"{f} = {r.get(f, float('nan')):.3g} (baseline {self.det.medians.get(f, 0):.3g})"
                           for f, _ in top[:3]]
            out.append({
                "top_features": [{"feature": f, "contribution": round(c, 4),
                                  "value": None if pd.isna(r.get(f)) else round(float(r.get(f)), 4)}
                                 for f, c in top],
                "reasons": reasons,
                "attack": [{"id": t, "name": n} for t, n in _techniques(r, self.det.kind)],
                "explainer": self.source,
            })
        return out
