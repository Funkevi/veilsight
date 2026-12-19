"""End-to-end steps: logs -> features -> models -> scored, explained alerts."""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, precision_recall_fscore_support

from . import alerts, drift, features, zeek
from .explain import Explainer
from .models import Detector

KINDS = ("channel", "dns")


def extract(log_dir: str | Path, window_s: int = 3600, labels_path: str | Path | None = None) -> dict[str, pd.DataFrame]:
    log_dir = Path(log_dir)
    logs = zeek.load_dir(log_dir)
    tables = {"channel": features.build_channels(logs, window_s), "dns": features.build_dns(logs, window_s)}
    labels_path = Path(labels_path) if labels_path else log_dir / "labels.csv"
    labels = pd.read_csv(labels_path) if labels_path.exists() else None
    return {k: features.attach_labels(t, labels, k) for k, t in tables.items()}


def extract_many(dirs, window_s: int = 3600) -> dict[str, pd.DataFrame]:
    # each log directory is one capture; it is the unit for grouped calibration
    parts = [{k: v.assign(capture=Path(d).name) for k, v in extract(d, window_s).items()} for d in dirs]
    return {k: pd.concat([p[k] for p in parts], ignore_index=True) for k in KINDS}


def train(tables: dict[str, pd.DataFrame], model_dir: str | Path, supervised: bool = True,
          threshold: float = 0.5) -> dict[str, Detector]:
    dets = {}
    for kind, df in tables.items():
        if df.empty:
            continue
        det = Detector(kind, threshold=threshold)
        groups = df["capture"] if "capture" in df else None
        det.fit(df, df["label"] if supervised and "label" in df else None, groups=groups)
        det.save(Path(model_dir) / f"{kind}.pkl")
        dets[kind] = det
    return dets


def load_models(model_dir: str | Path) -> dict[str, Detector]:
    return {k: Detector.load(p) for k in KINDS if (p := Path(model_dir) / f"{k}.pkl").exists()}


def load_allowlist(path: str | Path | None) -> dict:
    """Analyst feedback: known-good destinations, domains, SNIs, JA4s or sources."""
    if not path or not Path(path).exists():
        return {}
    import yaml
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return {k: [str(x).lower() for x in (v or [])] for k, v in data.items()}


def apply_allowlist(scored: pd.DataFrame, kind: str, allow: dict) -> pd.DataFrame:
    """Suppress alerts that match the allowlist. They are still scored and kept
    (``suppressed`` column) so suppression itself can be audited."""
    scored = scored.copy()
    scored["suppressed"] = False
    if not allow or scored.empty:
        return scored

    def suffix_match(col: str, names: list[str]) -> pd.Series:
        v = scored.get(col, pd.Series("", index=scored.index)).fillna("").astype(str).str.lower()
        return v.map(lambda x: any(x == n or x.endswith("." + n) for n in names)) if names else False

    m = scored["src"].astype(str).isin(allow.get("sources", []))
    if kind == "channel":
        m |= scored["dst"].astype(str).isin(allow.get("destinations", []))
        m |= suffix_match("sni", allow.get("domains", []))
        m |= scored.get("ja4", pd.Series("", index=scored.index)).astype(str).str.lower().isin(allow.get("ja4", []))
    else:
        m |= suffix_match("domain", allow.get("domains", []))
    scored["suppressed"] = m & scored["alert"]
    scored.loc[m, "alert"] = False
    return scored


def detect(tables: dict[str, pd.DataFrame], dets: dict[str, Detector], alerts_path: str | Path | None = None,
           explain_all: bool = False, allowlist: dict | None = None) -> dict[str, pd.DataFrame]:
    scored_all, docs = {}, []
    for kind, det in dets.items():
        df = tables.get(kind, pd.DataFrame())
        scored = apply_allowlist(det.score(df), kind, allowlist or {})
        target = scored if explain_all else scored[scored["alert"]]
        ex = Explainer(det).explain(target)
        scored = scored.copy()
        scored["reasons"] = None
        scored.loc[target.index, "reasons"] = pd.Series([e["reasons"] for e in ex], index=target.index, dtype=object)
        docs += alerts.build(kind, target, ex)
        scored_all[kind] = scored
    if alerts_path:
        alerts.write_jsonl(sorted(docs, key=lambda d: -d["veilsight"]["risk"]), alerts_path)
    return scored_all


def evaluate(scored: dict[str, pd.DataFrame]) -> dict:
    """Precision / recall per entity kind and recall per attack class."""
    report = {}
    for kind, s in scored.items():
        if "label" not in s or s.empty:
            continue
        y = (s["label"] != "benign").to_numpy()
        pred = s["alert"].to_numpy()
        p, r, f, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
        per_class = {lab: {"entities": int((s["label"] == lab).sum()),
                           "recall": round(float(s.loc[s["label"] == lab, "alert"].mean()), 3)}
                     for lab in sorted(s["label"].unique()) if lab != "benign"}
        report[kind] = {
            "entities": int(len(s)), "attacks": int(y.sum()), "alerts": int(pred.sum()),
            "precision": round(float(p), 3), "recall": round(float(r), 3), "f1": round(float(f), 3),
            "pr_auc": round(float(average_precision_score(y, s["risk"])), 3) if 0 < y.sum() < len(y) else None,
            "recall_at_fpr": {f"{f:.1%}": _recall_at_fpr(s["risk"].to_numpy(), y, f) for f in (0.001, 0.01, 0.05)},
            "false_positives": int((pred & ~y).sum()),
            "fp_rate": round(float((pred & ~y).sum() / max((~y).sum(), 1)), 5),
            "per_class": per_class,
        }
    return report


def _recall_at_fpr(risk: np.ndarray, y: np.ndarray, fpr: float) -> float | None:
    """Share of attack entities scored above the benign (1 - fpr) quantile."""
    if y.sum() == 0 or (~y).sum() == 0:
        return None
    cut = np.quantile(risk[~y], 1 - fpr, method="higher")
    return round(float((risk[y] > cut).mean()), 4)


def drift_reports(tables: dict[str, pd.DataFrame], dets: dict[str, Detector],
                  scored: dict[str, pd.DataFrame] | None = None) -> dict:
    return {k: drift.report(d, tables[k], scored.get(k) if scored else None)
            for k, d in dets.items() if k in tables and not tables[k].empty}


def to_json(obj) -> str:
    def default(o):
        if isinstance(o, (np.integer,)):
            return int(o)
        if isinstance(o, (np.floating,)):
            return float(o)
        return str(o)
    return json.dumps(obj, indent=2, default=default)
