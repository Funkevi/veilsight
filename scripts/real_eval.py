"""Evaluate veilsight on real captures only (Stratosphere CTU, labelled by scripts/label_ctu.py).

Four experiments, all split by whole capture (never by row, which would leak):

  A  held-out infections   train TrickBot-261, Emotet-264, Dridex-322 + 3 normal captures;
                           test TrickBot-324, Emotet-268 + 2 other normal captures
  B  unseen family         train TrickBot + Emotet (4 captures) + 3 normal; test Dridex-322 + 2 normal
  C  unsupervised only     train on the 3 normal captures with no attack labels at all; test as A
  D  no TLS fingerprints   A, with JA4/SNI/certificate features removed (does it still work if
                           the malware copies a browser ClientHello?)

usage: python scripts/real_eval.py LOGS_ROOT OUT_DIR [--models MODEL_DIR]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from veilsight import pipeline  # noqa: E402
from veilsight.models import SPOOFABLE, Detector  # noqa: E402

N_TRAIN = ["CTU-Normal-20", "CTU-Normal-23", "CTU-Normal-26"]
N_TEST = ["CTU-Normal-24", "CTU-Normal-28"]
SPLITS = {
    "A_heldout_infections": dict(train=["CTU-Malware-Capture-Botnet-261-1", "CTU-Malware-Capture-Botnet-264-1",
                                        "CTU-Malware-Capture-Botnet-322-1", *N_TRAIN],
                                 test=["CTU-Malware-Capture-Botnet-324-1", "CTU-Malware-Capture-Botnet-268-1", *N_TEST]),
    "B_unseen_family_dridex": dict(train=["CTU-Malware-Capture-Botnet-261-1", "CTU-Malware-Capture-Botnet-324-1",
                                          "CTU-Malware-Capture-Botnet-264-1", "CTU-Malware-Capture-Botnet-268-1", *N_TRAIN],
                                   test=["CTU-Malware-Capture-Botnet-322-1", *N_TEST]),
    "C_unsupervised": dict(train=N_TRAIN, test=["CTU-Malware-Capture-Botnet-324-1", "CTU-Malware-Capture-Botnet-268-1",
                                                "CTU-Malware-Capture-Botnet-322-1", *N_TEST], supervised=False),
    "D_no_tls_fingerprint": dict(train=None, test=None, base="A_heldout_infections", drop="tls"),
}


def load(root: Path, cache: Path) -> dict[str, dict[str, pd.DataFrame]]:
    cache.mkdir(parents=True, exist_ok=True)
    out = {}
    for d in sorted(p for p in root.iterdir() if (p / "conn.log").exists()):
        files = {k: cache / f"{d.name}.{k}.pkl" for k in pipeline.KINDS}
        if all(f.exists() and f.stat().st_mtime > (d / "labels.csv").stat().st_mtime for f in files.values()):
            t = {k: pd.read_pickle(f) for k, f in files.items()}
        else:
            t = pipeline.extract(d)
            for k, f in files.items():
                t[k].to_pickle(f)
        for k in t:
            t[k] = t[k].assign(capture=d.name)
        out[d.name] = t
        print(f"{d.name}: " + ", ".join(f"{k} {len(v)} ({(~v['label'].isin(['benign', 'ambiguous'])).sum()} malicious, "
                                         f"{(v['label'] == 'ambiguous').sum()} ambiguous)" for k, v in t.items()))
    return out


def stack(data, names):
    return {k: pd.concat([data[n][k] for n in names], ignore_index=True) for k in pipeline.KINDS}


def clean(t):  # ambiguous rows are neither trained nor scored
    return {k: v[v["label"] != "ambiguous"].reset_index(drop=True) for k, v in t.items()}


def run(root: Path, out: Path, model_dir: Path | None) -> dict:
    data = load(root, out.parent / "cache")
    results, scored_keep = {}, {}
    for name, sp in SPLITS.items():
        base = SPLITS.get(sp.get("base"), sp)
        train, test = clean(stack(data, base["train"])), clean(stack(data, base["test"]))
        drop = [f for k in SPOOFABLE.values() for f in k] if sp.get("drop") == "tls" else []
        dets = {}
        for kind, df in train.items():
            det = Detector(kind, drop_features=drop)
            det.fit(df, df["label"] if sp.get("supervised", True) else None, groups=df["capture"])
            dets[kind] = det
        scored = pipeline.detect(test, dets)
        ev = pipeline.evaluate(scored)
        for kind, s in scored.items():
            mal = s[s["label"] != "benign"]
            ben_risk = s.loc[s["label"] == "benign", "risk"].to_numpy()
            cut1 = np.quantile(ben_risk, 0.99, method="higher") if len(ben_risk) else 1.0
            ev[kind]["per_capture"] = {c: {"malicious_entities": int(len(g)), "recall": round(float(g["alert"].mean()), 3),
                                           "recall_at_1pct_fpr": round(float((g["risk"] > cut1).mean()), 3),
                                           "median_risk": round(float(g["risk"].median()), 4)}
                                       for c, g in mal.groupby("capture")}
            ben = s[s["label"] == "benign"]
            ev[kind]["fp_per_capture"] = {c: int(g["alert"].sum()) for c, g in ben.groupby("capture")}
        ev["train"], ev["test"] = base["train"], base["test"]
        ev["calibration"] = {k: d.calibration for k, d in dets.items()}
        results[name] = ev
        scored_keep[name] = scored
        print(f"\n== {name} ==")
        for kind in pipeline.KINDS:
            e = ev[kind]
            print(f"  {kind:8s} P={e['precision']:.3f} R={e['recall']:.3f} F1={e['f1']:.3f} PR-AUC={e['pr_auc']} "
                  f"FP={e['false_positives']}/{e['entities'] - e['attacks']} ({e['fp_rate']:.3%}) R@FPR={e.get('recall_at_fpr')}")
        if name == "A_heldout_infections" and model_dir:
            for kind, det in dets.items():
                det.save(model_dir / f"{kind}.pkl")
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(pipeline.to_json(results), encoding="utf-8")
    for name, sc in scored_keep.items():
        for kind, s in sc.items():
            s.drop(columns=["reasons"], errors="ignore").to_csv(out / f"scored_{name}_{kind}.csv.gz", index=False)
    return results


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("logs", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--models", type=Path)
    a = ap.parse_args()
    run(a.logs, a.out, a.models)
