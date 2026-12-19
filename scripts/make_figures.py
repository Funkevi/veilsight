"""Figures for the README, from the real-data evaluation (scripts/real_eval.py) only.

usage: python scripts/make_figures.py RESULTS_DIR LOGS_ROOT docs/img
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.metrics import precision_recall_curve, roc_curve  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from veilsight import zeek  # noqa: E402

INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
S1, S2, S3 = "#257de0", "#f47230", "#00b894"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": AXIS, "axes.labelcolor": INK2,
                     "xtick.color": INK2, "ytick.color": INK2, "axes.grid": True, "grid.color": GRID,
                     "grid.linewidth": 0.6, "axes.spines.top": False, "axes.spines.right": False,
                     "figure.dpi": 150, "savefig.bbox": "tight", "legend.frameon": False})

NAMES = {"A_heldout_infections": "A  held-out infections", "B_unseen_family_dridex": "B  unseen family (Dridex)",
         "C_unsupervised": "C  unsupervised only", "D_no_tls_fingerprint": "D  no TLS fingerprint features"}


def score(s: pd.DataFrame) -> np.ndarray:
    # risk, with the anomaly percentile breaking ties among risk-0 rows
    return s["risk"].to_numpy() + 1e-6 * s["anomaly"].to_numpy()


def roc_figure(res: Path, out: Path) -> dict:
    fig, ax = plt.subplots(figsize=(6.2, 4.2))
    aucs = {}
    for (key, label), color, ls in zip(NAMES.items(), [S1, S2, INK2, S3], ["-", "-", ":", "--"]):
        s = pd.read_csv(res / f"scored_{key}_channel.csv.gz")
        y = (s["label"] != "benign").to_numpy()
        fpr, tpr, _ = roc_curve(y, score(s))
        ax.plot(np.clip(fpr, 1e-4, 1), tpr, color=color, lw=2, ls=ls, label=label)
        p, r, _ = precision_recall_curve(y, score(s))
        aucs[key] = float(np.trapezoid(p[::-1], r[::-1]))
    ax.set_xscale("log")
    ax.set_xlim(1e-4, 1)
    ax.set_ylim(0, 1.02)
    ax.axvline(0.01, color=INK2, lw=0.8, ls=(0, (3, 3)))
    ax.text(0.0105, 0.6, "1% FPR", color=INK2, fontsize=8)
    ax.set_xlabel("False-positive rate on benign channels (log scale)")
    ax.set_ylabel("Share of malicious channels detected")
    ax.set_title("Detection vs false alarms on real captures (test captures never seen in training)",
                 fontsize=10, color=INK, loc="left")
    ax.legend(loc="center right", fontsize=8.5, bbox_to_anchor=(1.0, 0.42))
    fig.savefig(out / "roc_real.png")
    plt.close(fig)
    return aucs


def per_capture_figure(results: dict, out: Path) -> None:
    rows = []
    for key in ("A_heldout_infections", "B_unseen_family_dridex", "D_no_tls_fingerprint"):
        for cap, v in results[key]["channel"]["per_capture"].items():
            fam = {"261-1": "TrickBot", "324-1": "TrickBot", "264-1": "Emotet", "268-1": "Emotet", "322-1": "Dridex"}
            short = cap.replace("CTU-Malware-Capture-Botnet-", "")
            rows.append((f"{NAMES[key].split('  ')[0]}: {fam[short]} {short}", v["recall_at_1pct_fpr"], v["recall"]))
    fig, ax = plt.subplots(figsize=(6.2, 2.6))
    y = np.arange(len(rows))
    ax.barh(y + 0.2, [r[1] for r in rows], 0.36, color=S1, label="at 1% FPR")
    ax.barh(y - 0.2, [r[2] for r in rows], 0.36, color=S2, label="at learned default threshold")
    for i, r in enumerate(rows):
        ax.text(r[1] + 0.01, i + 0.2, f"{r[1]:.0%}", va="center", fontsize=8, color=INK)
        ax.text(r[2] + 0.01, i - 0.2, f"{r[2]:.0%}", va="center", fontsize=8, color=INK)
    ax.set_yticks(y, [r[0] for r in rows], fontsize=8.5)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.12)
    ax.set_xlabel("Recall on the held-out infection")
    ax.grid(axis="y", visible=False)
    ax.legend(loc="upper center", fontsize=8, ncol=2, bbox_to_anchor=(0.5, -0.28))
    fig.savefig(out / "per_capture_recall.png")
    plt.close(fig)


def beacon_figure(logs: Path, out: Path) -> None:
    """One hour of connections: TrickBot C2 vs a normal browsing destination (real logs)."""
    mal = zeek.read_log(logs / "CTU-Malware-Capture-Botnet-324-1" / "conn.log")
    mal = mal[(mal["src"] == "192.168.1.123") & (mal["dport"] == 443)]
    top = mal.groupby("dst").size().idxmax()
    m = mal[mal["dst"] == top]
    t0 = m["ts"].min()
    m = m[(m["ts"] >= t0) & (m["ts"] < t0 + 6 * 3600)]
    nor = zeek.read_log(logs / "CTU-Normal-24" / "conn.log")
    nor = nor[nor["dport"] == 443]
    cand = nor.groupby("dst").agg(n=("ts", "size"), span=("ts", lambda x: x.max() - x.min()))
    ndst = cand[(cand["n"] >= len(m) * 0.5)].sort_values("span", ascending=False).index[0]
    n = nor[nor["dst"] == ndst]
    n0 = n["ts"].min()
    n = n[(n["ts"] >= n0) & (n["ts"] < n0 + 6 * 3600)]
    fig, axes = plt.subplots(2, 1, figsize=(6.2, 2.4), sharex=True)
    for ax, d, base, color, title in ((axes[0], m, t0, S2, f"TrickBot C2 {top}:443 (CTU-324-1)"),
                                      (axes[1], n, n0, S1, f"Normal browsing destination {ndst}:443 (CTU-Normal-24)")):
        ax.vlines((d["ts"] - base) / 60, 0, 1, color=color, lw=1.2)
        ax.set_yticks([])
        ax.grid(False)
        ax.spines["left"].set_visible(False)
        ax.set_title(f"{title}: {len(d)} connections", fontsize=8.5, color=INK, loc="left")
    axes[1].set_xlabel("Minutes from first connection (first 6 hours)")
    fig.tight_layout()
    fig.savefig(out / "beacon_real.png")
    plt.close(fig)


def importance_figure(res: Path, model_dir: Path, out: Path) -> None:
    from veilsight.explain import Explainer
    from veilsight.models import Detector
    det = Detector.load(model_dir / "channel.pkl")
    s = pd.read_csv(res / "scored_A_heldout_infections_channel.csv.gz")
    mal = s[s["label"] != "benign"].sample(min(1500, (s["label"] != "benign").sum()), random_state=0)
    c = Explainer(det).contributions(det.matrix(mal), mal)
    imp = pd.Series(c.mean(axis=0), index=det.features).sort_values(ascending=False).head(12)[::-1]
    fig, ax = plt.subplots(figsize=(6.2, 3.4))
    ax.barh(imp.index, imp.values, color=S1, height=0.6)
    for i, v in enumerate(imp.values):
        ax.text(v + imp.max() * 0.01, i, f"{v:.1%}", va="center", fontsize=8, color=INK)
    ax.set_xlabel("Average share of the evidence (SHAP) on held-out malicious channels")
    ax.grid(axis="y", visible=False)
    ax.set_title("What the detector relies on (experiment A, real data)", fontsize=10, color=INK, loc="left")
    fig.savefig(out / "shap_importance_real.png")
    plt.close(fig)


def main(res: Path, logs: Path, out: Path, model_dir: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    results = json.loads((res / "results.json").read_text())
    aucs = roc_figure(res, out)
    per_capture_figure(results, out)
    beacon_figure(logs, out)
    importance_figure(res, model_dir, out)
    print("PR-AUC with tie-break:", {k: round(v, 3) for k, v in aucs.items()})


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]))
