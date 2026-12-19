"""Draw docs/img/architecture.png (the same flow as the Mermaid diagram in the README)."""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

INK, INK2, LINE = "#191919", "#555555", "#9a9a9a"
FILL = {"sensor": "#e8f1fc", "core": "#eef8f4", "out": "#fdf0e8", "group": "#fafafa"}

fig, ax = plt.subplots(figsize=(12.4, 4.6))
ax.set_xlim(0, 124)
ax.set_ylim(11, 51)
ax.axis("off")


def box(x, y, w, h, title, body, kind):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.25,rounding_size=1.2",
                                fc=FILL[kind], ec=LINE, lw=1))
    ax.text(x + w / 2, y + h - 2.2, title, ha="center", va="top", fontsize=9.5, weight="bold", color=INK)
    ax.text(x + w / 2, y + h - 5.4, body, ha="center", va="top", fontsize=7.8, color=INK2, linespacing=1.35)
    return (x, y, w, h)


def arrow(a, b, label=None, dy=0.0):
    (x0, y0), (x1, y1) = a, b
    ax.add_patch(FancyArrowPatch((x0, y0), (x1, y1), arrowstyle="-|>", mutation_scale=11, color=INK2, lw=1.1))
    if label:
        ax.text((x0 + x1) / 2, (y0 + y1) / 2 + 1.2 + dy, label, ha="center", va="bottom", fontsize=7.3, color=INK2)


# group frames
ax.add_patch(FancyBboxPatch((0.5, 15), 24, 30, boxstyle="round,pad=0.3,rounding_size=1.5", fc=FILL["group"], ec="#d6d6d6", lw=0.8, ls="--"))
ax.text(2, 43.6, "Sensor", fontsize=8.5, color=INK2, style="italic")
ax.add_patch(FancyBboxPatch((29, 12), 61, 38, boxstyle="round,pad=0.3,rounding_size=1.5", fc=FILL["group"], ec="#d6d6d6", lw=0.8, ls="--"))
ax.text(30.5, 48.6, "veilsight (Python)", fontsize=8.5, color=INK2, style="italic")

box(2, 34, 21, 8, "Tap / SPAN or pcap", "live interface\nor offline captures", "sensor")
box(2, 17, 21, 13, "Zeek LTS", "FoxIO JA4 plugin\nflow-shape.zeek\n(packet sizes, gaps)\n-> conn, ssl, dns logs", "sensor")
box(31, 32, 28, 14.5, "Feature builder", "per channel: src -> dst:port / SNI\ntiming, beacon, packet shape,\nTLS / JA4, volume\nper domain: DNS entropy, NXDOMAIN", "core")
box(62, 32, 26, 14.5, "Detectors", "HistGradientBoosting\n(fingerprint-swap augmented)\n+ Isolation Forest\nrisk 0-1, learned threshold", "core")
box(31, 14, 28, 12.5, "Drift monitor", "PSI / KS per feature\nanomaly-tail rate\nretrain on a clean reservoir", "core")
box(62, 14, 26, 12.5, "Explainer", "blended SHAP from both models\n-> plain-English reasons\n-> MITRE ATT&CK", "core")
box(94, 36, 29, 9, "alerts.jsonl (ECS)", "Filebeat -> Elasticsearch\n-> Grafana / Kibana", "out")
box(94, 20, 29, 9, "HTML analyst report", "incidents, reasons, SHAP bars,\nconnection timeline, drift", "out")

arrow((12.5, 34), (12.5, 30.3))
arrow((23.2, 25), (30.8, 37))
arrow((59.2, 39.5), (61.8, 39.5))
arrow((75, 32), (75, 26.8))
arrow((63, 32), (59.2, 26.6))
ax.text(61.2, 29.2, "scores", fontsize=7.3, color=INK2, ha="left", va="center")
arrow((45, 26.7), (45, 31.8))
ax.text(44, 29.2, "retrain,\nalerted rows excluded", fontsize=7, color=INK2, ha="right", va="center")
arrow((88.2, 23), (93.8, 40))
arrow((88.2, 20), (93.8, 24))

out = Path(__file__).resolve().parents[1] / "docs" / "img" / "architecture.png"
fig.savefig(out, dpi=160, bbox_inches="tight", facecolor="white")
print(out)
