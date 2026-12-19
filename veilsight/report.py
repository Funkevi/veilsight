"""Self-contained HTML report for analysts: alerts, why each fired, drift and accuracy.

One file, no external assets, works offline and in light or dark mode. Charts
are inline SVG with native hover tooltips.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

CSS = """
.vs{color-scheme:light;--page:#f9f9f9;--surface:#fff;--ink:#191919;--ink2:#666;--grid:#e7e7e7;--axis:#c2c2c2;
--border:rgba(11,11,11,.10);--s1:#257de0;--s2:#f47230;--s3:#00b894;--good:#0aac23;--warn:#fbb315;--serious:#f18a59;--crit:#dc3c3d;
font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--page);color:var(--ink);margin:0}
@media (prefers-color-scheme:dark){.vs{color-scheme:dark;--page:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;
--grid:#303030;--axis:#474747;--border:rgba(255,255,255,.10);--s1:#338ced;--s2:#e76624;--s3:#00a888}}
.vs *{box-sizing:border-box}.wrap{max-width:1180px;margin:0 auto;padding:28px 24px 60px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:32px 0 12px}.sub{color:var(--ink2);font-size:13px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:20px}
.tile{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.tile .v{font-size:28px;font-weight:650;font-variant-numeric:tabular-nums}.tile .l{color:var(--ink2);font-size:12px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:16px;margin-top:12px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}@media(max-width:860px){.grid2{grid-template-columns:1fr}}
table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;color:var(--ink2);font-weight:500;padding:8px;border-bottom:1px solid var(--axis)}
td{padding:8px;border-bottom:1px solid var(--grid);vertical-align:top}tr.al{cursor:pointer}tr.al:hover td{background:color-mix(in srgb,var(--s1) 6%,transparent)}
.risk{display:inline-flex;align-items:center;gap:6px;font-variant-numeric:tabular-nums;font-weight:600}
.dot{width:10px;height:10px;border-radius:50%;display:inline-block}
.tag{display:inline-block;border:1px solid var(--border);border-radius:999px;padding:1px 8px;font-size:12px;margin:0 4px 4px 0;color:var(--ink2)}
ul.r{margin:0;padding-left:16px}ul.r li{margin:1px 0}.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.detail td{background:color-mix(in srgb,var(--s1) 3%,transparent)}.detail .grid2{align-items:start}
.lab{font-size:11px;fill:var(--ink2)}.lab2{font-size:11px;fill:var(--ink)}svg{display:block;max-width:100%}
.legend{display:flex;gap:14px;font-size:12px;color:var(--ink2);margin:0 0 6px}.legend span{display:inline-flex;align-items:center;gap:5px}
.note{color:var(--ink2);font-size:12px;margin-top:8px}
"""

JS = """
document.querySelectorAll('tr.al').forEach(r=>r.addEventListener('click',()=>{
 const d=document.getElementById(r.dataset.d); d.hidden=!d.hidden; r.setAttribute('aria-expanded',!d.hidden)}));
"""

STATUS = [(0.85, "var(--crit)", "critical"), (0.65, "var(--serious)", "high"), (0.0, "var(--warn)", "medium")]


def _e(x) -> str:
    return html.escape(str(x))


def _iso(ts: float) -> str:
    if ts < 1e9:  # captures with relative (anonymised) timestamps start near 0
        h, rem = divmod(int(ts), 3600)
        return f"T+{h:02d}:{rem // 60:02d}"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _risk(r: float) -> str:
    for cut, color, name in STATUS:
        if r >= cut:
            return f'<span class="risk"><span class="dot" style="background:{color}" aria-hidden="true"></span>{r:.2f} <span class="sub">{name}</span></span>'
    return f"{r:.2f}"


def shap_bars(top: list[dict], width: int = 460) -> str:
    """Horizontal bars of the features that pushed the score up."""
    if not top:
        return ""
    row, lab_w = 24, 170
    vmax = max(t["contribution"] for t in top) or 1
    h = row * len(top) + 8
    parts = [f'<svg viewBox="0 0 {width} {h}" role="img" aria-label="Feature contributions">']
    for i, t in enumerate(top):
        y = 4 + i * row
        w = max(2, (width - lab_w - 70) * t["contribution"] / vmax)
        val = "" if t["value"] is None else f' = {t["value"]:.3g}'
        parts.append(f'<text class="lab2" x="0" y="{y + 15}">{_e(t["feature"])}</text>'
                     f'<rect x="{lab_w}" y="{y + 4}" width="{w:.1f}" height="14" rx="4" fill="var(--s1)">'
                     f'<title>{_e(t["feature"])}{_e(val)}: +{t["contribution"]:.3f}</title></rect>'
                     f'<text class="lab" x="{lab_w + w + 6:.1f}" y="{y + 15}">+{t["contribution"]:.2f}</text>')
    parts.append("</svg>")
    return "".join(parts)


def timeline(ts: np.ndarray, start: float, end: float, width: int = 460) -> str:
    """Strip plot of every connection in the alert window: beacons look like a comb."""
    if len(ts) == 0:
        return ""
    span = max(end - start, 1)
    h = 64
    ticks = "".join(
        f'<line x1="{8 + (t - start) / span * (width - 16):.1f}" x2="{8 + (t - start) / span * (width - 16):.1f}" '
        f'y1="14" y2="40" stroke="var(--s2)" stroke-width="2" stroke-linecap="round"><title>{_iso(t)}</title></line>'
        for t in ts)
    gaps = np.diff(np.sort(ts))
    txt = f"{len(ts)} connections, median gap {np.median(gaps):.0f}s" if len(gaps) else f"{len(ts)} connection"
    return (f'<svg viewBox="0 0 {width} {h}" role="img" aria-label="Connection timeline">'
            f'<line x1="8" x2="{width - 8}" y1="40" y2="40" stroke="var(--axis)"/>{ticks}'
            f'<text class="lab" x="8" y="58">{_e(_iso(start))}</text>'
            f'<text class="lab" x="{width - 8}" y="58" text-anchor="end">{_e(txt)}</text></svg>')


def bar_chart(items: list[tuple[str, float]], color: str = "var(--s1)", width: int = 520, fmt: str = "{:.0f}",
              ref: float | None = None, ref_label: str = "") -> str:
    if not items:
        return '<p class="sub">Nothing to show.</p>'
    row, lab_w = 26, 190
    vmax = max(max(v for _, v in items), ref or 0) or 1
    h = row * len(items) + 24
    plot_w = width - lab_w - 60
    parts = [f'<svg viewBox="0 0 {width} {h}" role="img">']
    if ref is not None:
        x = lab_w + plot_w * ref / vmax
        parts.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="0" y2="{h - 18}" stroke="var(--ink2)" stroke-dasharray="3 3"/>'
                     f'<text class="lab" x="{x:.1f}" y="{h - 4}" text-anchor="middle">{_e(ref_label)}</text>')
    for i, (k, v) in enumerate(items):
        y = i * row
        w = max(2, plot_w * v / vmax)
        parts.append(f'<text class="lab2" x="0" y="{y + 17}">{_e(k)}</text>'
                     f'<rect x="{lab_w}" y="{y + 5}" width="{w:.1f}" height="16" rx="4" fill="{color}"><title>{_e(k)}: {fmt.format(v)}</title></rect>'
                     f'<text class="lab" x="{lab_w + w + 6:.1f}" y="{y + 17}">{fmt.format(v)}</text>')
    parts.append("</svg>")
    return "".join(parts)


def risk_histogram(scored: pd.DataFrame, threshold: float, width: int = 520) -> str:
    """Risk distribution, benign vs labelled attack (log-scaled counts)."""
    bins = np.linspace(0, 1, 21)
    has_lab = "label" in scored and (scored["label"] != "benign").any()
    groups = [("benign", scored if not has_lab else scored[scored["label"] == "benign"], "var(--s1)")]
    if has_lab:
        groups.append(("attack (ground truth)", scored[scored["label"] != "benign"], "var(--s2)"))
    h, pad_l, pad_b = 170, 34, 26
    plot_w, plot_h = width - pad_l - 8, h - pad_b - 8
    counts = [np.histogram(g["risk"], bins)[0] for _, g, _ in groups]
    cmax = np.log10(max(c.max() for c in counts) + 1) or 1
    bw = plot_w / 20
    parts = [f'<div class="legend">' + "".join(f'<span><span class="dot" style="background:{c}"></span>{_e(n)}</span>' for n, _, c in groups)
             + '</div>', f'<svg viewBox="0 0 {width} {h}" role="img" aria-label="Risk distribution">']
    for yv in (1, 10, 100, 1000, 10000):
        if np.log10(yv + 1) <= cmax * 1.05:
            y = 8 + plot_h - plot_h * np.log10(yv + 1) / cmax
            parts.append(f'<line x1="{pad_l}" x2="{width - 8}" y1="{y:.1f}" y2="{y:.1f}" stroke="var(--grid)"/>'
                         f'<text class="lab" x="{pad_l - 4}" y="{y + 4:.1f}" text-anchor="end">{yv}</text>')
    for gi, ((name, _, color), c) in enumerate(zip(groups, counts)):
        sub = bw / len(groups)
        for i, n in enumerate(c):
            if n == 0:
                continue
            bh = plot_h * np.log10(n + 1) / cmax
            x = pad_l + i * bw + gi * sub + 1
            parts.append(f'<rect x="{x:.1f}" y="{8 + plot_h - bh:.1f}" width="{sub - 2:.1f}" height="{bh:.1f}" rx="2" fill="{color}">'
                         f'<title>{_e(name)}, risk {bins[i]:.2f}-{bins[i + 1]:.2f}: {n}</title></rect>')
    xt = pad_l + plot_w * threshold
    parts.append(f'<line x1="{pad_l}" x2="{width - 8}" y1="{8 + plot_h}" y2="{8 + plot_h}" stroke="var(--axis)"/>'
                 f'<line x1="{xt:.1f}" x2="{xt:.1f}" y1="8" y2="{8 + plot_h}" stroke="var(--ink)" stroke-dasharray="4 3"/>'
                 f'<text class="lab" x="{xt + 4:.1f}" y="18">alert threshold {threshold}</text>')
    for v in (0, 0.25, 0.5, 0.75, 1):
        parts.append(f'<text class="lab" x="{pad_l + plot_w * v:.1f}" y="{h - 6}" text-anchor="middle">{v}</text>')
    parts.append("</svg>")
    return "".join(parts)


def build(scored: dict[str, pd.DataFrame], alerts_path: str | Path, out: str | Path, *, logs: dict | None = None,
          evaluation: dict | None = None, drift: dict | None = None, title: str = "veilsight report",
          source: str = "", threshold: float = 0.5, max_alerts: int = 200) -> Path:
    docs = [json.loads(l) for l in Path(alerts_path).read_text(encoding="utf-8").splitlines() if l.strip()] \
        if Path(alerts_path).exists() else []
    conn = logs["conn"] if logs else None

    # Group alerts into incidents: one row per source and destination (DGA:
    # one row per source), showing its highest-risk window.
    groups: dict[tuple, list[dict]] = {}
    for d in docs:
        v = d["veilsight"]
        if "destination" in d:
            key = (d["source"]["ip"], d["destination"]["ip"], d["destination"]["port"])
        elif v["predicted"] == "dga":
            key = (d["source"]["ip"], "dga")
        else:
            key = (d["source"]["ip"], d["dns"]["question"]["registered_domain"])
        groups.setdefault(key, []).append(d)
    incidents = sorted(groups.values(), key=lambda g: (-max(x["veilsight"]["risk"] for x in g), -len(g)))
    n_ent = sum(len(s) for s in scored.values())
    n_alert = len(docs)
    n_high = sum(1 for g in incidents if max(x["veilsight"]["risk"] for x in g) >= 0.85)
    all_ts = [s[c] for s in scored.values() for c in ("first_ts", "last_ts") if c in s and len(s)]
    span = (f"{_iso(min(x.min() for x in all_ts))} to {_iso(max(x.max() for x in all_ts))}" if all_ts else "")

    tiles = [(f"{n_ent:,}", "entities scored"), (f"{n_alert:,}", "alert windows"),
             (f"{len(incidents):,}", "incidents"), (f"{n_high:,}", "critical incidents")]
    if evaluation:
        for k, e in evaluation.items():
            tiles.append((f"{e['precision']:.2f} / {e['recall']:.2f}", f"{k}: precision / recall"))

    # alerts table
    rows = []
    for i, grp in enumerate(incidents[:max_alerts]):
        d = max(grp, key=lambda x: x["veilsight"]["risk"])
        v = d["veilsight"]
        if "destination" in d:
            dest = f'{d["destination"]["ip"]}:{d["destination"]["port"]}'
            sni = (d.get("tls") or {}).get("client", {}).get("server_name") or ""
            dest_html = f'<span class="mono">{_e(dest)}</span>' + (f'<div class="sub">{_e(sni)}</div>' if sni else "")
        elif v["predicted"] == "dga" and len(grp) > 1:
            dest_html = (f'<span class="mono">{len(grp)} domains</span><div class="sub">e.g. '
                         f'{_e(d["dns"]["question"]["registered_domain"])}</div>')
        else:
            dest_html = f'<span class="mono">{_e(d["dns"]["question"]["registered_domain"])}</span>'
        seen = (f'<div class="sub">{len(grp)} alert windows</div>' if len(grp) > 1 and "destination" in d
                else "")
        tech = "".join(f'<span class="tag">{_e(t)}</span>' for t in d["threat"]["technique"]["id"])
        truth = v.get("label")
        truth_html = f'<div class="sub">truth: {_e(truth)}</div>' if truth else ""
        reasons = "".join(f"<li>{_e(r)}</li>" for r in v["reasons"])
        rows.append(f'<tr class="al" data-d="d{i}" aria-expanded="false" tabindex="0"><td>{_risk(v["risk"])}</td>'
                    f'<td><b>{_e(v["predicted"])}</b>{seen}{truth_html}</td><td class="mono">{_e(d["source"]["ip"])}</td>'
                    f'<td>{dest_html}</td><td><ul class="r">{reasons}</ul>{tech}</td></tr>')
        tl = ""
        if conn is not None and "destination" in d:
            t0 = datetime.fromisoformat(d["event"]["start"].replace("Z", "+00:00")).timestamp()
            t1 = datetime.fromisoformat(d["event"]["end"].replace("Z", "+00:00")).timestamp()
            m = ((conn["src"] == d["source"]["ip"]) & (conn["dst"] == d["destination"]["ip"])
                 & (conn["ts"] >= t0 - 1) & (conn["ts"] <= t1 + 1))
            w0 = t0 - t0 % 3600
            tl = ("<div class='sub'>Connections in the window (a comb = a timer)</div>"
                  + timeline(conn.loc[m, "ts"].to_numpy(), w0, w0 + 3600))
        ja4 = (d.get("tls") or {}).get("client", {}).get("ja4")
        extra = (f'<div class="sub" style="margin-top:8px">JA4 <span class="mono">{_e(ja4)}</span></div>' if ja4 else "")
        rows.append(f'<tr class="detail" id="d{i}" hidden><td colspan="5"><div class="grid2"><div>'
                    f'<div class="sub">Why: feature contributions ({_e(v["explainer"])})</div>{shap_bars(v["top_features"])}</div>'
                    f'<div>{tl}{extra}<div class="sub" style="margin-top:8px">anomaly percentile {v["anomaly_percentile"]:.4f} · '
                    f'P(attack) {v["p_attack"]:.3f}</div></div></div></td></tr>')

    by_type: dict[str, int] = {}
    for g in incidents:
        t = max(g, key=lambda x: x["veilsight"]["risk"])["veilsight"]["predicted"]
        by_type[t] = by_type.get(t, 0) + 1

    sections = [f'<h2>Incidents</h2><div class="card"><p class="sub" style="margin-top:0">One row per source and '
                f'destination, showing its highest-risk window. Click a row for the feature contributions and, '
                f'for channels, the connection timeline.</p><table><thead><tr><th>Risk</th><th>Type</th>'
                f'<th>Source</th><th>Destination</th><th>Why it fired</th></tr></thead><tbody>{"".join(rows) or "<tr><td colspan=5>No alerts.</td></tr>"}'
                f'</tbody></table></div>']

    charts = [f'<div class="card"><b>Incidents by type</b>{bar_chart(sorted(by_type.items(), key=lambda kv: -kv[1]))}</div>']
    for kind, s in scored.items():
        if len(s):
            charts.append(f'<div class="card"><b>Risk distribution: {_e(kind)}</b>{risk_histogram(s, threshold)}</div>')
    sections.insert(0, '<h2>Overview</h2><div class="grid2">' + "".join(charts) + "</div>")

    if drift:
        cards = []
        for kind, rep in drift.items():
            items = [(f["feature"], f["psi"]) for f in rep["top_features"][:8]]
            verdict = ("<b style='color:var(--crit)'>Retrain recommended</b>: " + _e("; ".join(rep["reasons"]))
                       if rep["retrain_recommended"] else "Stable: no retrain needed")
            cards.append(f'<div class="card"><b>Drift: {_e(kind)}</b> <span class="sub">(PSI vs training baseline; '
                         f'0.25 = major)</span>{bar_chart(items, "var(--s3)", fmt="{:.2f}", ref=0.25, ref_label="major drift")}'
                         f'<p class="note">{verdict}. Anomaly-tail rate {rep["anomaly_tail_rate"]:.2%} '
                         f'({rep["anomaly_tail_ratio"]}× expected).</p></div>')
        sections.append('<h2>Concept drift</h2><div class="grid2">' + "".join(cards) + "</div>")

    if evaluation:
        trs = []
        for kind, e in evaluation.items():
            for cls, c in e["per_class"].items():
                trs.append(f"<tr><td>{_e(kind)}</td><td>{_e(cls)}</td><td>{c['entities']}</td><td>{c['recall']:.3f}</td></tr>")
        summ = "".join(f"<tr><td>{_e(k)}</td><td>{e['entities']:,}</td><td>{e['attacks']}</td><td>{e['alerts']}</td>"
                       f"<td>{e['precision']:.3f}</td><td>{e['recall']:.3f}</td><td>{e['f1']:.3f}</td>"
                       f"<td>{e['pr_auc'] if e['pr_auc'] is not None else '-'}</td><td>{e['fp_rate']:.3%}</td></tr>"
                       for k, e in evaluation.items())
        sections.append('<h2>Accuracy against ground truth</h2><div class="card"><table><thead><tr><th>Kind</th><th>Entities</th>'
                        '<th>Attacks</th><th>Alerts</th><th>Precision</th><th>Recall</th><th>F1</th><th>PR-AUC</th><th>FP rate</th>'
                        f'</tr></thead><tbody>{summ}</tbody></table><table style="margin-top:14px"><thead><tr><th>Kind</th><th>Class</th>'
                        f'<th>Entities</th><th>Recall</th></tr></thead><tbody>{"".join(trs)}</tbody></table></div>')

    page = (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{_e(title)}</title><style>{CSS}</style></head><body class="vs"><main class="wrap">'
            f'<h1>{_e(title)}</h1><div class="sub">{_e(source)} · {_e(span)} · generated {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}</div>'
            f'<div class="tiles">' + "".join(f'<div class="tile"><div class="v">{v}</div><div class="l">{_e(l)}</div></div>' for v, l in tiles)
            + "</div>" + "".join(sections) + f'<p class="note">Detection uses only metadata visible in encrypted traffic: sizes, timing, '
            f'TLS ClientHello (JA4, SNI) and DNS names. No payload was decrypted.</p></main><script>{JS}</script></body></html>')
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    return out
