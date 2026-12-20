"""One-command demo on real traffic: train -> detect -> explain -> drift + retrain -> HTML report.

    python scripts/demo.py                 # bundled real samples (samples/ctu)
    python scripts/demo.py --open          # ...and open the report in a browser
    veilsight demo --open                  # same, from the CLI

Data: Zeek logs cut from public Stratosphere (CTU Prague) captures; see samples/ctu/README.md.
  train: 3 normal Windows machines + real TrickBot, Emotet and Dridex infections
  score: 2 *other* normal machines + a *different* TrickBot and a *different* Emotet infection
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import webbrowser
from pathlib import Path
from types import SimpleNamespace

from . import drift, pipeline, report, zeek
from .resources import output_dir
from .samples import ROOT as SAMPLES, TEST, TRAIN


def step(n: int, text: str) -> None:
    bold = sys.stdout is not None and hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
    print(f"\n\033[1m[{n}/6] {text}\033[0m" if bold else f"\n[{n}/6] {text}")


def main(argv: list[str] | None = None) -> Path:
    ap = argparse.ArgumentParser(description="veilsight demo on real traffic")
    ap.add_argument("--out", type=Path, default=output_dir() / "demo")
    ap.add_argument("--open", action="store_true")
    a = ap.parse_args(argv)
    return run(a.out, a.open)


def run(out_dir: Path, open_report: bool = False) -> Path:
    a = SimpleNamespace(out=Path(out_dir), open=open_report)
    a.out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()

    step(1, "Read real Zeek logs (conn, ssl with JA4, dns) and build per-channel / per-domain features")
    train = pipeline.extract_many([SAMPLES / c for c in TRAIN])
    test = pipeline.extract_many([SAMPLES / c for c in TEST])
    for name, t in (("train", train), ("test", test)):
        print(f"  {name}: " + ", ".join(f"{k} {len(v)} rows ({(v['label'] != 'benign').sum()} malicious)" for k, v in t.items()))

    step(2, "Train: Isolation Forest baseline + gradient-boosted classifier (fingerprint-swap augmentation)")
    dets = pipeline.train(train, a.out / "models")
    for k, d in dets.items():
        print(f"  {k}: {len(d.features)} features, " + ("supervised + anomaly" if d.clf else "anomaly only"))

    step(3, "Detect on machines and infections never seen in training")
    scored = pipeline.detect(test, dets, a.out / "alerts.jsonl")
    ev = pipeline.evaluate(scored)
    for k, e in ev.items():
        print(f"  {k}: {e['alerts']} alerts on {e['entities']} entities | precision {e['precision']:.3f} "
              f"recall {e['recall']:.3f} PR-AUC {e['pr_auc']} false-positive rate {e['fp_rate']:.2%}")
    ch = scored["channel"]
    for cap, g in ch[ch["label"] != "benign"].groupby("capture"):
        print(f"    {cap}: {g['alert'].mean():.0%} of {len(g)} malicious channel-hours alerted")

    step(4, "Explain the top alert from each alerting host (SHAP + plain English + MITRE ATT&CK)")
    docs = [json.loads(l) for l in (a.out / "alerts.jsonl").read_text(encoding="utf-8").splitlines()]
    # channel alerts first (the evaluated detector), highest risk first
    docs.sort(key=lambda d: (d["event"]["dataset"] != "veilsight.channel", -d["veilsight"]["risk"]))
    shown = set()
    for d in docs:
        key = d["source"]["ip"]
        if key in shown:
            continue
        shown.add(key)
        v = d["veilsight"]
        dst = f"{d['destination']['ip']}:{d['destination']['port']}" if "destination" in d else d["dns"]["question"]["registered_domain"]
        truth = v.get("label")
        print(f"  [{v['risk']:.2f}] {v['predicted']:<10} {d['source']['ip']} -> {dst}   JA4 {(d.get('tls') or {}).get('client', {}).get('ja4')}"
              + (f"   (ground truth: {truth})" if truth else ""))
        for r in v["reasons"][:3]:
            print(f"         - {r}")
        print(f"         ATT&CK {', '.join(d['threat']['technique']['id']) or '-'}")
        if len(shown) == 4:
            break

    step(5, "Concept drift: compare the new network to the training baseline, retrain without alerted traffic")
    dr = pipeline.drift_reports(test, dets, scored)
    for k, r in dr.items():
        top = ", ".join(f"{f['feature']} (PSI {f['psi']})" for f in r["top_features"][:3])
        print(f"  {k}: retrain recommended = {r['retrain_recommended']}; most shifted: {top}")
        if r["retrain_recommended"]:
            drift.retrain(dets[k], test[k], scored[k])
            print(f"  {k}: retrained -> model version {dets[k].version} (alerted rows excluded from the new baseline)")

    step(6, "Build the analyst report")
    out = report.build(scored, a.out / "alerts.jsonl", a.out / "report.html",
                       logs=zeek.load_dir(SAMPLES / "CTU-Malware-Capture-Botnet-324-1"), evaluation=ev, drift=dr,
                       title="veilsight demo: real TrickBot, Emotet and Dridex traffic", source="Stratosphere CTU captures (real)")
    print(f"  {out}\n\nDone in {time.time() - t0:.0f}s. Alerts: {a.out / 'alerts.jsonl'}")
    if a.open:
        webbrowser.open(out.as_uri())
    return out


if __name__ == "__main__":
    main()
