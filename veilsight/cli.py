"""Command line: veilsight <command> --help"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from . import pipeline
from .resources import ALLOWLIST


def _print(obj) -> None:
    print(pipeline.to_json(obj))


def cmd_extract(a):
    tables = pipeline.extract(a.logs, a.window, a.labels)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for k, t in tables.items():
        t.to_csv(out / f"{k}_features.csv", index=False)
        print(f"{k}: {len(t)} rows -> {out / f'{k}_features.csv'}")


def cmd_train(a):
    tables = pipeline.extract_many(a.logs, a.window)
    dets = pipeline.train(tables, a.models, supervised=not a.unsupervised, threshold=a.threshold)
    for k, d in dets.items():
        mode = "anomaly + supervised" if d.clf is not None else "anomaly only"
        print(f"{k}: trained on {len(tables[k])} rows ({mode}) -> {Path(a.models) / (k + '.pkl')}")


def cmd_detect(a):
    dets = pipeline.load_models(a.models)
    tables = pipeline.extract_many(a.logs, a.window)
    scored = pipeline.detect(tables, dets, a.alerts, allowlist=pipeline.load_allowlist(a.allowlist))
    for k, s in scored.items():
        sup = int(s["suppressed"].sum())
        print(f"{k}: {int(s['alert'].sum())} alerts / {len(s)} entities" + (f" ({sup} suppressed by allowlist)" if sup else ""))
    if a.alerts:
        print(f"alerts -> {a.alerts}")
    if a.scores:
        Path(a.scores).mkdir(parents=True, exist_ok=True)
        for k, s in scored.items():
            s.to_csv(Path(a.scores) / f"{k}_scored.csv", index=False)
    ev = pipeline.evaluate(scored) if a.evaluate else None
    dr = pipeline.drift_reports(tables, dets, scored) if a.drift or a.report else None
    if ev:
        _print(ev)
    if a.drift:
        _print(dr)
    if a.report:
        from . import report, zeek
        logs = zeek.load_dir(a.logs[0]) if len(a.logs) == 1 else None
        labelled = any((s["label"] != "benign").any() for s in scored.values() if "label" in s)
        out = report.build(scored, a.alerts, a.report, logs=logs,
                           evaluation=pipeline.evaluate(scored) if labelled else None,
                           drift=dr, source=", ".join(a.logs), threshold=next(iter(dets.values())).threshold)
        print(f"report -> {out}")


def cmd_drift(a):
    dets = pipeline.load_models(a.models)
    tables = pipeline.extract_many(a.logs, a.window)
    reports = pipeline.drift_reports(tables, dets)
    _print(reports)
    if a.retrain and any(r["retrain_recommended"] for r in reports.values()):
        from . import drift
        scored = {k: d.score(tables[k]) for k, d in dets.items()}
        for k, d in dets.items():
            if reports.get(k, {}).get("retrain_recommended"):
                drift.retrain(d, tables[k], scored[k]).save(Path(a.models) / f"{k}.pkl")
                print(f"{k}: retrained -> version {d.version}", file=sys.stderr)


def cmd_explain(a):
    for line in open(a.alerts, encoding="utf-8").read().splitlines()[: a.top]:
        d = json.loads(line)
        v = d["veilsight"]
        target = (f"{d['destination']['ip']}:{d['destination']['port']}" if "destination" in d
                  else d["dns"]["question"]["registered_domain"])
        print(f"[{v['risk']:.2f}] {v['predicted']:<13} {d['source']['ip']} -> {target}")
        for r in v["reasons"]:
            print(f"        - {r}")
        if d["threat"]["technique"]["id"]:
            print(f"        ATT&CK: {', '.join(d['threat']['technique']['id'])}")


def cmd_cicids(a):
    from . import cicids
    _print(cicids.run(a.csv, drop_port=not a.keep_port))


def main(argv=None):
    p = argparse.ArgumentParser(prog="veilsight", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def logs_arg(sp, many=True):
        sp.add_argument("--logs", nargs="+" if many else None, required=True, help="Zeek log directory")
        sp.add_argument("--window", type=int, default=3600, help="aggregation window in seconds")

    s = sub.add_parser("demo", help="run the end-to-end demo on the bundled real samples")
    s.add_argument("--out", help="output folder (default: out/demo)")
    s.add_argument("--open", action="store_true", help="open the HTML report when done")
    s.set_defaults(fn=lambda a: __import__("veilsight.demo", fromlist=["main"]).main(
        (["--out", a.out] if a.out else []) + (["--open"] if a.open else [])))

    s = sub.add_parser("gui", help="open the desktop app")
    s.set_defaults(fn=lambda a: __import__("veilsight.gui", fromlist=["main"]).main())

    s = sub.add_parser("extract", help="write feature tables for one log directory")
    logs_arg(s, many=False)
    s.add_argument("--labels")
    s.add_argument("--out", default="out/features")
    s.set_defaults(fn=cmd_extract)

    s = sub.add_parser("train", help="train detectors on baseline (and labelled) traffic")
    logs_arg(s)
    s.add_argument("--models", default="models")
    s.add_argument("--unsupervised", action="store_true", help="ignore labels; anomaly model only")
    s.add_argument("--threshold", type=float, default=0.5)
    s.set_defaults(fn=cmd_train)

    s = sub.add_parser("detect", help="score traffic and write explained alerts")
    logs_arg(s)
    s.add_argument("--models", default="models")
    s.add_argument("--alerts", default="out/alerts.jsonl")
    s.add_argument("--scores", help="also write every scored entity to this directory")
    s.add_argument("--evaluate", action="store_true", help="print precision/recall (needs labels.csv)")
    s.add_argument("--drift", action="store_true", help="print a drift report")
    s.add_argument("--allowlist", default=str(ALLOWLIST), help="known-good entities to suppress")
    s.add_argument("--report", help="write a self-contained HTML report to this path")
    s.set_defaults(fn=cmd_detect)

    s = sub.add_parser("drift", help="check for concept drift; optionally retrain")
    logs_arg(s)
    s.add_argument("--models", default="models")
    s.add_argument("--retrain", action="store_true")
    s.set_defaults(fn=cmd_drift)

    s = sub.add_parser("explain", help="print alerts with their reasons")
    s.add_argument("--alerts", default="out/alerts.jsonl")
    s.add_argument("--top", type=int, default=10)
    s.set_defaults(fn=cmd_explain)

    s = sub.add_parser("cicids", help="flow-level baseline on CIC-IDS CSV files")
    s.add_argument("--csv", nargs="+", required=True)
    s.add_argument("--keep-port", action="store_true", help="keep Destination Port (it leaks labels)")
    s.set_defaults(fn=cmd_cicids)

    a = p.parse_args(argv)
    pd.set_option("display.width", 160)
    a.fn(a)


if __name__ == "__main__":
    main()
