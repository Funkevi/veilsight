"""Write alerts as ECS-style JSON lines that Filebeat ships to Elasticsearch."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd


def _iso(ts: float) -> str:
    # Relative-time captures (ts near 0) still get a valid ISO string; the
    # report shows them as T+hh:mm.
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def build(kind: str, scored: pd.DataFrame, explanations: list[dict], only_alerts: bool = True) -> list[dict]:
    docs = []
    for (_, r), ex in zip(scored.iterrows(), explanations):
        if only_alerts and not r["alert"]:
            continue
        doc = {
            "@timestamp": _iso(r["last_ts"]),
            "event": {"kind": "alert", "module": "veilsight", "dataset": f"veilsight.{kind}",
                      "start": _iso(r["first_ts"]), "end": _iso(r["last_ts"]),
                      "risk_score": round(float(r["risk"]) * 100, 1)},
            "rule": {"name": f"veilsight {r['predicted']}", "category": kind},
            "source": {"ip": r["src"]},
            "veilsight": {
                "kind": kind,
                "risk": round(float(r["risk"]), 4),
                "anomaly_percentile": round(float(r["anomaly"]), 4),
                "p_attack": round(float(r["p_attack"]), 4),
                "predicted": r["predicted"],
                "reasons": ex["reasons"],
                "top_features": ex["top_features"],
                "explainer": ex["explainer"],
                "label": r.get("label"),
            },
            "threat": {"framework": "MITRE ATT&CK",
                       "technique": {"id": [a["id"] for a in ex["attack"]],
                                     "name": [a["name"] for a in ex["attack"]]}},
        }
        if kind == "channel":
            doc["destination"] = {"ip": r["dst"], "port": int(r["dport"])}
            doc["tls"] = {"client": {"ja4": r.get("ja4") or None, "server_name": r.get("sni") or None}}
            doc["veilsight"]["connections"] = int(r["n_conns"])
            doc["veilsight"]["beacon_score"] = round(float(r["beacon_score"]), 3)
        else:
            doc["dns"] = {"question": {"registered_domain": r["domain"], "name": r.get("example_query")}}
            doc["veilsight"]["queries"] = int(r["n_queries"])
        docs.append(doc)
    return docs


def write_jsonl(docs: list[dict], path: str | Path, append: bool = False) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a" if append else "w", encoding="utf-8") as fh:
        for d in docs:
            fh.write(json.dumps(d, default=str) + "\n")
