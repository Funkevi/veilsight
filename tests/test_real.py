"""End-to-end tests on real Zeek logs (Stratosphere CTU captures, see samples/ctu/README.md)."""
import json

import numpy as np

from veilsight import drift, pipeline, report, zeek
from veilsight.ja4 import parse

TRICKBOT_JA4 = "t10i120200_d94e65cdb899_33a13ba74d1c"


def test_real_logs_have_encrypted_metadata(real):
    ch = real["by_capture"]["CTU-Malware-Capture-Botnet-324-1"]["channel"]
    tb = ch[ch["label"] == "trickbot"]
    # TrickBot's C2 here: TLS 1.0, no SNI, a fixed ClientHello, packet sizes from flow-shape.zeek
    assert (tb["ja4"] == TRICKBOT_JA4).mean() > 0.8
    assert parse(TRICKBOT_JA4)["tls_version"] == "10" and parse(TRICKBOT_JA4)["sni"] is False
    assert tb["spl_out_mean"].notna().mean() > 0.9


def test_trickbot_channels_beacon_more_than_browsing(real):
    ch = real["by_capture"]["CTU-Malware-Capture-Botnet-324-1"]["channel"]
    nb = real["by_capture"]["CTU-Normal-24"]["channel"]
    tb = ch[(ch["label"] == "trickbot") & (ch["n_conns"] >= 4)]
    web = nb[nb["n_conns"] >= 4]
    assert tb["beacon_score"].median() > web["beacon_score"].median() + 0.1


def test_detects_unseen_infections(real, tmp_path):
    """Score machines and infections never seen in training (measured: PR-AUC 0.95, recall 0.81 at
    1% FPR, false-positive rate 0.4%; Emotet-268 fully caught, TrickBot-324 only partly, see README)."""
    dets = pipeline.train(real["train"], tmp_path / "m")
    scored = pipeline.detect(real["test"], dets, tmp_path / "alerts.jsonl")
    ev = pipeline.evaluate(scored)["channel"]
    assert ev["pr_auc"] >= 0.9
    assert ev["recall_at_fpr"]["1.0%"] >= 0.7
    assert ev["fp_rate"] <= 0.01
    ch = scored["channel"]
    per = ch[ch["label"] != "benign"].groupby("capture")["alert"].mean()
    assert per["CTU-Malware-Capture-Botnet-268-1"] >= 0.95
    assert per["CTU-Malware-Capture-Botnet-324-1"] >= 0.2


def test_unsupervised_ranks_c2_above_browsing(real, tmp_path):
    t = {k: v[v["label"] == "benign"] for k, v in real["train"].items()}
    dets = pipeline.train(t, tmp_path / "u", supervised=False)
    s = pipeline.detect(real["test"], dets)["channel"]
    y = (s["label"] != "benign").to_numpy()
    assert s.loc[y, "anomaly"].median() > s.loc[~y, "anomaly"].median()


def test_alerts_are_explained(real, tmp_path):
    dets = pipeline.train(real["train"], tmp_path / "m2")
    pipeline.detect(real["test"], dets, tmp_path / "a.jsonl")
    docs = [json.loads(l) for l in (tmp_path / "a.jsonl").read_text().splitlines()]
    if docs:
        d = docs[0]
        assert d["veilsight"]["reasons"] and d["veilsight"]["top_features"]
        assert d["event"]["kind"] == "alert" and d["veilsight"]["explainer"].startswith(("shap", "zscore"))


def test_allowlist_suppresses_but_keeps_scores(real, tmp_path):
    dets = pipeline.train(real["train"], tmp_path / "m3")
    base = pipeline.detect(real["test"], dets)["channel"]
    top = base.sort_values("risk", ascending=False).iloc[0]
    s = pipeline.detect(real["test"], dets, allowlist={"destinations": [str(top["dst"])]})["channel"]
    rows = s[s["dst"] == top["dst"]]
    assert not rows["alert"].any()
    assert np.isclose(rows["risk"].max(), base.loc[base["dst"] == top["dst"], "risk"].max())


def test_drift_between_different_networks(real, tmp_path):
    det = pipeline.train(real["train"], tmp_path / "m4")["channel"]
    same = drift.report(det, real["train"]["channel"])
    other = drift.report(det, real["test"]["channel"])
    assert other["major_drift_share"] >= same["major_drift_share"]


def test_retrain_excludes_alerts(real, tmp_path):
    det = pipeline.train(real["train"], tmp_path / "m5")["channel"]
    scored = det.score(real["test"]["channel"])
    old_n = len(det.reservoir)
    drift.retrain(det, real["test"]["channel"], scored)
    assert det.version == 2
    # the new baseline grew only by the rows that did not alert
    assert len(det.reservoir) == min(old_n + int((~scored["alert"]).sum()), 50_000)


def test_html_report(real, tmp_path):
    from pathlib import Path
    dets = pipeline.train(real["train"], tmp_path / "m6")
    scored = pipeline.detect(real["test"], dets, tmp_path / "a.jsonl")
    logs = zeek.load_dir(Path(__file__).resolve().parents[1] / "samples/ctu/CTU-Malware-Capture-Botnet-324-1")
    out = report.build(scored, tmp_path / "a.jsonl", tmp_path / "r.html", logs=logs,
                       evaluation=pipeline.evaluate(scored), drift=pipeline.drift_reports(real["test"], dets, scored))
    html = out.read_text(encoding="utf-8")
    assert "Incidents" in html and "Concept drift" in html and "<svg" in html
