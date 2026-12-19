"""Evaluate on the CIC-IDS2017 / CSE-CIC-IDS2018 datasets.

Two routes, and the second is the one that tests this system:

1. Flow CSVs (CICFlowMeter output). The columns are per-flow sizes and timings,
   which stay visible under encryption, so a flow-level classifier is trained on
   them as a baseline. These CSVs have no JA4, SNI or DNS names, and the
   per-flow rows do not show beaconing across connections, so this route only
   covers part of what veilsight does.
2. The original PCAPs. Run Zeek over them (``scripts/pcap_to_zeek.sh``), then
   use the normal ``veilsight extract/train/detect`` pipeline with
   ``scripts/cicids_labels.py`` producing labels.csv from the published
   attacker/victim IPs and time windows.

Known problems with the published CSVs (mislabelled and duplicated flows) are
documented by Engelen et al., 2021; prefer their corrected version when you can.
Splits here are by time, never random rows, because random splits leak
near-identical neighbouring flows between train and test.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import classification_report

FLOW_FEATURES = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Fwd Packet Length Mean",
    "Fwd Packet Length Std", "Bwd Packet Length Mean", "Bwd Packet Length Std", "Flow Bytes/s",
    "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Fwd IAT Mean", "Bwd IAT Mean",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std",
    "Down/Up Ratio", "Average Packet Size", "Init_Win_bytes_forward", "Init_Win_bytes_backward",
    "Active Mean", "Idle Mean",
]

# 2018 CSVs renamed many columns; map them onto the 2017 names.
ALIASES = {
    "Dst Port": "Destination Port", "Tot Fwd Pkts": "Total Fwd Packets", "Tot Bwd Pkts": "Total Backward Packets",
    "TotLen Fwd Pkts": "Total Length of Fwd Packets", "TotLen Bwd Pkts": "Total Length of Bwd Packets",
    "Fwd Pkt Len Mean": "Fwd Packet Length Mean", "Fwd Pkt Len Std": "Fwd Packet Length Std",
    "Bwd Pkt Len Mean": "Bwd Packet Length Mean", "Bwd Pkt Len Std": "Bwd Packet Length Std",
    "Flow Byts/s": "Flow Bytes/s", "Flow Pkts/s": "Flow Packets/s", "Pkt Len Min": "Min Packet Length",
    "Pkt Len Max": "Max Packet Length", "Pkt Len Mean": "Packet Length Mean", "Pkt Len Std": "Packet Length Std",
    "Pkt Size Avg": "Average Packet Size", "Init Fwd Win Byts": "Init_Win_bytes_forward",
    "Init Bwd Win Byts": "Init_Win_bytes_backward",
}

# Classes relevant to this project; everything else is kept but reported separately.
FOCUS = {"Bot": "c2_beacon", "Infiltration": "exfiltration", "Infilteration": "exfiltration"}


def load(paths: list[str | Path]) -> pd.DataFrame:
    frames = []
    for p in paths:
        df = pd.read_csv(p, low_memory=False, encoding="latin-1")
        df.columns = [ALIASES.get(c.strip(), c.strip()) for c in df.columns]
        df["source_file"] = Path(p).name
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)
    df = df[df["Label"].astype(str).str.strip() != "Label"]  # repeated header rows in 2018 files
    df["Label"] = df["Label"].astype(str).str.strip()
    for c in FLOW_FEATURES:
        df[c] = pd.to_numeric(df.get(c, np.nan), errors="coerce")
    df[FLOW_FEATURES] = df[FLOW_FEATURES].replace([np.inf, -np.inf], np.nan)
    if "Timestamp" in df:
        df["_t"] = pd.to_datetime(df["Timestamp"], errors="coerce", dayfirst=True)
    return df.drop_duplicates(subset=FLOW_FEATURES + ["Label"])


def time_split(df: pd.DataFrame, test_frac: float = 0.3) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Split by time inside every class, so each attack appears in both halves
    (CIC days contain a single attack type each, so a global cut would leave
    whole classes missing from training)."""
    order = "_t" if "_t" in df and df["_t"].notna().mean() > 0.9 else None
    train, test = [], []
    for _, g in df.groupby("Label"):
        g = g.sort_values(order) if order else g  # file order is capture order when no timestamp
        cut = int(len(g) * (1 - test_frac))
        train.append(g.iloc[:cut])
        test.append(g.iloc[cut:])
    return pd.concat(train), pd.concat(test)


def run(paths: list[str | Path], drop_port: bool = True) -> dict:
    df = load(paths)
    train, test = time_split(df)
    feats = [f for f in FLOW_FEATURES if not (drop_port and f == "Destination Port")]
    clf = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, class_weight="balanced", random_state=0)
    clf.fit(train[feats], train["Label"])
    pred = clf.predict(test[feats])
    rep = classification_report(test["Label"], pred, output_dict=True, zero_division=0)
    return {
        "train_rows": int(len(train)), "test_rows": int(len(test)),
        "classes": {k: {m: round(v, 4) for m, v in r.items()} if isinstance(r, dict) else round(r, 4)
                    for k, r in rep.items()},
        "focus": {lab: rep.get(lab) for lab in FOCUS if lab in rep},
        "note": "Flow-level baseline only. See module docstring for the full PCAP -> Zeek route.",
    }
