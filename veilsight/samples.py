"""The real sample logs shipped in samples/ctu, split like experiment A of the evaluation."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "samples" / "ctu"
TRAIN = ["CTU-Normal-20", "CTU-Normal-23", "CTU-Normal-26",
         "CTU-Malware-Capture-Botnet-261-1",   # TrickBot
         "CTU-Malware-Capture-Botnet-264-1",   # Emotet
         "CTU-Malware-Capture-Botnet-322-1"]   # Dridex
TEST = ["CTU-Normal-24", "CTU-Normal-28",
        "CTU-Malware-Capture-Botnet-324-1",    # a different TrickBot infection
        "CTU-Malware-Capture-Botnet-268-1"]    # a different Emotet infection
