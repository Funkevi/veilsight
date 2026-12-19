"""Cut small real test fixtures from the Zeek logs of the Stratosphere captures.

usage: python scripts/make_fixture.py LOGS_ROOT samples/ctu
"""
from __future__ import annotations

import gzip
import json
import shutil
import sys
from pathlib import Path

CUTS = {
    # capture: (infected host or None, hours to keep from the start)
    # training side (same captures as experiment A, cut shorter)
    "CTU-Normal-20": (None, 24),
    "CTU-Normal-23": (None, 24),
    "CTU-Normal-26": (None, 24),
    "CTU-Malware-Capture-Botnet-261-1": ("192.168.1.125", 24),   # TrickBot
    "CTU-Malware-Capture-Botnet-264-1": ("192.168.1.113", 6),    # Emotet
    "CTU-Malware-Capture-Botnet-322-1": ("192.168.1.116", 24),   # Dridex
    # scoring side: machines and infections the model never sees in training
    "CTU-Normal-24": (None, 24),
    "CTU-Normal-28": (None, 24),
    "CTU-Malware-Capture-Botnet-324-1": ("192.168.1.123", 12),   # TrickBot
    "CTU-Malware-Capture-Botnet-268-1": ("192.168.1.117", 6),    # Emotet
}


def main(root: Path, out: Path) -> None:
    for cap, (host, hours) in CUTS.items():
        d = out / cap
        d.mkdir(parents=True, exist_ok=True)
        for kind in ("conn", "ssl", "dns"):
            src = root / cap / f"{kind}.log"
            n = 0
            if not src.exists():  # e.g. Emotet-268 made no TLS handshakes, so Zeek wrote no ssl.log
                print(f"{cap}/{kind}: no log")
                continue
            with open(src, encoding="utf-8") as fin, gzip.open(d / f"{kind}.log.gz", "wt", encoding="utf-8") as fout:
                for line in fin:
                    rec = json.loads(line)
                    if rec["ts"] > hours * 3600 or (host and rec.get("id.orig_h") != host):
                        continue
                    fout.write(line)
                    n += 1
            print(f"{cap}/{kind}: {n} records")
        shutil.copy(root / cap / "labels.csv", d / "labels.csv")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
