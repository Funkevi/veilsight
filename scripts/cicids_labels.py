"""Write labels.csv for a Zeek log directory produced from CIC-IDS2017 PCAPs.

usage: python scripts/cicids_labels.py configs/cicids2017_labels.yaml OUT/labels.csv
"""
import sys
from datetime import datetime, timedelta, timezone

import yaml

cfg = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
tz = timezone(timedelta(hours=cfg.get("timezone_offset_hours", 0)))
rows = ["kind,src,dst,label,start,end"]
for a in cfg["attacks"]:
    day = str(a["date"])
    t0 = datetime.fromisoformat(f"{day}T{a['start']}").replace(tzinfo=tz).timestamp()
    t1 = datetime.fromisoformat(f"{day}T{a['end']}").replace(tzinfo=tz).timestamp()
    for s in a["src"]:
        for d in a["dst"]:
            rows.append(f"{a['kind']},{s},{d},{a['label']},{t0:.0f},{t1:.0f}")
open(sys.argv[2], "w", encoding="utf-8").write("\n".join(rows) + "\n")
print(f"{len(rows) - 1} label rows -> {sys.argv[2]}")
