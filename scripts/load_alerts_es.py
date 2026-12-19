"""Bulk-load veilsight alert JSON lines into Elasticsearch (what Filebeat does in the full stack).

usage: python scripts/load_alerts_es.py alerts.jsonl [http://localhost:9200] [index]
"""
import json
import sys
import urllib.request

path = sys.argv[1]
es = sys.argv[2] if len(sys.argv) > 2 else "http://localhost:9200"
index = sys.argv[3] if len(sys.argv) > 3 else "veilsight-alerts"
lines = [l for l in open(path, encoding="utf-8") if l.strip()]
for i in range(0, len(lines), 1000):
    body = "".join(json.dumps({"index": {"_index": index}}) + "\n" + l.rstrip("\n") + "\n" for l in lines[i:i + 1000])
    req = urllib.request.Request(f"{es}/_bulk", body.encode(), {"Content-Type": "application/x-ndjson"})
    resp = json.load(urllib.request.urlopen(req))
    if resp.get("errors"):
        print("errors in batch", i, [it for it in resp["items"] if "error" in it["index"]][:1])
urllib.request.urlopen(urllib.request.Request(f"{es}/{index}/_refresh", method="POST"))
print(f"{len(lines)} alerts -> {es}/{index}")
