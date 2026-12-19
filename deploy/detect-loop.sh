#!/bin/sh
# Score every Zeek log directory under /logs every $INTERVAL seconds and append
# alerts for Filebeat. Models must exist in /models (run `veilsight train` first).
set -eu
INTERVAL="${INTERVAL:-300}"
mkdir -p /out
while true; do
  for d in /logs/*/; do
    [ -f "$d/conn.log" ] || continue
    name=$(basename "$d")
    stamp="/out/.done-$name-$(stat -c %Y "$d/conn.log")"
    [ -f "$stamp" ] && continue
    veilsight detect --logs "$d" --models /models --alerts "/out/alerts-$name.jsonl" --drift > "/out/drift-$name.json" || true
    touch "$stamp"
  done
  sleep "$INTERVAL"
done
