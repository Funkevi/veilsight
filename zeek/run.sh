#!/bin/sh
# Process every PCAP in /pcaps once into /logs/<name>/, or sniff $ZEEK_INTERFACE live.
set -eu
if [ -n "${ZEEK_INTERFACE:-}" ]; then
  mkdir -p /logs/live && cd /logs/live
  exec zeek -i "$ZEEK_INTERFACE" /opt/veilsight/local.zeek
fi
for pcap in /pcaps/*.pcap /pcaps/*.pcapng; do
  [ -e "$pcap" ] || continue
  name=$(basename "$pcap" | sed 's/\.pcap.*$//')
  [ -f "/logs/$name/conn.log" ] && continue
  mkdir -p "/logs/$name" && cd "/logs/$name"
  echo "zeek: $pcap -> /logs/$name"
  zeek -C -r "$pcap" /opt/veilsight/local.zeek
done
echo "zeek: done"
