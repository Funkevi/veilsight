#!/bin/sh
# Run the veilsight Zeek policy over PCAPs, one log directory per capture.
#   scripts/pcap_to_zeek.sh pcaps/ logs/
# Uses a local `zeek` if installed (Linux / WSL), otherwise the zeek Docker image.
set -eu
IN="${1:?pcap dir}"; OUT="${2:?log dir}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$OUT"
for pcap in "$IN"/*.pcap "$IN"/*.pcapng; do
  [ -e "$pcap" ] || continue
  name=$(basename "$pcap" | sed 's/\.pcap.*$//')
  mkdir -p "$OUT/$name"
  if command -v zeek >/dev/null 2>&1; then
    (cd "$OUT/$name" && zeek -C -r "$(realpath "$pcap")" "$HERE/zeek/local.zeek")
  else
    # the image built from zeek/Dockerfile has the JA4 package installed
    docker image inspect veilsight-zeek >/dev/null 2>&1 || docker build -t veilsight-zeek "$HERE/zeek"
    docker run --rm --entrypoint zeek -v "$(realpath "$IN")":/pcaps:ro -v "$(realpath "$OUT/$name")":/out -w /out \
      veilsight-zeek -C -r "/pcaps/$(basename "$pcap")" /opt/veilsight/local.zeek
  fi
  echo "$pcap -> $OUT/$name"
done
