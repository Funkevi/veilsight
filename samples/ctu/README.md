# Real sample logs (used by the demo and the tests)

Small slices of Zeek logs made with this repo's `zeek/local.zeek` (JA4 + packet shape) from public
captures of the **Stratosphere Laboratory, Czech Technical University in Prague**
(https://www.stratosphereips.org/datasets-overview, CC BY; cite: *Garcia, Sebastian. Malware Capture
Facility Project. https://stratosphereips.org*).

| Folder | Source capture | Role | What was kept |
|---|---|---|---|
| CTU-Normal-20, 23, 26 | normal Windows HTTPS browsing (2017) | train | first 24 h (whole capture) |
| CTU-Malware-Capture-Botnet-261-1 | TrickBot, infected host 192.168.1.125 | train | that host's first 24 h |
| CTU-Malware-Capture-Botnet-264-1 | Emotet, infected host 192.168.1.113 | train | that host's first 6 h |
| CTU-Malware-Capture-Botnet-322-1 | Dridex, infected host 192.168.1.116 | train | that host's first 24 h |
| CTU-Normal-24, 28 | normal Windows HTTPS browsing (2017) | score | first 24 h (whole capture) |
| CTU-Malware-Capture-Botnet-324-1 | TrickBot, infected host 192.168.1.123 | score | that host's first 12 h |
| CTU-Malware-Capture-Botnet-268-1 | Emotet, infected host 192.168.1.117 (no TLS, so no ssl.log) | score | that host's first 6 h |

The split is the same as experiment A in the README (`veilsight/samples.py`). Labels (`labels.csv`) come
from each capture's published description of the infected host (`scripts/label_ctu.py`).

Only metadata logs are included: no packets, no payloads, no malware binaries.
Rebuild with `python scripts/make_fixture.py <zeek logs root> samples/ctu`.
