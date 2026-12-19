"""Write labels.csv for Zeek logs made from Stratosphere (CTU) captures.

Ground truth comes from how the captures were made, as documented by the
Stratosphere Laboratory:

* CTU-Normal-*: one clean machine browsing HTTPS sites. Everything is benign.
* CTU-Malware-Capture-Botnet-*: one Windows VM infected with a known family.
  Its traffic is labelled malicious, with one exception: destinations that the
  clean machines also contacted (Microsoft, Google, CDNs...) are labelled
  ``ambiguous``. That is normal OS background traffic from the infected VM and
  is left out of training and scoring rather than guessed at.

usage: python scripts/label_ctu.py LOGS_ROOT
       (LOGS_ROOT/<capture>/conn.log ...; writes LOGS_ROOT/<capture>/labels.csv)
"""
from __future__ import annotations

import ipaddress
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from veilsight import zeek  # noqa: E402
from veilsight.textstats import split_domain  # noqa: E402

FAMILY = {
    "CTU-Malware-Capture-Botnet-261-1": "trickbot",
    "CTU-Malware-Capture-Botnet-324-1": "trickbot",
    "CTU-Malware-Capture-Botnet-264-1": "emotet",
    "CTU-Malware-Capture-Botnet-268-1": "emotet",
    "CTU-Malware-Capture-Botnet-322-1": "dridex",
}


# "Infected host" as stated in each capture folder's README.md (Stratosphere).
INFECTED = {
    "CTU-Malware-Capture-Botnet-261-1": "192.168.1.125",
    "CTU-Malware-Capture-Botnet-264-1": "192.168.1.113",
    "CTU-Malware-Capture-Botnet-268-1": "192.168.1.117",
    "CTU-Malware-Capture-Botnet-322-1": "192.168.1.116",
    "CTU-Malware-Capture-Botnet-324-1": "192.168.1.123",
}


def private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.version == 4 and a.is_private  # the infected VM is the IPv4 LAN host
    except ValueError:
        return False


def main(root: Path) -> None:
    logs = {d.name: zeek.load_dir(d) for d in sorted(root.iterdir()) if (d / "conn.log").exists()}
    normal_ips, normal_domains = set(), set()
    for name, lg in logs.items():
        if name.startswith("CTU-Normal"):
            normal_ips |= set(lg["conn"]["dst"].dropna())
            normal_domains |= {split_domain(q)[1] for q in lg["dns"]["query"].dropna()}
            normal_domains |= {split_domain(q)[1] for q in lg["ssl"]["server_name"].dropna()}
            pd.DataFrame(columns=["kind", "src", "dst", "label"]).to_csv(root / name / "labels.csv", index=False)
            print(f"{name}: benign capture")

    for name, lg in logs.items():
        if name not in FAMILY:
            continue
        conn = lg["conn"]
        srcs = conn.loc[conn["src"].map(private), "src"].value_counts()
        host = INFECTED[name]
        assert host in srcs.index, f"{name}: documented host {host} not in capture"
        # Any other machine on the capture segment is not described by the
        # dataset, so it is left out rather than assumed benign.
        rows = [{"kind": "channel", "src": "ANY", "dst": "*", "label": "ambiguous"},
                {"kind": "dns", "src": "ANY", "dst": "*", "label": "ambiguous"},
                {"kind": "channel", "src": host, "dst": "*", "label": FAMILY[name]},
                {"kind": "dns", "src": host, "dst": "*", "label": FAMILY[name]}]
        # later rows win in attach_labels: shared infrastructure -> ambiguous
        out_ips = set(conn.loc[conn["src"] == host, "dst"].dropna())
        for ip in sorted(out_ips & normal_ips):
            rows.append({"kind": "channel", "src": host, "dst": ip, "label": "ambiguous"})
        sni = {split_domain(s)[1] for s in lg["ssl"]["server_name"].dropna()}
        for dom in sorted(sni & normal_domains):
            rows.append({"kind": "channel", "src": host, "dst": dom, "label": "ambiguous"})
        qd = {split_domain(q)[1] for q in lg["dns"]["query"].dropna()}
        for dom in sorted(qd & normal_domains):
            rows.append({"kind": "dns", "src": host, "dst": dom, "label": "ambiguous"})
        pd.DataFrame(rows).to_csv(root / name / "labels.csv", index=False)
        print(f"{name}: infected host {host} ({FAMILY[name]}), {len(rows) - 4} shared destinations marked ambiguous")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
