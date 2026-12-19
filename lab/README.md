# C2 lab: making your own labelled captures

CIC-IDS2017 is old (its "botnet" is Ares, from 2017) and its benign traffic is a few days of scripted users. To show veilsight works on modern C2 you need captures from frameworks attackers use today, made in a network you control.

## Safety rules

These are not optional.

1. **Isolated network only.** Use a host-only or internal virtual network (VirtualBox "Internal Network", Hyper-V "Private" switch, or a dedicated VLAN with no route out). The C2 server and the victim VMs must have **no route to the internet or to your home or university LAN**.
2. **Lab VMs only.** Never run an implant on your own machine, a shared machine or anything you do not own.
3. **Snapshot first, destroy after.** Revert victims to a clean snapshot after every run. Delete implants and payloads when the project is done.
4. **Written permission** if this runs on any university or employer hardware or network.
5. Keep generated implants out of git (`.gitignore` already excludes `lab/artifacts/`).

## Topology

```
          isolated virtual switch (no NAT, no uplink)
  +-----------------+-----------------+------------------+
  |                 |                 |                  |
C2 server       victim-win        victim-linux      sensor (Zeek)
10.66.0.10      10.66.0.21        10.66.0.22        promiscuous port /
(Sliver/Mythic) (implant)         (implant)         tap on the switch
  |
  +-- fake DNS + fake "internet" services (INetSim or dnsmasq) so the
      victims also make benign-looking lookups and TLS connections
```

Run Zeek on the sensor with this repo's policy (`zeek -i <iface> zeek/local.zeek`, or the `zeek` service in `deploy/docker-compose.yml` with `ZEEK_INTERFACE` set), or capture with `tcpdump -w` and process later with `scripts/pcap_to_zeek.sh`.

## Benign background

Without benign traffic every model scores 100%, so you need some. Options, best first:

- Replay a benign capture into the lab with `tcpreplay` and merge it with the implant capture (`mergecap`). Rewrite IPs with `tcprewrite` so the replayed hosts sit in the lab subnet.
- Script real browsing on the victim VMs (a headless browser loop over a list of sites mirrored on the fake internet, OS update checks, a "cloud backup" upload job). Include look-alikes on purpose: telemetry on a timer, big uploads, CDN names that look random.

## What to vary

Change one setting per run and keep a run sheet. That run sheet becomes `labels.csv`.

| Setting | Values to try | Why |
|---|---|---|
| Transport | HTTPS, mTLS, WireGuard, DNS | Different TLS fingerprints; DNS exercises the tunnelling detector |
| Sleep (interval) | 5s, 60s, 5min, 30min | Long sleeps give few check-ins per window |
| Jitter | 0%, 20%, 50%, 90% | Tests how robust the beacon scores are |
| Traffic profile | Framework default vs a malleable or custom HTTP profile that imitates a browser | Does the JA4 or size signal survive? |
| Tasking | Idle vs file download and upload | Exfiltration, and beacons with irregular sizes |
| Domain fronting / SNI | None, a bare IP, a plausible domain | Tests the SNI features |

Both **Sliver** (BishopFox, open source) and **Mythic** (with HTTP and DNS C2 profiles) expose these settings when an implant or payload is generated. Follow each framework's own documentation for setup inside the isolated network.

## Labelling

For every run, write one row per C2 channel into `labels.csv` next to the Zeek logs:

```csv
kind,src,dst,label,start,end
channel,10.66.0.21,10.66.0.10,c2_beacon,1796200000,1796203600
dns,10.66.0.22,c2.lab.internal,dns_tunnel,1796210000,1796213600
channel,10.66.0.21,10.66.0.10,exfiltration,1796220000,1796220900
```

`start` and `end` are epoch seconds and optional. `dst` is an IP or SNI for `channel` rows and a domain for `dns` rows. Use `*` for any destination.

## Evaluation protocol

Report all three:

1. **In-distribution**: train and test on lab captures, split by run (never by row).
2. **Cross-framework**: train with Sliver runs, test on Mythic runs (and the reverse). This is the honest number: it shows whether the model learned "C2 behaviour" or "Sliver's fingerprint".
3. **Unsupervised only** (`veilsight train --unsupervised`): no attack labels in training at all. This is how it would be deployed against a new framework.

For each, report precision, recall, PR-AUC, the false-positive rate per 1,000 benign entities and recall per sleep and jitter setting. Then run `veilsight drift` between lab weeks or against a later benign capture, and show the drift report and what retraining changed.
