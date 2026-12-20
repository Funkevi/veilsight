<div align="center">

# veilsight

**Finds malware command-and-control in encrypted traffic, without decrypting it.**

Zeek metadata · JA4 TLS fingerprints · packet-size and timing shape · multi-scale beaconing · DNS entropy<br>
Gradient boosting + Isolation Forest · SHAP explanations · ATT&CK mapping · drift detection with safe retraining · Elasticsearch / Grafana

![python](https://img.shields.io/badge/python-3.10%2B-257de0) ![zeek](https://img.shields.io/badge/Zeek-LTS%20%2B%20JA4-257de0) ![data](https://img.shields.io/badge/evaluated%20on-real%20captures%20only-00b894) ![license](https://img.shields.io/badge/license-MIT-666666)

</div>

---

Almost all malware traffic is now TLS. Payload inspection is blind to it and breaking TLS everywhere is
neither practical nor wanted. But an implant still has to **phone home**: it talks to a destination nobody
else talks to, on a timer, with small uniform packets and a TLS client that is not a browser. Those
habits survive encryption. veilsight turns Zeek's connection, TLS and DNS logs into per-channel
behaviour profiles, scores them with two complementary models, and tells the analyst **why** each alert
fired in plain English.

<p align="center"><img src="docs/img/beacon_real.png" width="760" alt="Real TrickBot C2 checking in as bursts every ~50 minutes vs irregular normal browsing"></p>
<p align="center"><sub>Real traffic. Top: TrickBot's C2 channel in capture CTU-324-1 checks in as a burst of 6 connections every ~50 minutes.
Bottom: a normal browser talking to Google in CTU-Normal-24. Same port, both encrypted. The shape alone tells them apart.</sub></p>

## Contents

- [Results on real traffic](#results-on-real-traffic)
- [What is new here](#what-is-new-here)
- [Architecture](#architecture)
- [Quick start and demo](#quick-start-and-demo)
- [Screenshots](#screenshots)
- [Using it on your own network](#using-it-on-your-own-network)
- [Evaluation method](#evaluation-method)
- [What we learned from real data](#what-we-learned-from-real-data)
- [Limitations](#limitations)
- [Repository layout](#repository-layout)
- [Data and citation](#data-and-citation)

## Results on real traffic

**Every number here comes from real packet captures. No synthetic or simulated traffic is used anywhere:
not in training, not in testing, not in the demo.** Ten public captures from the Stratosphere Laboratory
(CTU Prague) were run through this repo's Zeek policy: five normal Windows machines browsing the web
and five real infections (TrickBot ×2, Emotet ×2, Dridex ×1). Each experiment trains on some captures
and tests on **whole captures it has never seen**: a different machine, a different day, and in
experiment B a malware family that is absent from training.

**Pooled over all held-out malicious channel-hours** (benign = 1,262 channel-hours from two normal machines):

| Experiment | Precision | Recall | False-positive rate | PR-AUC | Recall at 0.1% FPR | Recall at 1% FPR |
|---|---|---|---|---|---|---|
| **A** held-out infections | 0.999 | 0.879 | 0.48% (6) | 0.999 | 0.845 | 0.928 |
| **B** unseen family (Dridex) | 0.996 | 0.898 | 1.03% (13) | 0.997 | 0.251 | 0.648 |
| **C** unsupervised, no attack labels | 1.000 | 0.884 | 0.16% (2) | 0.995 | 0.840 | 0.959 |
| **D** A without any TLS fingerprint feature | 0.999 | 0.855 | 0.55% (7) | 0.996 | 0.845 | 0.867 |

**Per infection**, because pooled numbers hide the hard case. Emotet-268 is 5,404 of the 6,395 malicious rows in A:

| Held-out infection | A: recall (at 1% FPR) | B | C: no labels | D: no TLS fingerprints |
|---|---|---|---|---|
| Emotet-268 | **100%** (100%) | – | 99.8% (100%) | 100% (100%) |
| Dridex-322, family never trained on | – | **90%** (65%) | 89.6% (98.8%) | – |
| TrickBot-324 | **22%** (53%) | – | 22% (61%) | 6% (14%) |

The short version: timed C2 (Emotet's 10-minute check-ins, Dridex) is caught almost completely, at under
1% false positives, even by the unsupervised path alone and even for a family the classifier never saw.
TrickBot-324 is only partly caught. Its C2 fires bursts of a dozen connections within a second, so
one-hour windows see a burst rather than the cadence ([details below](#what-we-learned-from-real-data)).
DNS tunnelling and exfiltration are implemented but **not measured**: these captures contain no real
examples of them ([limitations](#limitations)).

<p align="center"><img src="docs/img/roc_real.png" width="620" alt="Detection rate vs false-positive rate on held-out real captures"></p>

<p align="center"><img src="docs/img/per_capture_recall.png" width="620" alt="Recall per held-out infection"></p>

## What is new here

Most encrypted-traffic detectors are either a list of bad JA3 hashes or a classifier on per-flow
statistics. Both break as soon as the attacker changes one thing. veilsight was built around the ways
these detectors fail.

| Idea | The problem it fixes | Where |
|---|---|---|
| **Multi-scale beaconing.** A RITA-style score (gap skew, MAD, coverage, size consistency) in a short window, plus *day-long* persistence and regularity features. | Real C2 sleeps for long, jittered intervals and checks in as bursts (see the figure above). A single-window score misses it; the day-long features are among the strongest evidence on the real data (SHAP chart below). | `veilsight/beacon.py`, `features.py` |
| **Fingerprint-swap augmentation.** Every malicious training row gets a copy with its TLS fingerprint features (JA4, SNI, cert) swapped in from a random benign row. | A classifier trained on one malware family learns "JA4 = X means bad", which an attacker defeats by copying a browser's TLS stack. With the swap the model has to learn the behaviour. Experiment D drops TLS fingerprint features entirely: Emotet is still caught completely; TrickBot-324 shows where behaviour alone is not yet enough. | `models.py: augment_spoofed` |
| **Alert threshold learned out of fold by capture.** The cut-off comes from out-of-fold predictions with whole captures held out (GroupKFold), set at the benign false-positive target. | A cut-off tuned on in-sample predictions is far too optimistic and never transfers to a new network. | `models.py: _calibrate` |
| **Two models, one blended explanation.** Gradient boosting knows the attacks it has seen; Isolation Forest flags anything far from the baseline. SHAP values from both are blended by how much each contributed to the final risk, then turned into sentences. | Analysts get "checks in every 131s on a timer (100% of gaps within ±20%)", not "feature 17 = 0.93". | `explain.py` |
| **Drift detection that does not poison itself.** PSI and KS per feature plus the anomaly-tail rate. Retraining uses a sliding reservoir and **drops alerted rows** before refitting. | Naive retraining on new traffic teaches the model that the attacker is normal. | `drift.py` |
| **ECS alerts end to end.** Alerts are Elastic Common Schema JSON with ATT&CK technique IDs, so Filebeat, Kibana and Grafana need no glue. | | `alerts.py`, `deploy/` |

<p align="center"><img src="docs/img/shap_importance_real.png" width="620" alt="Mean SHAP share per feature on held-out malicious channels"></p>
<p align="center"><sub>What the model actually uses on held-out real infections. Timing and persistence dominate. TLS fingerprints are deliberately not on top.</sub></p>

## Architecture

<p align="center"><img src="docs/img/architecture.png" width="900" alt="veilsight architecture"></p>

<details><summary>Same diagram as Mermaid</summary>

```mermaid
flowchart LR
    subgraph Sensor
        A[Network tap / SPAN<br>or pcap files] --> Z[Zeek LTS<br>+ FoxIO JA4 plugin<br>+ flow-shape.zeek]
    end
    Z -->|conn.log ssl.log dns.log<br>JSON| F

    subgraph VS [veilsight - Python]
        F[Feature builder<br>per channel: src to dst port or SNI<br>per domain: src to registered domain] --> M
        M[Detectors<br>HistGradientBoosting<br>and Isolation Forest] --> R[Risk 0 to 1<br>learned threshold]
        R --> X["Explainer<br>blended SHAP to sentences<br>and MITRE ATT&amp;CK"]
        R --> D[Drift monitor<br>PSI / KS / tail rate]
        D -->|retrain, alerted rows excluded| M
    end

    X --> J[alerts.jsonl<br>ECS]
    X --> H[HTML analyst report]
    J --> FB[Filebeat] --> ES[(Elasticsearch)]
    ES --> G[Grafana dashboard]
    ES --> K[Kibana]
```

</details>

**Features per channel** (one internal host talking to one destination and port, or SNI):

| Group | Features |
|---|---|
| Timing | beacon score, gap regularity, gap MAD ratio, Bowley skew, window coverage, day-long persistence, day-long beacon score |
| Packet shape | signed payload sizes and gaps per connection from `flow-shape.zeek`: mean in/out size, share of small packets, size consistency |
| Volume | bytes out/in, out/in ratio, duration, failed-connection share |
| TLS | JA4 (computed in the Zeek plugin and again in Python), JA4 prevalence on this network, SNI present, self-signed / invalid cert, TLS version |
| Rarity | how many internal hosts talk to this destination |

**Features per domain**: query-name entropy, unique subdomains, label lengths, TXT/NULL share, NXDOMAIN
share, query timing regularity, second-level-domain randomness.

## Quick start and demo

```bash
git clone https://github.com/Funkevi/veilsight && cd veilsight
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
python scripts/demo.py --open
```

The demo uses the real Zeek logs in `samples/ctu/` (7.7 MB of compressed metadata, cut from the same
captures as experiment A). It trains on three normal machines and on TrickBot, Emotet and Dridex
infections. It then scores **two other machines and a different TrickBot and Emotet infection**,
explains the alerts, checks for drift, retrains and writes an HTML report. It takes about a minute.

```text
$ python scripts/demo.py

[1/6] Read real Zeek logs (conn, ssl with JA4, dns) and build per-channel / per-domain features
  train: channel 2792 rows (231 malicious), dns 1812 rows (25 malicious)
  test: channel 1467 rows (205 malicious), dns 912 rows (2 malicious)

[2/6] Train: Isolation Forest baseline + gradient-boosted classifier (fingerprint-swap augmentation)
  channel: 41 features, supervised + anomaly
  dns: 20 features, supervised + anomaly

[3/6] Detect on machines and infections never seen in training
  channel: 127 alerts on 1467 entities | precision 0.961 recall 0.595 PR-AUC 0.946 false-positive rate 0.40%
  dns: 5 alerts on 912 entities | precision 0.200 recall 0.500 PR-AUC 0.501 false-positive rate 0.44%
    CTU-Malware-Capture-Botnet-268-1: 100% of 84 malicious channel-hours alerted
    CTU-Malware-Capture-Botnet-324-1: 31% of 121 malicious channel-hours alerted

[4/6] Explain the top alert from each alerting host (SHAP + plain English + MITRE ATT&CK)
  [1.00] emotet     192.168.1.117 -> 95.110.231.207:8080   JA4 None   (ground truth: emotet)
         - Persistent: active in 100% of the capture's windows (day-long beacon score 0.95)
         - Checks in every 10 min on a timer (100% of gaps within +/-20%, beacon score 0.70)
         ATT&CK T1071.001, T1573
  [0.97] trickbot   192.168.1.123 -> 107.22.255.106:80   JA4 None   (ground truth: trickbot)
         - Small, uniform packets typical of automated check-ins (avg 33 B out, 34 B in per packet)
         - Unusual traffic volume for this network: 198 B out, 138 B in
         ATT&CK -
  [0.89] trickbot   10.0.2.15 -> 77.75.77.120:443   JA4 t12d1510h2_073e58a039a6_b44afb9f0e6a   (ground truth: benign)
         - Persistent: active in 20% of the capture's windows (day-long beacon score 0.79)
         ATT&CK T1071.001, T1573

[5/6] Concept drift: compare the new network to the training baseline, retrain without alerted traffic
  channel: retrain recommended = True; most shifted: persistence (PSI 4.1193), ja4_n_ext (PSI 0.3222), duration_mean_log (PSI 0.218)
  channel: retrained -> model version 2 (alerted rows excluded from the new baseline)
  dns: retrain recommended = False; most shifted: no_answer_frac (PSI 0.1252), unique_sub_ratio (PSI 0.0343), q_count_log (PSI 0.023)

[6/6] Build the analyst report
  out\demo\report.html

Done in 49s. Alerts: out\demo\alerts.jsonl
```

### Desktop app (Windows)

`veilsight.exe` packages the whole pipeline, the real sample logs and SHAP into one app. You don't need Python.

**Download:** [veilsight-windows-x64.zip](https://github.com/Funkevi/veilsight/releases/latest) (95 MB). Extract it and run `veilsight\veilsight.exe`.

| Button | What it does |
|---|---|
| **Run demo** | The same real-data demo as above. Opens the report when done and keeps the trained models |
| **Train on folder...** | Trains on Zeek logs from your own network (a normal period). A `labels.csv` adds supervised training |
| **Analyse folder...** | Scores a Zeek log folder (or a folder of them) with the latest models and opens an HTML report |
| **Open report / folder** | Opens the latest report, or the `veilsight-output` folder next to the exe (alerts, models, reports) |

Build it yourself with:

```bash
pip install -e ".[dev]" pyinstaller
pyinstaller packaging/veilsight.spec --distpath dist --workpath build
dist/veilsight/veilsight.exe                       # the app
dist/veilsight/veilsight.exe --selftest out/st     # headless check: runs the full demo, log in out/st/selftest.log
```

The app reads Zeek logs. To turn a pcap into logs, use `scripts/pcap_to_zeek.sh`, which runs Zeek with JA4 in Docker.
`veilsight gui` opens the same app from a Python install.

Run the tests (all on real logs):

```bash
pytest -q
```

## Screenshots

**Analyst report** (`out/demo/report.html`): alerts grouped into incidents, with reasons, ATT&CK techniques,
SHAP bars and a timeline of every connection on the channel.

<p align="center"><img src="docs/img/report_overview.jpg" width="900" alt="veilsight HTML report"></p>
<p align="center"><img src="docs/img/report_incident.jpg" width="900" alt="An explained incident in the report"></p>
<p align="center"><sub>An expanded TrickBot C2 incident: the comb of connections, the SHAP bars and the JA4. The classifier
gave it P(attack) 0.008; the anomaly path (percentile 0.9996) raised it. False positives on the normal machine
(10.0.2.15) appear in the same list, marked "truth: benign".</sub></p>

**Grafana** on Elasticsearch, loaded with the 5,630 alerts the experiment-A model raised on the held-out real
captures. Alerts on hosts whose status the dataset does not document were left out, as in the evaluation.
Timestamps read 1970 because the published pcaps start their clocks at zero.

<p align="center"><img src="docs/img/grafana_dashboard.jpg" width="900" alt="Grafana dashboard"></p>

## Using it on your own network

```bash
# 1. pcaps -> Zeek logs with JA4 and packet shape (Docker)
scripts/pcap_to_zeek.sh capture.pcap logs/day1

# 2. train on a baseline period. A labels.csv in a log directory is optional (format: scripts/label_ctu.py);
#    without labels, or with --unsupervised, only the anomaly path runs
veilsight train --logs logs/day1 logs/day2 --models models/

# 3. score new traffic, with explanations, an allowlist and a report
veilsight detect --logs logs/today --models models/ --alerts alerts.jsonl \
                 --allowlist configs/allowlist.yaml --report report.html --drift

# 4. read alerts in the terminal
veilsight explain --alerts alerts.jsonl --top 10

# 5. weekly: check drift and retrain on clean traffic
veilsight drift --logs logs/this-week --models models/ --retrain
```

**Live deployment**: `deploy/docker-compose.yml` runs Zeek on an interface, a detection loop every five
minutes, Elasticsearch, Filebeat, Kibana and a provisioned Grafana dashboard. Every port is bound to
`127.0.0.1`. Under WSL2, add `-f docker-compose.wsl.yml` to reach Grafana from Windows.

**Your own C2 captures**: `lab/README.md` explains how to record labelled Sliver or Mythic traffic in an
isolated lab network: topology, safety rules, benign background and what to vary between runs.

**CIC-IDS2017**: `veilsight cicids` runs a flow-level baseline on the CIC-IDS2017 CSV files with a per-class
time split and the port column dropped (CIC-IDS has no TLS metadata, so it can only exercise the
flow-statistics part). The dataset needs a registration form at UNB, so it is not downloaded automatically.

## Evaluation method

| Split | Train | Test | What it shows |
|---|---|---|---|
| **A** held-out infections | Normal-20, 23, 26 + TrickBot-261, Emotet-264, Dridex-322 | Normal-24, 28 + TrickBot-324, Emotet-268 | New machines, new infections of known families |
| **B** unseen family | Normal-20, 23, 26 + TrickBot ×2, Emotet ×2 | Normal-24, 28 + **Dridex-322** | A family the classifier never saw |
| **C** unsupervised | Normal-20, 23, 26 only, no labels | Normal-24, 28 + TrickBot-324, Emotet-268, Dridex-322 | The anomaly path alone, with no attack examples |
| **D** no TLS fingerprints | as A, with every TLS fingerprint feature removed (JA4 cipher/extension counts, ALPN, JA4 prevalence, legacy TLS, SNI missing / IP / entropy, invalid cert) | as A | Whether detection depends on fingerprints an attacker can copy |

Labels come from each capture's published documentation, not from the model. Every connection of the
documented infected host goes to its family label. Destinations that this host shares with the normal
captures (Windows Update, Google, CDNs) are marked *ambiguous* and left out of scoring, because a
host-level label cannot say whether those connections were the malware's. Normal captures are all
benign. `scripts/label_ctu.py` builds the labels; `scripts/real_eval.py` runs everything.

Metrics: precision, recall and false-positive rate at the learned threshold; PR-AUC; and **recall at a
fixed false-positive rate** (0.1%, 1%, 5% of benign channels). The last is the honest way to compare
detectors across networks.

## What we learned from real data

1. **A per-capture constant is a shortcut, and it nearly fooled us.** The first version had a
   "destination rarity" feature: the share of internal hosts that talk to a destination. Each Stratosphere
   capture holds one or two machines, so the feature effectively encoded *which capture a row came from*,
   and the classifier learned it. Results looked superb: 99% precision and 100% recall in the demo.
   Then a fix to an unrelated feature changed host counts and every channel lit up. Rarity is now
   *unknown* (NaN) on networks with fewer than 10 internal hosts (`features.py: _prevalence`). Honest
   recall on the demo split fell from 1.00 to 0.60, and the real per-capture behaviour became visible. Any
   feature that is constant within a capture deserves this suspicion.
2. **Timing beats fingerprints.** After the fix, the strongest evidence is regularity: gap MAD ratio,
   day-long regularity and beacon scores (SHAP chart above). The anomaly path alone (experiment C) is about
   as good as the supervised model on these captures. That is promising for networks where no labelled
   attacks exist.
3. **Burst-style C2 needs burst-aware features.** TrickBot-324's missed windows have a 0.06 s median
   gap and 0.02 s connections: a burst of quick TLS sessions every ~50 minutes (the figure at the top).
   The per-hour beacon statistics measure the burst, not the cadence. Without TLS features (D),
   TrickBot-324 recall drops from 22% to 6%. So for this capture the fingerprint carries weight that the
   behaviour features do not. The fix is to collapse connections a few seconds apart into one check-in
   before computing beacon statistics. We found this by examining test errors, so we have **not** tuned
   it into this version. Doing so would contaminate the test set. It is the first item of future work.
4. **An unseen family is detectable, but the threshold must come from somewhere else.** Dridex was
   caught at 90% with the learned threshold, at a 1.03% false-positive rate. At a strict 0.1% FPR only
   25% is caught. The out-of-fold threshold transfers reasonably but not exactly.
5. **LAN housekeeping is not a channel.** IPv6 multicast (ff02::), broadcast and ICMP produced timer-like
   "channels" from many hosts. They are dropped before feature building.

## Limitations

- **Small, old corpus.** Five infections, captured 2017–2018, one infected host each. Good for proving the
  method generalises across captures. Not a substitute for a large modern benchmark or for your own lab
  captures (`lab/README.md`).
- **DNS tunnelling and exfiltration are implemented but not measured.** These captures contain almost no
  malicious DNS (under 150 domain rows, all in one capture) and no bulk exfiltration, so there is nothing
  real to measure them on. We show no numbers for them rather than invent traffic.
- **Single-host captures hurt rarity features.** "Only one host talks to this destination" is true of
  everything in a one-host capture. On a real network with hundreds of hosts this feature gets much
  stronger. Here it is close to neutral.
- **Host-level labels.** Connections the infected host makes to its own destinations are all labelled
  malicious, including any genuine background traffic to destinations no normal capture contains. This
  makes measured precision a lower bound.
- **A determined attacker can mimic a browser's timing.** Long random sleeps and riding on a popular CDN
  weaken every signal used here. veilsight raises the cost; it does not end the game.

## Repository layout

```
veilsight/          Python package
  zeek.py           Zeek TSV/JSON log reader
  ja4.py            JA4 TLS client fingerprint
  beacon.py         beacon statistics
  features.py       channel and DNS feature tables, label joining
  models.py         detectors, augmentation, calibration
  explain.py        SHAP blending, sentences, ATT&CK
  drift.py          PSI/KS drift and safe retraining
  alerts.py         ECS alert documents
  report.py         self-contained HTML report
  pipeline.py, cli.py
  demo.py           the end-to-end demo (scripts/demo.py, `veilsight demo`, the app)
  gui.py            desktop app (Tkinter); packaging/ builds veilsight.exe
zeek/               Zeek policy (flow-shape.zeek, local.zeek) and Docker image with JA4
deploy/             docker-compose: Zeek, detector loop, Elasticsearch, Filebeat, Kibana, Grafana
samples/ctu/        real Zeek log slices used by the demo and tests
scripts/            demo, real evaluation, labelling, figures, pcap conversion
lab/                how to build an isolated Sliver/Mythic capture lab
tests/              pytest suite, real data only
```

## Data and citation

The captures are from the **Stratosphere Laboratory, Czech Technical University in Prague**, published
under CC BY: *Garcia, Sebastian. Malware Capture Facility Project. https://www.stratosphereips.org/datasets-overview*.
Used: CTU-Normal-20, 23, 24, 26, 28 and CTU-Malware-Capture-Botnet-261-1, 264-1, 268-1, 322-1, 324-1.
Only Zeek metadata derived from them is in this repo: no packets, no payloads, no malware.

JA4 is by FoxIO (https://github.com/FoxIO-LLC/ja4); the Zeek plugin is installed from the Zeek package manager.

## License

MIT
