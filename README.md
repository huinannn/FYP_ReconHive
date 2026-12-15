# ReconHive

**Machine Learning-Based Framework for Pre-Exploit Cyber Reconnaissance Detection and Mitigation Using a Honeypot Environment**

ReconHive watches the network traffic of a server (AWS EC2). A machine-learning model rates every connection as Low, Medium or High risk. High-risk attackers are moved into a Cowrie honeypot, a fake system that records everything they do. Everything is shown on a web dashboard.

```
packets ─► flows ─► 21 features ─► Random Forest ─► Low / Medium / High
                                                         │
                         Medium (reconnaissance) ─► alert, keep watching
                         High (attack)           ─► redirect to Cowrie honeypot + alert + email
                                                         │
                               honeypot records logins, commands ─► dashboard, retraining
```

---

## Folder structure

The code folders follow the dashboard's sidebar: **detect → respond → review**, the order the system works in. Each page has its own folder inside its group, holding everything for that page: `page.html` (layout), `page.js` (code that loads and shows the data) and `routes.py` (its API). The parts shared by all pages (sidebar, top bar, CSS, common JavaScript) are in `src/shared/` (`shared.html` page frame, `shared.css` styles, `shared.js` common code); Flask's template engine (Jinja) joins them into one web page.

```
FYP/
├── run.sh / run.bat            start the system (Linux EC2 / Windows)
├── requirements.txt            Python dependencies
├── .env.example                template for secrets (SMTP, AbuseIPDB)
├── logo/  tests/               logo · validation scripts
└── src/
    ├── app.py                  Flask entry point, registers every feature
    ├── config.py               paths, ports, settings read from .env
    ├── database/               db.py (SQLite schema), log_handler.py (queries)
    ├── detect/
    │   ├── live_monitor/       packet capture, flow features, PCAP evidence
    │   ├── ml_classifier/      training, prediction, retraining, models/
    │   ├── explainable_ai/     per-flow explanation API
    │   └── http_inspection/    HTTP query inspection (libinjection)
    ├── respond/
    │   ├── alerts/             alert list + Gmail SMTP e-mail
    │   ├── honeypot/           iptables redirect, Cowrie sessions, TTY replay
    │   └── ip_manager/         blocklist / whitelist (iptables DROP)
    ├── review/
    │   ├── attack_map/         IP geolocation + world map
    │   ├── attacker_profile/   per-IP timeline + AbuseIPDB reputation
    │   ├── mitre_attack/       MITRE ATT&CK technique mapping
    │   ├── reports/            HTML / PDF / Excel reports
    │   └── simulator/          interactive 3D attack walk-through (Three.js)
    ├── settings/               system status and configuration
    ├── shared/                 shared.html · .css · .js, security console
    └── aws_setup/              EC2, Cowrie and systemd setup scripts
        (each feature folder: routes.py + page.html + page.js)
```

Every page folder has the same three files: `page.html` (what the page looks like), `page.js` (fetches data and fills the page) and `routes.py` (the API that `page.js` calls). The table lists the extra files.

| Folder | Feature | Other files |
|---|---|---|
| `detect/live_monitor/` | **Captures live traffic.** Scapy reads packets, groups them into flows (one flow = one connection), computes 21 features, asks the model, and acts on the answer | `monitor.py` (capture + decisions), `feature_extractor.py` (flows + features) |
| `detect/ml_classifier/` | **The ML model.** Trains Random Forest (compared with Decision Tree and XGBoost) on CIC-IDS2017, tunes its hyperparameters (RandomizedSearchCV), compares class weights with SMOTE, computes ROC/AUC, trains a second attack-type model (Brute Force, DoS, Web Attack, … for MITRE ATT&CK), predicts Low/Medium/High, retrains with honeypot data | `train_model.py`, `predictor.py`, `retrain.py`, `data/` (dataset), `models/` (trained model) |
| `detect/explainable_ai/` | **Why the model decided.** Class probabilities and the features the model relied on, per IP | – |
| `detect/http_inspection/` | **Plaintext-HTTP SQL-injection detector** (application layer). Inspects HTTP query parameters on captured connections with the bundled `libinjection` parser and raises a separate **Web Attack** finding; it never changes the ML risk score and never redirects or blocks. Not a sidebar page: findings appear on Alerts, as pop-ups, in Attacker Profile and in Reports | `runtime.py`, `detector.py`, `stream.py`, `store.py`, `build_native.py` (one-time C build), `vendor/` (pinned parser source) |
| `respond/alerts/` | **Alerts and email.** The ML risk alert list and the separate HTTP **Web Attack** findings, plus email alerts (Gmail SMTP or Resend) for HIGH risk and Web Attacks | `email_sender.py` |
| `respond/honeypot/` | **Moves attackers into Cowrie** with an iptables rule; shows captured sessions (passwords tried, commands typed) | `honeypot_redirect.py` |
| `respond/ip_manager/` | **Blocklist and whitelist.** Whitelisted IPs are never sent to the honeypot | `ip_lists.py` |
| `review/attack_map/` | **Where attacks come from.** Looks up each IP's country/city (ip-api.com) for the world map | `geo_lookup.py` |
| `review/attacker_profile/` | **One attacker's full story.** For one source IP: risk, attack type, location, MITRE techniques and a timeline of detections, honeypot redirect, logins and every command; AbuseIPDB second opinion (API key in Settings → Notifications, results cached 24 h) | `profile.py`, `abuseipdb.py` |
| `review/mitre_attack/` | **MITRE ATT&CK mapping.** Maps ML detections (attack type from the attack-type model) and honeypot activity (logins, commands) to ATT&CK techniques: coverage matrix, unmapped commands, plus technique tags on Alerts and Honeypot sessions | `mitre_map.py` |
| `review/reports/` | **Reports for any period.** Pick a type (incident summary, traffic flows, alerts, honeypot sessions) and dates; view it on the page, download as PDF / HTML / formatted Excel (.xlsx), or email it (report attached). Spreadsheet exports are available for traffic, alerts and honeypot sessions; the summary uses PDF / HTML. Excel export uses the Python standard library; no additional package is required. Excel puts each flow feature in its own column and saves formatted cells and column widths. | `report_generator.py` |
| `settings/` | **System info and health** (CPU/memory/disk, capture status, module status) | – |
| `database/` | **Saved data.** The SQLite database `reconhive.db` (created automatically), `db.py` (creates the tables), `log_handler.py` (reads/writes flows, alerts, honeypot events) | `db.py`, `log_handler.py`, `reconhive.db` |
| `aws_setup/` | **Server setup.** One-time EC2 install, Cowrie install, run-at-boot service | `setup_ec2.sh`, `install_cowrie.sh`, `reconhive.service` |

---

## Running it

### On Windows (dashboard only)

```powershell
py -3.13 -m pip install -r requirements.txt
.\run.bat          # in PowerShell the .\ is required
```

Open **http://localhost:5000**. The dashboard opens, but **no traffic comes in**: live packet capture and the honeypot need Linux. The sidebar status shows that capture is not running.

**Demo data** (so every page has something to show, on Windows or on EC2):

```powershell
.\run.bat --demo           # add demo data, then start   (EC2: sudo ./run.sh --demo)
.\run.bat --clear-demo     # remove it again, then start (EC2: sudo ./run.sh --clear-demo)
```

The demo rows go into the normal database, `reconhive.db`, next to the real data, so live attacks you run during a demo appear alongside them. `src/database/demo_data.py` takes real CIC-IDS2017 flows (SSH/FTP brute force, DDoS, PortScan, normal traffic), gives them example internet source IPs and lets the trained model rate them, so the Low/Medium/High results are the model's own output. Honeypot redirects and alerts follow the same rules as live capture; the Cowrie sessions (passwords, commands) are made up. Demo rows are recognised by their source IPs: running `--demo` again replaces them with fresh ones (timestamps are reset to the last 7 days), and `--clear-demo` deletes them. Real data is never touched. The dashboard does not label them: they look like normal data. Once added they stay in the database, so a plain `.\run.bat` shows them too.

### On AWS EC2 (full system)

**1. Launch an instance:** Ubuntu Server 22.04 or 24.04, t3.small recommended, 16 GB+ disk.

**2. Security group (inbound rules):**

| Port | Source | Why |
|---|---|---|
| 22 (SSH) |**My IP only** | attackers must be able to reach it; flagged IPs are redirected to Cowrie |
| 5000 (dashboard) | **My IP only** | the dashboard has no login, so never open it to the world |

Don't open 2222; Cowrie is reached only through the port-22 redirect. Add your own IP to the **Whitelist** (IP Manager page) right away, so you never get redirected into the honeypot yourself.

**Management traffic is out of detection scope.** Dashboard traffic on port 5000 (browser polling every 3 s) is not captured
(`MONITOR_EXCLUDE_PORTS`, default `5000`); otherwise it looks like an HTTP flood to the model. This is safe only because the
security group allows 5000 from **My IP** alone: if you ever open it wider, attacks on port 5000 would not be detected.
**Whitelist = exempt from automatic mitigation, not from monitoring:** a whitelisted IP's flows are still classified and saved,
risky flows still get PCAP evidence and alerts, but it is never redirected to Cowrie or emailed about. Whitelisting an IP that is
already redirected removes its iptables rule immediately (and it is not re-applied after a restart).

**3. Upload and install** (PowerShell on your PC, in the folder that contains `FYP`):

The archive holds code + the trained model only. It never contains a database, PCAP evidence, the dataset, secrets or backups,
so uploading it can never overwrite the data on EC2.

```powershell
tar --exclude=FYP/.git --exclude=FYP/.venv --exclude=FYP/.vscode --exclude=__pycache__ --exclude=FYP/.env `
    --exclude=FYP/src/database/reconhive.db* --exclude=FYP/src/database/packet_captures `
    --exclude=FYP/src/detect/ml_classifier/data --exclude=FYP/src/detect/ml_classifier/backup `
    -czf fyp.tar.gz FYP
scp -i mykey.pem fyp.tar.gz ubuntu@<EC2-PUBLIC-IP>:~/
scp -i mykey.pem FYP/.env ubuntu@<EC2-PUBLIC-IP>:~/reconhive.env   # secrets: sent separately, first time only
ssh -i mykey.pem ubuntu@<EC2-PUBLIC-IP>
```

On EC2:

```bash
tar -xzf fyp.tar.gz && mv ~/reconhive.env ~/FYP/.env && cd ~/FYP
sudo bash src/aws_setup/setup_ec2.sh        # packages, /var/lib/reconhive, adds RECONHIVE_DB + PCAP_DIR to .env
sudo bash src/aws_setup/install_cowrie.sh   # Cowrie honeypot on port 2222
ip -br link                                 # find the network card name (often ens5)
```

The database is created automatically at the first start in `/var/lib/reconhive/reconhive.db`
(PCAP evidence in `/var/lib/reconhive/packet_captures/`), outside the code folder.

**4. Start:**

```bash
IFACE=ens5 sudo -E ./run.sh
```

Open `http://<EC2-PUBLIC-IP>:5000`.

**Updating the code later** (database, PCAP evidence and `.env` stay untouched):

```powershell
# on your PC: the same tar command as above, plus  --exclude=FYP/src/detect/ml_classifier/models
#   (keeps a model retrained on EC2; leave it out if you want to upload a newly trained model)
scp -i mykey.pem fyp.tar.gz ubuntu@<EC2-PUBLIC-IP>:~/
```

```bash
sudo systemctl stop reconhive 2>/dev/null; sudo bash ~/FYP/src/aws_setup/backup_db.sh   # stop + safe backup first
tar -xzf ~/fyp.tar.gz -C ~                                                               # replaces code only
sudo systemctl start reconhive 2>/dev/null || (cd ~/FYP && IFACE=ens5 sudo -E ./run.sh)
```

**Backups:** `sudo bash src/aws_setup/backup_db.sh` makes a consistent copy with SQLite's `.backup` (safe while
ReconHive runs), checks it, keeps the newest 14 in `/var/lib/reconhive/backups/` and leaves a download copy in
`/tmp/reconhive_latest.db`. Download it before terminating the instance:
`scp -i mykey.pem ubuntu@<EC2-PUBLIC-IP>:/tmp/reconhive_latest.db .`

**5. Optional: start automatically at boot.**

```bash
sudo cp src/aws_setup/reconhive.service /etc/systemd/system/
sudo nano /etc/systemd/system/reconhive.service   # check the paths and IFACE
sudo systemctl daemon-reload
sudo systemctl enable --now reconhive
journalctl -u reconhive -f                        # live logs
```

### Settings

In `src/config.py`, or as environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `IFACE` | `eth0` | network card to capture on |
| `MONITOR_EXCLUDE_PORTS` | `5000` (the dashboard port) | TCP ports not captured (management traffic); comma-separated |
| `COWRIE_LOG` | `/opt/cowrie/var/log/cowrie/cowrie.json` | Cowrie's JSON log |
| `KEEP_FLOWS_DAYS` | `30` | flows older than this are deleted from the database (`0` = keep forever) |
| `HTTP_INSPECTION_ENABLED` | `1` (on) | plaintext-HTTP SQLi detector; `0` turns it off |
| `HTTP_INSPECTION_PORTS` | `80,8080,8000,8888` | TCP ports inspected for HTTP query parameters |
| `PORT` | `5000` | dashboard port |
| `AWS_REGION` | `ap-southeast-5` (Malaysia) | shown on the dashboard; the attack map puts the server in Kuala Lumpur |

---

## How detection works

### 1. Packets → flows → features (`src/detect/live_monitor/`)

Packets are grouped into **flows**: all packets of one connection (IP:port ↔ IP:port), both directions. "Fwd" = from the side that started it (e.g. the attacker); "Bwd" = the replies. A flow ends on FIN/RST, after 5 s without packets, or after 120 s. Then its **21 features** are computed:

| Group | Features |
|---|---|
| Size | `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Total Length of Bwd Packets` |
| Packet sizes | `Fwd Packet Length Max/Min/Mean`, `Bwd Packet Length Max/Min/Mean`, `Min Packet Length`, `Max Packet Length` |
| Speed | `Flow Bytes/s`, `Flow Packets/s`, `Fwd Packets/s`, `Bwd Packets/s` |
| Timing | `Flow IAT Mean/Max/Min` (time between packets) |
| Direction | `Down/Up Ratio` |

These are **CIC-IDS2017 columns, computed exactly as the dataset defines them** (microseconds, per-second rates, payload bytes). Training data and live traffic therefore match.

**CIC-IDS2017 columns deliberately not used:**

| Columns | Reason |
|---|---|
| `SYN/FIN/RST/PSH/ACK Flag Count`, `Fwd PSH Flags` | CICFlowMeter bug: e.g. every PortScan flow has `SYN Flag Count = 0` although each one is a SYN |
| `Fwd/Bwd Header Length` | inconsistent values (CICFlowMeter bug) |
| `Packet Length Mean`, `Average Packet Size` | don't match their own definition in ~43% of rows |
| `Init_Win_bytes_forward/backward` | depend on the attack tool / OS, so the model would only recognise that tool |
| `Destination Port` | the model would memorise "port X = attack" from the 2017 lab network |

One quirk is kept on purpose: CICFlowMeter counted Ethernet padding (frames under 60 bytes) as payload, so an empty RST reply shows as 6 bytes. `cic_payload_len()` reproduces this.

### 2. Risk levels (`src/detect/ml_classifier/`)

Every decision comes from the model; there are no hand-written detection rules.

| Level | CIC-IDS2017 traffic | What the system does |
|---|---|---|
| Low | `BENIGN` | logged only |
| Medium | `PortScan`, `Infiltration` (reconnaissance) | alert (max once a minute per IP), keep watching |
| High | DoS, DDoS, SSH/FTP brute force, web attacks, bot, Heartbleed | after **3 HIGH flows within 60 s**: redirect to Cowrie + alert + email |

The 3-flow rule stops one misjudged flow from sending a normal user into the honeypot (`REDIRECT_AFTER_HIGH` in `src/detect/live_monitor/monitor.py`). Flows started by the server itself are not rated.

### 3. Honeypot (`src/respond/honeypot/`, Cowrie)

A redirected attacker gets this NAT rule:
`iptables -t nat -A PREROUTING -s <ip> -p tcp --dport 22 -j REDIRECT --to-port 2222`

Their next SSH connection lands in **Cowrie**, a fake Linux shell, instead of the real server. Every login attempt and command is written to Cowrie's JSON log and shown on the **Honeypot** page. **Release** there removes the rule.

Useful commands on EC2:

```bash
sudo bash ~/FYP/src/aws_setup/cowrie_ctl.sh status              # is Cowrie running? (also: start | stop | restart)
sudo iptables -t nat -L PREROUTING -n --line-numbers            # active redirect rules
ssh -p 2222 root@localhost                                      # try the honeypot yourself
```

---

## The ML model

### Dataset: CIC-IDS2017

Modern (2017) traffic from the Canadian Institute for Cybersecurity, with a dedicated `PortScan` class (reconnaissance) and SSH brute force (what the honeypot catches). It's in `src/detect/ml_classifier/data/cicids2017_csv/` (8 CSV files, 2.8 million flows). The original packet captures (5 daily PCAPs, ~52 GB) were used for offline re-extraction experiments only; they are **not** part of the running system and are kept out of the submitted code (download separately if needed, see below).

To download it again: go to https://www.unb.ca/cic/datasets/ids-2017.html, fill in the form, download **`MachineLearningCSV.zip`**, and copy the 8 CSV files from `MachineLearningCVE/` into `src/detect/ml_classifier/data/cicids2017_csv/`. The PCAPs are in `Dataset/CIC-IDS-2017/PCAPs/` on the same download site.

### Dataset: extra lab flows (verified)

`src/detect/ml_classifier/data/extra_dataset.csv` holds 218 flows captured in the project's own isolated VMware lab (Kali → Ubuntu): SSH password guessing (Brute Force), SQL injection (Web Attack), Heartbleed and benign SSH/HTTP/TLS controls. Every row has the same 21 features as CIC-IDS2017, plus `risk_label`, `attack_type`, a campaign-level `split` (train / val / test) and a sample `weight`. The fresh 14 Nov 2026 campaigns get weight 50 and the older SSH rows get weight 1. `train_model.py` fits only the **train** rows. The **val** and **test** rows come from different campaigns and are scored after training (expected vs predicted).

It was built by `offline/build_extra_dataset.py` from the project's own raw lab captures (kept locally, not part of the submitted code). The ready-to-use `extra_dataset.csv` **ships with the code**: unlike CIC-IDS2017 it cannot be re-downloaded, so `data/` ignores everything except this file. It is small (one lab), so its results are indicative only, not a claim of statistical generalisation.

### Training

From the project root (Linux: `python3` instead of `py -3.13`):

```powershell
py -3.13 src/detect/ml_classifier/train_model.py                   # 300,000-flow random sample
py -3.13 src/detect/ml_classifier/train_model.py --sample 1000000  # more data, slower
```

Results are identical every run (fixed random seed 42). Restart the dashboard afterwards. It saves to `src/detect/ml_classifier/models/`:

| File | What it is |
|---|---|
| `classifier.pkl` | the trained Random Forest |
| `scaler.pkl` | the StandardScaler (live features are scaled the same way) |
| `attack_classifier.pkl` | the attack-type model (for the MITRE ATT&CK mapping) |
| `eval_results.json` | metrics shown on the **ML Classifier** and **Explainable AI** pages |

#### Safe save, versioned backups and rollback

Training never overwrites the live model in place. Each run builds the new artifacts in a **temporary** directory and validates them (21 features, risk classes ⊆ {0,1,2}, matched scaler, smoke prediction). Only if that passes does it **snapshot the current production model into the next numbered backup** before swapping the new files in:

```
src/detect/ml_classifier/
├── models/            ← current production (classifier/scaler/attack/eval)
└── backup/
    ├── backup1/       ← a previous production version  (+ manifest.json with SHA256)
    ├── backup2/       ← older
    └── backup3/       ← …next free number each time; existing ones are never overwritten
```

- **Validation fails** → production is left untouched and **no** backup folder is created.
- **Promotion fails** mid-swap → the previous production artifacts are automatically restored from the backup just taken (no half-updated pair).
- **Success** → the temporary directory is deleted; the numbered backup stays.
- `backup/` is git-ignored (large `.pkl` snapshots, local only). Numbered backups are never renamed or auto-deleted.

Commands:

```powershell
# Train + promote (auto-creates the next numbered backup first):
py -3.13 src/detect/ml_classifier/train_model.py

# Evaluate only — validate a new model WITHOUT backing up or touching production:
py -3.13 src/detect/ml_classifier/train_model.py --stage-only                 # uses a temp dir (removed)
py -3.13 src/detect/ml_classifier/train_model.py --stage-only --stage-dir out # keeps artifacts in .\out

# Manually snapshot the current production model into the next numbered backup:
py -3.13 src/detect/ml_classifier/model_backup.py

# Roll back to a previous version (copies that backup's files over models/):
py -3.13 -c "import sys; sys.path.insert(0,'src'); from detect.ml_classifier import model_backup as mb; print(mb.restore_from_backup(r'src/detect/ml_classifier/backup/backup1', r'src/detect/ml_classifier/models'))"
```

### Three algorithms compared

Every run compares the three algorithms with **3-fold cross-validation on the training set** (`TUNE_FOLDS`); the held-out 25% test set is not used for this comparison. Only Random Forest is deployed (`FINAL_MODEL` in `train_model.py`). All use balanced class weights; ranked by macro F1.

| Algorithm | Settings | Accuracy | Precision | Recall | F1 (macro) |
|---|---|---|---|---|---|
| Decision Tree | depth 8 | 93.00% | 61.09% | 94.45% | 0.6619 |
| **Random Forest** (deployed) | 100 trees, depth 15 | **99.43%** | **91.66%** | **97.43%** | **0.9430** |
| XGBoost | 200 trees, depth 6, lr 0.1 | 99.39% | 90.82% | 98.05% | 0.9405 |

Random Forest has the highest cross-validation F1 and built-in feature importance, which the Explainable AI page uses. These are the current model's numbers — they change when you retrain, so the **ML Classifier** page always shows the live values.

### Retraining with honeypot data

Every rated flow is saved with its 21 features in the database (`flows` table). **ML Classifier → Retrain Now** (or auto-retrain):

1. Reads the Cowrie log. Every source IP in it is a **confirmed attacker**.
2. Takes that attacker's flows **that the model rated Low**. Those are missed attacks, so they are relabelled High. Flows already rated Medium/High keep their label.
3. Adds them to the same 300,000-flow CIC-IDS2017 sample used by `train_model.py`, retrains, and switches the running app to the new model.

To return to a clean model, run `train_model.py` again.

---

## Where data is stored

Everything is saved in one **SQLite** database file, created automatically when the app starts. Every new event is written immediately and it survives restarts. SQLite is built into Python, so there is no database server to install.

| | Database | PCAP evidence |
|---|---|---|
| Windows (local development) | `src/database/reconhive.db` (default) | `src/database/packet_captures/` |
| EC2 (set in `.env` by `setup_ec2.sh`) | `/var/lib/reconhive/reconhive.db` (`RECONHIVE_DB`) | `/var/lib/reconhive/packet_captures/` (`PCAP_DIR`) |

On EC2 the data is outside the code folder, so code updates never overwrite it. Reboot and stop/start keep it; **terminating the instance deletes it** (back up first).

| Table | Contents | Used by |
|---|---|---|
| `flows` | every flow rated by the model: time, IP, port, risk, confidence, the 21 features | Live Monitor, Explainable AI, Attack Map, Reports, retraining |
| `alerts` | Medium / High alerts | Alerts, Reports |
| `redirects` | IPs sent to the honeypot (active until released); re-applied to iptables at startup | Honeypot |
| `honeypot_events` | Cowrie logins, passwords tried, commands, copied from Cowrie's log every minute (Cowrie rotates its own log daily) | Honeypot, Reports, retraining |
| `ip_lists` | blocklist + whitelist | IP Manager |
| `notifications` | emails sent (time, type, success/failure) | Alerts |
| `settings` | email settings (incl. Resend API key: keep the file private), auto-retrain on/off | Alerts, Settings, ML Classifier |
| `retrain_history` | every retraining run: flows added, accuracy before → after | ML Classifier |

Flows older than `KEEP_FLOWS_DAYS` (default 30) are deleted automatically; all other tables are kept. Not in the database: the trained model (`detect/ml_classifier/models/*.pkl`), the dataset (`detect/ml_classifier/data/`) and Cowrie's own log.

**Getting the data off EC2:** run `sudo bash src/aws_setup/backup_db.sh` on EC2, then on your PC:

```bash
scp -i mykey.pem ubuntu@<EC2-PUBLIC-IP>:/tmp/reconhive_latest.db .
```

Open it with **DB Browser for SQLite** (free), or query it on EC2: `sudo sqlite3 /var/lib/reconhive/reconhive.db "SELECT * FROM alerts LIMIT 10;"`.
Don't copy `reconhive.db` directly while ReconHive runs: recent writes may still be in `reconhive.db-wal`; the backup script includes them.

---

## Live PCAP evidence

New live Medium/High flows retain the actual captured IPv4 packet bytes for download from the selected flow in Explainable AI. Alert details link to the exact triggering flow via Explain prediction. Both directions are buffered before classification. Low flows release their packet buffer. Old/demo flow features are never reconstructed as packets, so these records show **PCAP unavailable**. This adds evidence download only; there is no offline PCAP Replay page.

The files use PCAP LINKTYPE_RAW (IPv4, without Ethernet headers) and can be opened in Wireshark. SSH payloads remain encrypted; use Cowrie logs for login/command contents. Evidence is limited to 2,000 packets / 2 MB per flow, 32 MB of packet buffers globally, and 100 MB / 1,000 retained files. Limited captures are labelled **partial PCAP**. Captures expire after 30 days (`KEEP_SECONDS`); cleanup runs during capture and evidence access, and storage pressure evicts the oldest files first. Packet timestamps are capture times, whereas the database flow timestamp is classification time.

Default location: `src/database/packet_captures/` (next to the configured database). Set `PCAP_DIR` to change it or `PCAP_ENABLED=0` to disable recording, then restart. Storage errors do not prevent ML classification or response handling. Validate with `python tests/test_live_packet_evidence.py`.

## HTTP inspection (Web Attack detection)

A separate, application-layer check that runs alongside the ML model. As packets are captured, it reassembles **plaintext HTTP** on the inspection ports and passes each request's **query-string parameters** to the bundled `libinjection` parser (same engine many WAFs use). A suspected SQL injection is saved as a **Web Attack** finding — shown on **Alerts**, as a red pop-up, in **Attacker Profile** (HTTP evidence) and in **Reports** (`type=http`) — plus a rate-limited email (one per source IP per minute).

It is deliberately kept out of the ML pipeline: a Web Attack finding **does not change the flow's Low/Medium/High risk score, and never triggers a honeypot redirect or block.** It is extra evidence, not a response action (`automatic_actions: false`).

**What it inspects** (and what it does not):

| Inspected | Not inspected |
|---|---|
| Plaintext **HTTP** on ports `80, 8080, 8000, 8888` (`HTTP_INSPECTION_PORTS`) | **HTTPS / TLS** (encrypted — payload is opaque) |
| **GET query parameters** (`/search?q=…`) | **Request bodies** (POST form/JSON) |
| Connections the live monitor captures | Traffic on other ports, or anything not sniffed |

**Native parser build.** The parser is a small C library (`libinjection`) compiled once from the pinned, hash-checked source in `vendor/`. The compiled `native/` folder is git-ignored, so build it on each machine (a C compiler — `gcc` — is required):

```bash
PYTHONPATH=src python -m detect.http_inspection.build_native
```

Turn it off with `HTTP_INSPECTION_ENABLED=0`. Check its live state at `GET /api/http-inspection/status` (reports `state: ready | disabled | unavailable`, parser version, ports and counters). Capture or parser failures are isolated and never stop ML classification or containment. Validate with `python tests/test_http_inspection.py` (replay demo: `python tests/replay_http_inspection.py`).

## Cowrie original terminal replay

Replay automatically reads the TTY file associated with the selected session by
Cowrie's `cowrie.log.open` / `cowrie.log.closed` JSON events. It uses the original
server output bytes and recorded gaps, including banners, prompts, command output
and terminal control sequences, rendered with xterm.js. Input is not sent to any
shell. Pause, restart, 1x/2x/4x playback and separate terminal-channel selection
are supported. The recording can start after SSH authentication: it is not a
recording of the entire SSH connection or necessarily of failed login attempts.

On the Cowrie host, configure these paths if using non-default locations:

```text
COWRIE_LOG=/opt/cowrie/var/log/cowrie/cowrie.json
COWRIE_TTY_DIR=/opt/cowrie/var/lib/cowrie/tty
```

ReconHive must have read access to both paths; keep recording files private.
If Cowrie runs on another host/container, mount or copy the matching recordings
into the configured directory as well as providing the JSON log. No SSH file
transfer is performed by the replay feature. Restart ReconHive after changing
configuration; the new recording-index table is created automatically and
the JSON log is rescanned on startup. Existing demo sessions without recordings
use the clearly labelled **Event replay**, without an invented OS banner or
hostname. Missing, unreadable or malformed mapped recordings show an error.
Playback is limited to 8 MB / 100,000 TTY records and 16 terminal channels per
session. The terminal viewer currently loads its pinned xterm.js dependency from
jsDelivr, so the browser needs access to that CDN.

Format references: [Cowrie TTY writer](https://github.com/cowrie/cowrie/blob/main/src/cowrie/core/ttylog.py)
and [Cowrie playlog](https://github.com/cowrie/cowrie/blob/main/src/cowrie/scripts/playlog.py).
Validate the reader with `python tests/test_tty_recording.py` and the browser
playback with `python tests/preview_console_browser.py`.

## AbuseIPDB refresh settings

Settings > IP reputation controls new reputation checks independently of ML
retraining and dashboard refresh. Auto (default) checks an opened IP on demand
when its cached result is more than 24 hours old, or the report period changes.
There is no background job querying every known IP. Manual reuses saved results
until Refresh or Check all IPs is explicitly clicked. The latter checks IPs
without saved results. Integration Off prevents all new checks.

The selectable report periods are 30, 60 and 90 days (default 60), passed as
`maxAgeInDays` to the [AbuseIPDB check endpoint](https://docs.abuseipdb.com/#check-endpoint).
Existing cached results retain their actual report period until refreshed; the
report period controls returned report history, not the ML risk classification.
API keys remain in server configuration and are never included in settings
responses. Validate using `python tests/test_abuse_refresh_settings.py`.

The reputation threshold is independently configurable from 0 to 100 (whole
percentages, default 25). It flags cached scores at or above the selected value
and updates profile summaries and statistics without querying the provider again.
It does not alter ML risk, change the provider score, or trigger firewall actions.
The default is an application preference, not a validated optimal cutoff.

## Limitations

- **Some false positives.** The risk model reaches 99.49% accuracy, but a few benign flows are still rated Medium/High — 324 of 62,381 (0.52%) on the CIC test set — which can raise unnecessary alerts.
- **Small lab test set.** Only 56 lab flows are held out for testing, so the lab results are indicative and small differences should not be over-interpreted.
- **Honeypot is SSH-only.** The Cowrie honeypot redirects and monitors SSH activity only; other services (HTTP, FTP) are not covered, limiting the range of attacker interactions captured.
- **Timestamps aren't shown consistently.** The underlying data keeps sub-second precision, but only the Live Monitor displays milliseconds; Alerts and the Honeypot view show seconds only, which can hinder correlating closely spaced events.
