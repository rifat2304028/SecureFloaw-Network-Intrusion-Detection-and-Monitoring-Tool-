# SecureFlow – Network Intrusion Detection and Monitoring Tool
Dept. of Cyber Security Engineering, University of Frontier Technology, Bangladesh

Python (Scapy, Flask, SQLite, Pandas) + HTML/CSS/JS dashboard.

## Setup (Windows, D: drive friendly)
```
python -m venv venv
venv\Scripts\activate
pip install --no-cache-dir -r requirements.txt
python app.py            # open http://127.0.0.1:5000
```
Live capture: install Npcap and run the terminal as Administrator (Linux/macOS: `sudo`).
Only monitor networks you are authorised to monitor.

## Features
| # | Feature | Where |
|---|---|---|
| 1 | Dashboard | Dashboard tab (stat cards, charts, latest alerts) |
| 2 | Live Monitoring | Start Live / Stop buttons (top bar) |
| 3 | Network Interface Selection | Interface drop-down (top bar) |
| 4 | Packet Analysis | Packet Analysis tab – TCP, UDP, ICMP, DNS, ARP, flags, ports |
| 5 | Port Scan Detection | `detector.py` (SYN scan, NULL scan, XMAS scan) |
| 6 | Repeated Connection Detection | `detector.py` |
| 7 | High Connection Rate Detection | `detector.py` (+ ICMP flood) |
| 8 | Alert Management | Alerts tab – Acknowledge / Resolve / Delete, filter by severity & status |
| 9 | Traffic Analytics | Traffic Analytics tab – top source/destination IPs, ports, protocols |
| 10 | PCAP Analysis | PCAP tab – upload .pcap/.pcapng |
| 11 | PCAP History | PCAP tab – past runs, view alerts per run, delete |
| 12 | Visualization | Line chart (packets/sec), protocol donut, bar charts |
| 13 | Report Generation | Export CSV (respects filters) |
| 14 | Rule Configuration | Rule Configuration tab → saved to `config.json`, applied instantly |
| 15 | Database | SQLite `secureflow.db` (alerts, runs) |
| 16 | Logging | `logs/secureflow.log`, `logs/error.log` (rotating) + Logs tab |
| 17 | Testing | `pytest` unit + integration tests in `tests/` |

## Run tests
```
python -m pytest -v
```
`tests/test_detector.py`, `test_database.py`, `test_config.py` are unit tests; `test_app.py` is an end-to-end
integration test (uploads a generated PCAP through the API and checks alerts, history, CSV, config).

## Lab evaluation (detection rate, false positives, delay)
```
python tools/lab_test.py     # creates test_lab.pcap and prints metrics
```

## Structure
```
app.py  capture.py  detector.py  database.py  config.py  logger.py
templates/index.html  tests/  tools/lab_test.py  uploads/ (analysed PCAPs)  logs/
```
