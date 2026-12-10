# NetSentinel — Hybrid Network Intrusion Detection System

NetSentinel is a real-time hybrid Network Intrusion Detection System (NIDS) for Windows 10/11 built with **FastAPI**, **SQLite**, **Chart.js**, **Tailwind CSS**, and a dual-path detection pipeline combining:

1. **CUSTOM Engine:** Real-time Python sliding-window detectors (`PORT_SCAN`, `SYN_FLOOD_PATTERN`, `ICMP_ANOMALY`, `BRUTE_FORCE_AUTH`, `DNS_ANOMALY`).
2. **SURICATA Engine:** Background `eve.json` tailer normalizing Suricata SID alerts (`Critical`, `High`, `Medium`, `Low`).

## Quick Start

```powershell
python main.py --host 127.0.0.1 --port 8000
```

Then open `http://127.0.0.1:8000` in your browser.

### Optional Live Windows Packet Capture (Npcap + Scapy)

By default, NetSentinel runs in **Simulation** mode so you can immediately explore live telemetry, protocol distributions, and controlled threat simulation without requiring Administrator elevation.

To enable live wire capture on Windows 10/11:
1. Ensure [Npcap](https://npcap.com/) is installed.
2. Install dependencies: `pip install -r requirements.txt`
3. Run your terminal as **Administrator**, then switch **Capture Mode** to `Live` or `Auto` in **System Settings**.

## Running Tests

```powershell
python -m unittest discover -s tests -v
```
