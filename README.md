# NetSentinel — Hybrid Network Intrusion Detection System

NetSentinel (`v1.0.0`) is a real-time hybrid Network Intrusion Detection System (NIDS) designed for Windows 10/11. Built with **FastAPI**, **SQLite**, **Scapy**, **Chart.js**, and **Tailwind CSS**, it combines behavioral sliding-window anomaly detection with Suricata signature ingestion in a unified web dashboard.

## Architecture & Detection Engines

NetSentinel runs a dual-path detection pipeline backed by a WebSocket telemetry hub (`/ws/telemetry`) and persistent SQLite storage (`WAL` mode):

1. **CUSTOM Engine (`netsentinel/detectors.py`)**  
   Evaluates every ingested packet against real-time Python sliding-window detectors with configurable thresholds, time windows, severities, and cooldowns:
   - `PORT_SCAN` — Single source probing many unique destination ports
   - `SYN_FLOOD_PATTERN` — High-rate TCP SYN-only frames (`S` without `A`) targeting a host/port
   - `ICMP_ANOMALY` — Abnormal ICMP echo request bursts
   - `BRUTE_FORCE_AUTH` — Repeated TCP connection attempts to authentication/remote-access ports (`21`, `22`, `23`, `445`, `3389`)
   - `DNS_ANOMALY` — High-frequency DNS query bursts

2. **SURICATA Engine (`netsentinel/suricata.py`)**  
   A background tailer polls Suricata's `eve.json` (default: `data/suricata_eve.json`) every `0.5s`, handles log rotation/truncation, and normalizes `event_type: "alert"` records into NetSentinel alerts (`SID <signature_id>`), mapping Suricata numeric severities (`<=1` → `Critical`, `2` → `High`, `3` → `Medium`, `>=4` → `Low`).

## Key Features

- **Dual-Mode Packet Capture (`netsentinel/capture.py`):**
  - **Simulation (default):** Generates realistic baseline network traffic (`TCP`, `UDP`, `DNS`, `ICMP`, `Other`) and periodic anomaly bursts immediately without requiring Administrator elevation.
  - **Live (Npcap + Scapy):** Captures live wire traffic from Windows network interfaces enumerated via `psutil`.
  - **Auto:** Attempts live Npcap/Scapy capture and automatically falls back to Simulation mode if unavailable.
- **5-View Web Dashboard (`static/index.html`, `static/app.js`, `static/tailwind-config.js`):**
  - **Overview:** KPI cards (packets/volume, hybrid alert totals, dual-path engine health), live throughput chart (`1m`, `5m`, `15m`), protocol distribution chart, and recent normalized alerts.
  - **Live Traffic:** Rolling packet ring buffer (default capacity: `300` frames) with protocol chips, text search, view freeze toggle, and Top Source IPs.
  - **Threat Detection:** **Controlled Threat Simulation Lab** (`port_scan`, `syn_flood`, `icmp_burst`, `brute_force`, `suricata_eve`), live rule configuration, and Suricata EVE pipeline status.
  - **Alert History:** Searchable, filterable SQLite alert log (`ALT-XXXX` IDs) with individual/bulk acknowledgement and CSV export.
  - **System Settings:** Capture mode, auto-start toggle, light/dark dashboard theme, Suricata EVE path/toggle, alert retention days, expired alert purging, and full alert clearing.
- **Persistent Configuration & Storage:** Runtime settings and rule tuning are persisted in `data/netsentinel_config.json`, and alerts are stored in `data/netsentinel.db`.

## Quick Start

### 1. Install Dependencies

```powershell
pip install -r requirements.txt
```

### 2. Launch NetSentinel

```powershell
python main.py --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in your browser.

### Optional: Live Windows Packet Capture (Npcap + Scapy)

By default, NetSentinel starts in **Simulation** mode so you can explore live telemetry and threat simulations without elevated privileges.

To enable live wire capture on Windows 10/11:
1. Install [Npcap](https://npcap.com/) (WinPcap API-compatible mode recommended).
2. Ensure Python dependencies are installed: `pip install -r requirements.txt`
3. Open a terminal as **Administrator** and start NetSentinel.
4. Select your network adapter in the header (or leave on `Auto-detect active adapter`) and switch **Capture Mode** to `Live` or `Auto` in **System Settings**.

## Default Custom Detection Rules

| Rule ID | Name | Protocol | Default Severity | Default Threshold | Window | Cooldown |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `PORT_SCAN` | TCP Port Scan | `TCP` | `High` | `15` unique dst ports | `10s` | `8s` |
| `SYN_FLOOD_PATTERN` | TCP SYN Flood Pattern | `TCP` | `Critical` | `100` SYN-only frames | `10s` | `8s` |
| `ICMP_ANOMALY` | ICMP Echo Burst | `ICMP` | `Medium` | `50` packets | `5s` | `8s` |
| `BRUTE_FORCE_AUTH` | Auth Service Brute Force | `TCP` | `High` | `20` attempts (ports 21, 22, 23, 445, 3389) | `15s` | `10s` |
| `DNS_ANOMALY` | Suspicious DNS Burst | `DNS` | `Medium` | `80` queries | `10s` | `10s` |

All rule thresholds, window durations, severities, and enabled states can be modified at runtime in the **Threat Detection** view or via `PATCH /api/rules/{rule_id}`.

## Security Hardening & Environment Variables

NetSentinel includes built-in safeguards for local and controlled network deployments:

- **CSRF, Origin & Host Validation:** Mutating endpoints (`POST`, `PUT`, `PATCH`, `DELETE`) and `/ws/telemetry` enforce same-origin `Origin`/`Referer`/`Sec-Fetch-Site` checks, a `SameSite=Strict` double-submit CSRF token (`netsentinel_csrf` cookie + `X-CSRF-Token` header), and `Host` header validation against loopback hosts.
- **Security Headers & Strict CSP:** Responses set `Content-Security-Policy` (no inline scripts), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, and `Cache-Control: no-store` on `/api/*`.
- **Path & Input Safety:** `suricata_eve_path` is restricted to `data/` (or `C:\Program Files\Suricata\log` for tailing) with `.json`/`.jsonl` validation; simulated EVE injection writes only inside `data/`; CSV exports neutralize spreadsheet formulas; SQLite `LIKE` queries escape wildcards; and detector/EVE buffers are memory-bounded.
- **Optional Non-Loopback Access Controls:**
  - `NETSENTINEL_API_TOKEN`: When set, requires `Authorization: Bearer <token>` or `X-API-Key: <token>` on `/api/*` and `/ws/telemetry`.
  - `NETSENTINEL_ALLOWED_HOSTS`: Comma-separated list of additional allowed `Host` header hostnames beyond loopback (`127.0.0.1`, `localhost`, `::1`).

## API & WebSocket Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the NetSentinel web dashboard |
| `GET` | `/api/health` | Health and subsystem status (`capture`, `suricata`, `db`) |
| `GET` | `/api/adapters` | Lists available network interfaces and IPv4/link status |
| `POST` | `/api/capture/start` | Starts capture with optional `adapter` and `mode` |
| `POST` | `/api/capture/stop` | Stops active packet capture |
| `GET` | `/api/overview?window=1m\|5m\|15m` | Returns KPIs, throughput series, protocol breakdown, top talkers, and recent alerts |
| `GET` | `/api/traffic` | Returns filtered recent packets (`protocol`, `search`, `limit`) and top talkers |
| `GET` | `/api/alerts` | Queries SQLite alerts (`source`, `severity`, `status`, `search`, `limit`, `offset`) |
| `POST` | `/api/alerts/{alert_id}/ack` | Marks a single alert as `Acknowledged` |
| `POST` | `/api/alerts/ack-all` | Marks all `Open` alerts as `Acknowledged` |
| `DELETE` | `/api/alerts` | Deletes all stored alerts |
| `GET` | `/api/alerts/export` | Downloads matching alerts as `netsentinel_alerts.csv` |
| `GET` | `/api/rules` | Lists custom rules and Suricata engine status |
| `PATCH` | `/api/rules/{rule_id}` | Updates `enabled`, `threshold`, `window_seconds`, or `severity` |
| `POST` | `/api/simulate/{scenario}` | Injects a test scenario (`port_scan`, `syn_flood`, `icmp_burst`, `brute_force`, `suricata_eve`) |
| `GET` | `/api/settings` | Retrieves persisted application settings |
| `PUT` | `/api/settings` | Updates and persists application settings |
| `POST` | `/api/settings/purge` | Purges alerts older than `retention_days` |
| `WS` | `/ws/telemetry` | Streams live `telemetry` snapshots (1s interval) and immediate `alert` events |

## Project Structure

```text
NIDS/
├── main.py                       # CLI entrypoint (--host, --port)
├── requirements.txt              # Python dependencies
├── data/
│   ├── netsentinel.db            # SQLite alert database (created/seeded on startup)
│   ├── netsentinel_config.json   # Persisted settings and rule configurations
│   └── suricata_eve.json         # Default Suricata EVE JSON log target
├── netsentinel/
│   ├── __init__.py               # Package version
│   ├── app.py                    # FastAPI app, REST routes, and WebSocket hub
│   ├── capture.py                # Adapter discovery, Scapy/Npcap capture, and simulator
│   ├── config.py                 # AppConfig, RuleConfig, and JSON persistence
│   ├── db.py                     # Thread-safe SQLite database wrapper & CSV exporter
│   ├── detectors.py              # Sliding-window detectors and telemetry engine
│   └── suricata.py               # Suricata eve.json tailer and alert normalizer
├── static/
│   ├── index.html                # Tailwind CSS dashboard UI
│   ├── tailwind-config.js        # Externalized Tailwind theme configuration
│   └── app.js                    # WebSocket client, Chart.js charts, and UI logic
└── tests/
    └── test_netsentinel.py       # Unit, FastAPI, and security hardening tests
```

## Running Tests

Run the 10-test suite (requires `httpx` for FastAPI endpoint and security tests):

```powershell
python -m unittest discover -s tests -v
```
