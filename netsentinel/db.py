"""SQLite persistence layer for NetSentinel alerts and telemetry snapshots."""

from __future__ import annotations

import csv
import io
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def utc_now_iso() -> str:
    """Return current UTC ISO timestamp string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_hms(iso_ts: Optional[str] = None) -> str:
    """Format an ISO timestamp into HH:MM:SS for UI display."""
    if not iso_ts:
        return datetime.now().strftime("%H:%M:%S")
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        return dt.astimezone().strftime("%H:%M:%S")
    except ValueError:
        return iso_ts[-8:]


def _sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection in exported CSV cells."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def _escape_like(term: str) -> str:
    """Escape SQLite LIKE wildcards so user input is matched literally."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class Database:
    """Thread-safe SQLite store for normalized hybrid alerts."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            with closing(self._connect()) as conn, conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        alert_code TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        source TEXT NOT NULL,
                        protocol TEXT NOT NULL,
                        src_ip TEXT NOT NULL,
                        src_port INTEGER,
                        dst_ip TEXT NOT NULL,
                        dst_port INTEGER,
                        rule_id TEXT NOT NULL,
                        description TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'Open',
                        raw_metadata TEXT DEFAULT '{}'
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at DESC)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_alerts_source ON alerts(source)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)"
                )

    def insert_alert(
        self,
        *,
        severity: str,
        source: str,
        protocol: str,
        src_ip: str,
        dst_ip: str,
        rule_id: str,
        description: str,
        src_port: Optional[int] = None,
        dst_port: Optional[int] = None,
        created_at: Optional[str] = None,
        raw_metadata: str = "{}",
    ) -> Dict[str, Any]:
        """Insert a normalized alert and assign a sequential ALT-XXXX code."""
        ts = created_at or utc_now_iso()
        with self._lock:
            with closing(self._connect()) as conn, conn:
                cur = conn.execute(
                    """
                    INSERT INTO alerts (
                        alert_code, created_at, severity, source, protocol,
                        src_ip, src_port, dst_ip, dst_port, rule_id, description,
                        status, raw_metadata
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?)
                    """,
                    (
                        "ALT-0000",
                        ts,
                        severity,
                        source,
                        protocol,
                        src_ip,
                        src_port,
                        dst_ip,
                        dst_port,
                        rule_id,
                        description,
                        raw_metadata,
                    ),
                )
                row_id = cur.lastrowid
                code = f"ALT-{int(row_id):04d}"
                conn.execute("UPDATE alerts SET alert_code = ? WHERE id = ?", (code, row_id))
                row = conn.execute("SELECT * FROM alerts WHERE id = ?", (row_id,)).fetchone()
                return self._row_to_dict(row)

    def list_alerts(
        self,
        *,
        source: str = "ALL",
        severity: str = "ALL",
        status: str = "ALL",
        search: str = "",
        limit: int = 100,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """Query normalized alerts with optional filters."""
        clauses: List[str] = []
        params: List[Any] = []

        if source and source.upper() != "ALL":
            clauses.append("UPPER(source) = ?")
            params.append(source.upper())
        if severity and severity.upper() != "ALL":
            clauses.append("LOWER(severity) = ?")
            params.append(severity.lower())
        if status and status.upper() != "ALL":
            clauses.append("LOWER(status) = ?")
            params.append(status.lower())
        if search:
            cleaned = search.strip()[:200]
            if cleaned:
                like = f"%{_escape_like(cleaned)}%"
                clauses.append(
                    "(alert_code LIKE ? ESCAPE '\\' OR src_ip LIKE ? ESCAPE '\\' OR dst_ip LIKE ? ESCAPE '\\' OR rule_id LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\')"
                )
                params.extend([like, like, like, like, like])

        limit = max(1, min(5000, int(limit)))
        offset = max(0, int(offset))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM alerts {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self._lock:
            with closing(self._connect()) as conn:
                rows = conn.execute(sql, params).fetchall()
                return [self._row_to_dict(r) for r in rows]

    def get_alert_summary(self) -> Dict[str, Any]:
        """Return aggregate counts across severity, source, and status."""
        with self._lock:
            with closing(self._connect()) as conn:
                total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
                open_count = conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE status = 'Open'"
                ).fetchone()[0]
                sev_rows = conn.execute(
                    "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
                ).fetchall()
                src_rows = conn.execute(
                    "SELECT source, COUNT(*) AS cnt FROM alerts GROUP BY source"
                ).fetchall()

        by_severity = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for r in sev_rows:
            if r["severity"] in by_severity:
                by_severity[r["severity"]] = r["cnt"]

        by_source = {"CUSTOM": 0, "SURICATA": 0}
        for r in src_rows:
            if r["source"] in by_source:
                by_source[r["source"]] = r["cnt"]

        return {
            "total": total,
            "open": open_count,
            "by_severity": by_severity,
            "by_source": by_source,
        }

    def acknowledge_alert(self, alert_id: int) -> Optional[Dict[str, Any]]:
        """Mark an alert as Acknowledged."""
        with self._lock:
            with closing(self._connect()) as conn, conn:
                conn.execute(
                    "UPDATE alerts SET status = 'Acknowledged' WHERE id = ?",
                    (alert_id,),
                )
                row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                return self._row_to_dict(row) if row else None

    def acknowledge_all(self) -> int:
        """Mark all open alerts as Acknowledged."""
        with self._lock:
            with closing(self._connect()) as conn, conn:
                cur = conn.execute(
                    "UPDATE alerts SET status = 'Acknowledged' WHERE status = 'Open'"
                )
                return cur.rowcount

    def purge_older_than(self, days: int) -> int:
        """Delete alerts older than the specified retention days."""
        safe_days = max(1, min(3650, int(days)))
        cutoff = (datetime.now(timezone.utc) - timedelta(days=safe_days)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        with self._lock:
            with closing(self._connect()) as conn, conn:
                cur = conn.execute("DELETE FROM alerts WHERE created_at < ?", (cutoff,))
                return cur.rowcount

    def clear_alerts(self) -> int:
        """Delete all stored alerts."""
        with self._lock:
            with closing(self._connect()) as conn, conn:
                cur = conn.execute("DELETE FROM alerts")
                return cur.rowcount

    def export_csv(self, source: str = "ALL", severity: str = "ALL") -> str:
        """Export matching alerts as CSV text."""
        alerts = self.list_alerts(source=source, severity=severity, limit=5000)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "Alert ID",
                "Timestamp (UTC)",
                "Severity",
                "Source",
                "Protocol",
                "Source IP",
                "Source Port",
                "Destination IP",
                "Destination Port",
                "Rule / Signature",
                "Status",
                "Description",
            ]
        )
        for a in alerts:
            writer.writerow(
                [
                    _sanitize_csv_cell(a["alert_code"]),
                    _sanitize_csv_cell(a["created_at"]),
                    _sanitize_csv_cell(a["severity"]),
                    _sanitize_csv_cell(a["source"]),
                    _sanitize_csv_cell(a["protocol"]),
                    _sanitize_csv_cell(a["src_ip"]),
                    _sanitize_csv_cell(a["src_port"] or ""),
                    _sanitize_csv_cell(a["dst_ip"]),
                    _sanitize_csv_cell(a["dst_port"] or ""),
                    _sanitize_csv_cell(a["rule_id"]),
                    _sanitize_csv_cell(a["status"]),
                    _sanitize_csv_cell(a["description"]),
                ]
            )
        return buf.getvalue()

    def seed_initial_alerts_if_empty(self) -> None:
        """Seed realistic baseline alerts once on fresh startup so the UI is immediately informative."""
        with self._lock:
            with closing(self._connect()) as conn:
                count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        if count > 0:
            return

        now = datetime.now(timezone.utc)
        samples = [
            (
                now - timedelta(minutes=14),
                "Low",
                "SURICATA",
                "UDP",
                "192.168.1.12",
                5353,
                "224.0.0.251",
                5353,
                "SID 2101417",
                "Unsolicited mDNS multicast service discovery",
            ),
            (
                now - timedelta(minutes=11),
                "High",
                "SURICATA",
                "DNS",
                "185.220.101.4",
                53,
                "192.168.1.42",
                53,
                "SID 2027865",
                "ET DNS Query to suspicious .top C2 domain",
            ),
            (
                now - timedelta(minutes=8),
                "Medium",
                "CUSTOM",
                "ICMP",
                "192.168.1.77",
                None,
                "192.168.1.42",
                None,
                "ICMP_ANOMALY",
                "ICMP Echo burst: 68 requests in 5s exceeding threshold (50)",
            ),
            (
                now - timedelta(minutes=5),
                "Critical",
                "SURICATA",
                "TCP",
                "45.33.32.156",
                51920,
                "192.168.1.42",
                443,
                "SID 2009582",
                "ET SCAN Nmap Scripting Engine User-Agent detected",
            ),
            (
                now - timedelta(minutes=3),
                "Critical",
                "CUSTOM",
                "TCP",
                "10.0.4.88",
                49812,
                "192.168.1.42",
                80,
                "SYN_FLOOD_PATTERN",
                "TCP SYN Flood: 142 SYN-only frames in 10s window (>=100)",
            ),
            (
                now - timedelta(minutes=1),
                "High",
                "CUSTOM",
                "TCP",
                "192.168.1.105",
                54102,
                "192.168.1.42",
                None,
                "PORT_SCAN",
                "TCP Port Scan: 24 unique destination ports probed in 6.2s",
            ),
        ]
        for ts, sev, src, proto, sip, sport, dip, dport, rule_id, desc in samples:
            self.insert_alert(
                severity=sev,
                source=src,
                protocol=proto,
                src_ip=sip,
                src_port=sport,
                dst_ip=dip,
                dst_port=dport,
                rule_id=rule_id,
                description=desc,
                created_at=ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": row["id"],
            "alert_code": row["alert_code"],
            "created_at": row["created_at"],
            "time_hms": local_hms(row["created_at"]),
            "severity": row["severity"],
            "source": row["source"],
            "protocol": row["protocol"],
            "src_ip": row["src_ip"],
            "src_port": row["src_port"],
            "dst_ip": row["dst_ip"],
            "dst_port": row["dst_port"],
            "rule_id": row["rule_id"],
            "description": row["description"],
            "status": row["status"],
        }
