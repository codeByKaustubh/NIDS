"""Suricata EVE JSON tailer and alert normalizer."""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional


MAX_EVE_LINE_BYTES = 16384
MAX_EVE_LINES_PER_POLL = 2000


def _normalize_port(val: object) -> Optional[int]:
    if isinstance(val, bool) or val is None:
        return None
    try:
        port = int(val)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def map_suricata_severity(sev_num: Optional[int]) -> str:
    """Normalize Suricata numeric severity (1=highest) into NetSentinel labels."""
    if sev_num is None:
        return "Medium"
    if sev_num <= 1:
        return "Critical"
    if sev_num == 2:
        return "High"
    if sev_num == 3:
        return "Medium"
    return "Low"


def parse_eve_line(line: str) -> Optional[dict]:
    """Parse one Suricata EVE JSON line and return a normalized alert dict if it is an alert."""
    line = line.strip()
    if not line or len(line) > MAX_EVE_LINE_BYTES:
        return None
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return None

    if not isinstance(record, dict) or record.get("event_type") != "alert":
        return None

    alert_info = record.get("alert")
    if not isinstance(alert_info, dict):
        alert_info = {}
    sid = alert_info.get("signature_id")
    signature = str(alert_info.get("signature") or "Suricata Signature Match")[:256]
    category = str(alert_info.get("category") or "")[:128]
    raw_sev = alert_info.get("severity")
    try:
        sev_int = int(raw_sev) if raw_sev is not None else None
    except (TypeError, ValueError):
        sev_int = None
    sev_label = map_suricata_severity(sev_int)

    proto = str(record.get("proto") or "TCP").upper()[:16]
    app_proto = str(record.get("app_proto") or "").upper()[:16]
    if app_proto == "DNS":
        proto = "DNS"

    ts = record.get("timestamp")
    created_at: Optional[str] = None
    if isinstance(ts, str) and ts:
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            created_at = dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            created_at = None

    rule_id = f"SID {int(sid)}" if isinstance(sid, int) else "SURICATA_SIG"
    desc = signature if not category else f"{signature} ({category})"

    return {
        "severity": sev_label,
        "source": "SURICATA",
        "protocol": proto,
        "src_ip": str(record.get("src_ip") or "0.0.0.0")[:64],
        "src_port": _normalize_port(record.get("src_port")),
        "dst_ip": str(record.get("dest_ip") or record.get("dst_ip") or "0.0.0.0")[:64],
        "dst_port": _normalize_port(record.get("dest_port") or record.get("dst_port")),
        "rule_id": rule_id,
        "description": desc,
        "created_at": created_at,
        "raw_metadata": line[:4096],
    }


def append_eve_event(eve_path: Path, event: dict) -> None:
    """Append a Suricata EVE JSON line to eve_path (used for controlled simulation/testing)."""
    eve_path.parent.mkdir(parents=True, exist_ok=True)
    with eve_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event) + "\n")


class SuricataTailer:
    """Background worker that tails Suricata's eve.json and emits normalized alerts."""

    def __init__(
        self,
        eve_path: Path,
        on_alert: Callable[[dict], None],
        enabled: bool = True,
        poll_interval: float = 0.5,
    ) -> None:
        self.eve_path = eve_path
        self.on_alert = on_alert
        self.enabled = enabled
        self.poll_interval = poll_interval

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._offset: int = 0
        self.events_processed: int = 0
        self.last_event_ts: Optional[str] = None
        self.status_text: str = "IDLE"

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        if self.eve_path.exists():
            # Start tailing from EOF so old historical lines aren't duplicated on restart
            self._offset = self.eve_path.stat().st_size
        else:
            self._offset = 0
        self._thread = threading.Thread(
            target=self._run, name="SuricataEveTailer", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self.status_text = "STOPPED"

    def configure(self, eve_path: Path, enabled: bool) -> None:
        with self._lock:
            changed = eve_path != self.eve_path
            self.eve_path = eve_path
            self.enabled = enabled
            if changed:
                self._offset = eve_path.stat().st_size if eve_path.exists() else 0

    def get_status(self) -> dict:
        with self._lock:
            exists = self.eve_path.exists()
            return {
                "enabled": self.enabled,
                "eve_path": str(self.eve_path),
                "file_exists": exists,
                "status": "TAILING" if (self.enabled and exists) else ("STANDBY" if self.enabled else "DISABLED"),
                "events_processed": self.events_processed,
                "last_event_ts": self.last_event_ts,
            }

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._poll_once()
            except Exception:
                pass
            self._stop_event.wait(self.poll_interval)

    def _poll_once(self) -> None:
        with self._lock:
            if not self.enabled:
                self.status_text = "DISABLED"
                return
            path = self.eve_path
            if not path.exists():
                self.status_text = "WAITING_FOR_FILE"
                return

            size = path.stat().st_size
            if size < self._offset:
                # Log rotated or truncated
                self._offset = 0

            if size == self._offset:
                self.status_text = "TAILING"
                return

            lines = []
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(self._offset)
                for _ in range(MAX_EVE_LINES_PER_POLL):
                    line = fh.readline(MAX_EVE_LINE_BYTES + 1)
                    if not line:
                        break
                    if len(line) > MAX_EVE_LINE_BYTES:
                        # Discard rest of oversized line without buffering it
                        while line and not line.endswith("\n"):
                            line = fh.readline(MAX_EVE_LINE_BYTES)
                        continue
                    lines.append(line)
                self._offset = fh.tell()
            self.status_text = "TAILING"

        for line in lines:
            parsed = parse_eve_line(line)
            if parsed:
                self.events_processed += 1
                self.last_event_ts = parsed.get("created_at")
                self.on_alert(parsed)
