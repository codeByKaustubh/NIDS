"""FastAPI web application and WebSocket telemetry hub for NetSentinel."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__
from .capture import CaptureManager, list_network_adapters
from .config import (
    CONFIG_PATH,
    DB_PATH,
    AppConfig,
    load_config,
    save_config,
)
from .db import Database
from .detectors import TelemetryEngine
from .suricata import SuricataTailer

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


class CaptureStartRequest(BaseModel):
    adapter: Optional[str] = None
    mode: Optional[str] = None


class RuleUpdateRequest(BaseModel):
    enabled: Optional[bool] = None
    threshold: Optional[int] = None
    window_seconds: Optional[int] = None
    severity: Optional[str] = None


class SettingsUpdateRequest(BaseModel):
    capture_mode: Optional[str] = None
    selected_adapter: Optional[str] = None
    suricata_eve_path: Optional[str] = None
    suricata_enabled: Optional[bool] = None
    retention_days: Optional[int] = None
    auto_start_capture: Optional[bool] = None
    theme: Optional[str] = None


class NetSentinelRuntime:
    """Holds all live NetSentinel subsystems and WebSocket connections."""

    def __init__(self, config_path: Path = CONFIG_PATH, db_path: Path = DB_PATH) -> None:
        self.config_path = config_path
        self.config: AppConfig = load_config(config_path)
        self.db = Database(db_path)
        self.db.seed_initial_alerts_if_empty()

        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.ws_clients: Set[WebSocket] = set()
        self._ws_lock = asyncio.Lock()

        self.telemetry = TelemetryEngine(
            rules=self.config.rules,
            max_packet_buffer=self.config.max_packet_buffer,
            on_alert=self._handle_new_alert,
        )
        self.suricata = SuricataTailer(
            eve_path=Path(self.config.suricata_eve_path),
            on_alert=self._handle_new_alert,
            enabled=self.config.suricata_enabled,
        )
        self.capture = CaptureManager(
            telemetry=self.telemetry,
            eve_path=Path(self.config.suricata_eve_path),
            mode=self.config.capture_mode,
            selected_adapter=self.config.selected_adapter,
        )
        self._broadcaster_task: Optional[asyncio.Task] = None

    def _handle_new_alert(self, alert_data: dict) -> None:
        saved = self.db.insert_alert(
            severity=alert_data["severity"],
            source=alert_data["source"],
            protocol=alert_data["protocol"],
            src_ip=alert_data["src_ip"],
            src_port=alert_data.get("src_port"),
            dst_ip=alert_data["dst_ip"],
            dst_port=alert_data.get("dst_port"),
            rule_id=alert_data["rule_id"],
            description=alert_data["description"],
            created_at=alert_data.get("created_at"),
            raw_metadata=alert_data.get("raw_metadata", "{}"),
        )
        if self.loop and self.loop.is_running():
            asyncio.run_coroutine_threadsafe(
                self.broadcast({"type": "alert", "alert": saved}), self.loop
            )

    async def broadcast(self, payload: dict) -> None:
        async with self._ws_lock:
            clients = list(self.ws_clients)
        if not clients:
            return
        dead: List[WebSocket] = []
        for ws in clients:
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        if dead:
            async with self._ws_lock:
                for ws in dead:
                    self.ws_clients.discard(ws)

    async def start_services(self) -> None:
        self.loop = asyncio.get_running_loop()
        self.suricata.start()
        if self.config.auto_start_capture:
            self.capture.start(
                adapter=self.config.selected_adapter,
                mode=self.config.capture_mode,
            )
        self._broadcaster_task = asyncio.create_task(self._telemetry_loop())

    async def stop_services(self) -> None:
        if self._broadcaster_task:
            self._broadcaster_task.cancel()
            try:
                await self._broadcaster_task
            except asyncio.CancelledError:
                pass
        self.capture.stop()
        self.suricata.stop()

    async def _telemetry_loop(self) -> None:
        while True:
            await asyncio.sleep(1.0)
            if self.ws_clients:
                await self.broadcast(
                    {
                        "type": "telemetry",
                        "overview": self.build_overview_payload("1m"),
                    }
                )

    def build_overview_payload(self, window: str = "1m") -> dict:
        snap = self.telemetry.get_snapshot(window=window)
        alert_summary = self.db.get_alert_summary()
        recent_alerts = self.db.list_alerts(limit=15)
        cap = self.capture.get_status()
        suri = self.suricata.get_status()
        return {
            "version": __version__,
            "last_sync": datetime.now().strftime("%H:%M:%S"),
            "capture": cap,
            "suricata": suri,
            "db": {
                "path": self.db.db_path.name,
                "status": "CONNECTED",
            },
            "kpis": {
                "total_packets": snap["total_packets"],
                "total_bytes": snap["total_bytes"],
                "current_pps": snap["current_pps"],
                "active_ips": snap["active_ips"],
                "latency_ms": snap["latency_ms"],
                "alerts_total": alert_summary["total"],
                "alerts_open": alert_summary["open"],
                "by_severity": alert_summary["by_severity"],
                "by_source": alert_summary["by_source"],
                "suricata_rules": self.config.suricata_rule_count,
            },
            "throughput": snap["throughput"],
            "protocols": snap["protocols"],
            "top_talkers": snap["top_talkers"],
            "recent_alerts": recent_alerts,
        }


def create_app(
    config_path: Path = CONFIG_PATH,
    db_path: Path = DB_PATH,
    auto_start_override: Optional[bool] = None,
) -> FastAPI:
    """Create and configure the NetSentinel FastAPI application."""
    runtime = NetSentinelRuntime(config_path=config_path, db_path=db_path)
    if auto_start_override is not None:
        runtime.config.auto_start_capture = auto_start_override

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        await runtime.start_services()
        try:
            yield
        finally:
            await runtime.stop_services()

    app = FastAPI(title="NetSentinel Hybrid NIDS", version=__version__, lifespan=lifespan)
    app.state.runtime = runtime

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    async def serve_index():
        index_file = STATIC_DIR / "index.html"
        if not index_file.exists():
            raise HTTPException(status_code=404, detail="UI bundle not found")
        return FileResponse(str(index_file))

    @app.get("/api/health")
    async def api_health():
        return {
            "status": "ok",
            "version": __version__,
            "capture": runtime.capture.get_status(),
            "suricata": runtime.suricata.get_status(),
            "db": {"path": str(runtime.db.db_path), "status": "CONNECTED"},
        }

    @app.get("/api/adapters")
    async def api_adapters():
        return {"adapters": list_network_adapters()}

    @app.post("/api/capture/start")
    async def api_capture_start(req: CaptureStartRequest):
        if req.adapter:
            runtime.config.selected_adapter = req.adapter
        if req.mode:
            runtime.config.capture_mode = req.mode
        save_config(runtime.config, runtime.config_path)
        status = runtime.capture.start(adapter=req.adapter, mode=req.mode)
        return {"capture": status}

    @app.post("/api/capture/stop")
    async def api_capture_stop():
        status = runtime.capture.stop()
        return {"capture": status}

    @app.get("/api/overview")
    async def api_overview(window: str = Query("1m", pattern="^(1m|5m|15m)$")):
        return runtime.build_overview_payload(window=window)

    @app.get("/api/traffic")
    async def api_traffic(
        protocol: str = "ALL",
        search: str = "",
        limit: int = Query(100, ge=1, le=300),
    ):
        snap = runtime.telemetry.get_snapshot(window="1m")
        packets = runtime.telemetry.get_packets(
            protocol=protocol, search=search, limit=limit
        )
        return {
            "packets": packets,
            "top_talkers": snap["top_talkers"],
            "protocols": snap["protocols"],
            "total_packets": snap["total_packets"],
            "current_pps": snap["current_pps"],
        }

    @app.get("/api/alerts")
    async def api_alerts(
        source: str = "ALL",
        severity: str = "ALL",
        status: str = "ALL",
        search: str = "",
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0),
    ):
        alerts = runtime.db.list_alerts(
            source=source,
            severity=severity,
            status=status,
            search=search,
            limit=limit,
            offset=offset,
        )
        summary = runtime.db.get_alert_summary()
        return {"alerts": alerts, "summary": summary}

    @app.post("/api/alerts/{alert_id}/ack")
    async def api_ack_alert(alert_id: int):
        updated = runtime.db.acknowledge_alert(alert_id)
        if not updated:
            raise HTTPException(status_code=404, detail="Alert not found")
        return {"alert": updated, "summary": runtime.db.get_alert_summary()}

    @app.post("/api/alerts/ack-all")
    async def api_ack_all():
        count = runtime.db.acknowledge_all()
        return {"acknowledged": count, "summary": runtime.db.get_alert_summary()}

    @app.delete("/api/alerts")
    async def api_clear_alerts():
        deleted = runtime.db.clear_alerts()
        return {"deleted": deleted, "summary": runtime.db.get_alert_summary()}

    @app.get("/api/alerts/export")
    async def api_export_alerts(source: str = "ALL", severity: str = "ALL"):
        csv_text = runtime.db.export_csv(source=source, severity=severity)
        return PlainTextResponse(
            content=csv_text,
            media_type="text/csv",
            headers={
                "Content-Disposition": 'attachment; filename="netsentinel_alerts.csv"'
            },
        )

    @app.get("/api/rules")
    async def api_get_rules():
        return {
            "custom_rules": [asdict(r) for r in runtime.config.rules.values()],
            "suricata": {
                **runtime.suricata.get_status(),
                "loaded_rules": runtime.config.suricata_rule_count,
            },
        }

    @app.patch("/api/rules/{rule_id}")
    async def api_update_rule(rule_id: str, req: RuleUpdateRequest):
        rule = runtime.config.rules.get(rule_id)
        if not rule:
            raise HTTPException(status_code=404, detail="Rule not found")
        if req.enabled is not None:
            rule.enabled = req.enabled
        if req.threshold is not None and req.threshold >= 1:
            rule.threshold = req.threshold
        if req.window_seconds is not None and req.window_seconds >= 1:
            rule.window_seconds = req.window_seconds
        if req.severity in {"Critical", "High", "Medium", "Low"}:
            rule.severity = req.severity
        runtime.telemetry.update_rules(runtime.config.rules)
        save_config(runtime.config, runtime.config_path)
        return {"rule": asdict(rule)}

    @app.post("/api/simulate/{scenario}")
    async def api_simulate(scenario: str):
        try:
            result = runtime.capture.simulate_scenario(scenario)
            return result
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/api/settings")
    async def api_get_settings():
        cfg = runtime.config.to_dict()
        cfg.pop("rules", None)
        return {
            "settings": cfg,
            "db_path": str(runtime.db.db_path),
            "capture": runtime.capture.get_status(),
            "suricata": runtime.suricata.get_status(),
        }

    @app.put("/api/settings")
    async def api_update_settings(req: SettingsUpdateRequest):
        cfg = runtime.config
        if req.capture_mode in {"simulation", "live", "auto"}:
            cfg.capture_mode = req.capture_mode
            runtime.capture.requested_mode = req.capture_mode
        if req.selected_adapter is not None:
            cfg.selected_adapter = req.selected_adapter
            runtime.capture.selected_adapter = req.selected_adapter
        if req.suricata_eve_path is not None:
            cfg.suricata_eve_path = req.suricata_eve_path
            runtime.capture.eve_path = Path(req.suricata_eve_path)
        if req.suricata_enabled is not None:
            cfg.suricata_enabled = req.suricata_enabled
        if req.retention_days is not None and req.retention_days >= 1:
            cfg.retention_days = req.retention_days
        if req.auto_start_capture is not None:
            cfg.auto_start_capture = req.auto_start_capture
        if req.theme in {"light", "dark"}:
            cfg.theme = req.theme

        runtime.suricata.configure(
            Path(cfg.suricata_eve_path), cfg.suricata_enabled
        )
        save_config(cfg, runtime.config_path)
        data = cfg.to_dict()
        data.pop("rules", None)
        return {"settings": data}

    @app.post("/api/settings/purge")
    async def api_purge_old():
        deleted = runtime.db.purge_older_than(runtime.config.retention_days)
        return {"purged": deleted}

    @app.websocket("/ws/telemetry")
    async def ws_telemetry(websocket: WebSocket):
        await websocket.accept()
        async with runtime._ws_lock:
            runtime.ws_clients.add(websocket)
        try:
            await websocket.send_json(
                {
                    "type": "telemetry",
                    "overview": runtime.build_overview_payload("1m"),
                }
            )
            while True:
                # Keep socket open and listen for optional ping/refresh messages
                await websocket.receive_text()
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            async with runtime._ws_lock:
                runtime.ws_clients.discard(websocket)

    return app
