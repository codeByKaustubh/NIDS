"""FastAPI web application and WebSocket telemetry hub for NetSentinel."""

from __future__ import annotations

import asyncio
import hmac
import os
import secrets
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Set
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .capture import CaptureManager, list_network_adapters
from .config import (
    CONFIG_PATH,
    DB_PATH,
    AppConfig,
    load_config,
    resolve_safe_eve_path,
    save_config,
)
from .db import Database
from .detectors import TelemetryEngine
from .suricata import SuricataTailer

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
MAX_WS_CLIENTS = 50
CSRF_COOKIE_NAME = "netsentinel_csrf"
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "connect-src 'self' ws: wss:; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def _allowed_hosts() -> Set[str]:
    hosts = {"127.0.0.1", "localhost", "::1", "[::1]", "testserver"}
    extra = os.environ.get("NETSENTINEL_ALLOWED_HOSTS", "")
    for item in extra.split(","):
        cleaned = item.strip().lower()
        if cleaned:
            hosts.add(cleaned)
    return hosts


def _extract_hostname(host_header: str) -> str:
    value = (host_header or "").strip().lower()
    if value.startswith("["):
        end = value.find("]")
        return value[: end + 1] if end != -1 else value
    return value.split(":", 1)[0]


def _is_same_origin(candidate_url: str, host_header: str) -> bool:
    try:
        parsed = urlparse(candidate_url)
    except ValueError:
        return False
    if not parsed.netloc:
        return False
    return parsed.netloc.lower() == host_header.strip().lower()


def _validate_adapter_choice(adapter: str) -> str:
    cleaned = adapter.strip()
    if not cleaned or cleaned == "auto":
        return "auto"
    known_ids = {a["id"] for a in list_network_adapters()}
    if cleaned not in known_ids:
        raise HTTPException(status_code=400, detail="Unknown network adapter selected.")
    return cleaned


class CaptureStartRequest(BaseModel):
    adapter: Optional[str] = Field(default=None, max_length=200)
    mode: Optional[Literal["simulation", "live", "auto"]] = None


class RuleUpdateRequest(BaseModel):
    enabled: Optional[bool] = None
    threshold: Optional[int] = Field(default=None, ge=1, le=100000)
    window_seconds: Optional[int] = Field(default=None, ge=1, le=3600)
    severity: Optional[Literal["Critical", "High", "Medium", "Low"]] = None


class SettingsUpdateRequest(BaseModel):
    capture_mode: Optional[Literal["simulation", "live", "auto"]] = None
    selected_adapter: Optional[str] = Field(default=None, max_length=200)
    suricata_eve_path: Optional[str] = Field(default=None, max_length=500)
    suricata_enabled: Optional[bool] = None
    retention_days: Optional[int] = Field(default=None, ge=1, le=3650)
    auto_start_capture: Optional[bool] = None
    theme: Optional[Literal["light", "dark"]] = None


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
    allowed_hosts = _allowed_hosts()

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        host_header = request.headers.get("host", "")
        hostname = _extract_hostname(host_header)
        if not hostname or hostname not in allowed_hosts:
            return JSONResponse({"detail": "Invalid Host header."}, status_code=400)

        api_token = os.environ.get("NETSENTINEL_API_TOKEN", "").strip()
        if api_token and request.url.path.startswith("/api/"):
            auth_header = request.headers.get("authorization", "")
            bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
            x_key = request.headers.get("x-api-key", "").strip()
            provided = bearer or x_key
            if not provided or not hmac.compare_digest(provided, api_token):
                return JSONResponse({"detail": "Unauthorized"}, status_code=401)

        if request.method in MUTATING_METHODS:
            sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
            if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
                return JSONResponse({"detail": "Cross-site request blocked."}, status_code=403)

            origin = request.headers.get("origin")
            if origin and not _is_same_origin(origin, host_header):
                return JSONResponse({"detail": "Cross-origin request blocked."}, status_code=403)

            referer = request.headers.get("referer")
            if not origin and referer and not _is_same_origin(referer, host_header):
                return JSONResponse({"detail": "Cross-origin referer blocked."}, status_code=403)

            csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME)
            if csrf_cookie or origin or referer or sec_fetch_site:
                csrf_header = request.headers.get("x-csrf-token", "")
                if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
                    return JSONResponse({"detail": "CSRF validation failed."}, status_code=403)

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = CSP_POLICY
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    async def serve_index(request: Request):
        index_file = STATIC_DIR / "index.html"
        if not index_file.exists():
            raise HTTPException(status_code=404, detail="UI bundle not found")
        response = FileResponse(str(index_file))
        if not request.cookies.get(CSRF_COOKIE_NAME):
            response.set_cookie(
                key=CSRF_COOKIE_NAME,
                value=secrets.token_urlsafe(32),
                httponly=False,
                samesite="strict",
                secure=request.url.scheme == "https",
            )
        return response

    @app.get("/api/health")
    async def api_health():
        return {
            "status": "ok",
            "version": __version__,
            "capture": runtime.capture.get_status(),
            "suricata": runtime.suricata.get_status(),
            "db": {"path": runtime.db.db_path.name, "status": "CONNECTED"},
        }

    @app.get("/api/adapters")
    async def api_adapters():
        return {"adapters": list_network_adapters()}

    @app.post("/api/capture/start")
    async def api_capture_start(req: CaptureStartRequest):
        if req.adapter is not None:
            runtime.config.selected_adapter = _validate_adapter_choice(req.adapter)
        if req.mode is not None:
            runtime.config.capture_mode = req.mode
        save_config(runtime.config, runtime.config_path)
        status = runtime.capture.start(
            adapter=runtime.config.selected_adapter if req.adapter is not None else None,
            mode=req.mode,
        )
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
        protocol: str = Query("ALL", pattern="^(ALL|TCP|UDP|DNS|ICMP|Other)$"),
        search: str = Query("", max_length=200),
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
        source: str = Query("ALL", pattern="^(ALL|CUSTOM|SURICATA)$"),
        severity: str = Query("ALL", pattern="^(ALL|Critical|High|Medium|Low)$"),
        status: str = Query("ALL", pattern="^(ALL|Open|Acknowledged)$"),
        search: str = Query("", max_length=200),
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
    async def api_export_alerts(
        source: str = Query("ALL", pattern="^(ALL|CUSTOM|SURICATA)$"),
        severity: str = Query("ALL", pattern="^(ALL|Critical|High|Medium|Low)$"),
    ):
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
        if req.threshold is not None:
            rule.threshold = req.threshold
        if req.window_seconds is not None:
            rule.window_seconds = req.window_seconds
        if req.severity is not None:
            rule.severity = req.severity
        runtime.telemetry.update_rules(runtime.config.rules)
        save_config(runtime.config, runtime.config_path)
        return {"rule": asdict(rule)}

    @app.post("/api/simulate/{scenario}")
    async def api_simulate(scenario: Literal["port_scan", "syn_flood", "icmp_burst", "brute_force", "suricata_eve"]):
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
            "db_path": runtime.db.db_path.name,
            "capture": runtime.capture.get_status(),
            "suricata": runtime.suricata.get_status(),
        }

    @app.put("/api/settings")
    async def api_update_settings(req: SettingsUpdateRequest):
        cfg = runtime.config
        if req.suricata_eve_path is not None:
            try:
                resolved_eve = resolve_safe_eve_path(req.suricata_eve_path)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
            cfg.suricata_eve_path = str(resolved_eve)
            runtime.capture.eve_path = resolved_eve
        if req.selected_adapter is not None:
            validated_adapter = _validate_adapter_choice(req.selected_adapter)
            cfg.selected_adapter = validated_adapter
            runtime.capture.selected_adapter = validated_adapter
        if req.capture_mode is not None:
            cfg.capture_mode = req.capture_mode
            runtime.capture.requested_mode = req.capture_mode
        if req.suricata_enabled is not None:
            cfg.suricata_enabled = req.suricata_enabled
        if req.retention_days is not None:
            cfg.retention_days = req.retention_days
        if req.auto_start_capture is not None:
            cfg.auto_start_capture = req.auto_start_capture
        if req.theme is not None:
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
        host_header = websocket.headers.get("host", "")
        hostname = _extract_hostname(host_header)
        origin = websocket.headers.get("origin")
        if not hostname or hostname not in allowed_hosts:
            await websocket.close(code=1008)
            return
        if origin and not _is_same_origin(origin, host_header):
            await websocket.close(code=1008)
            return

        api_token = os.environ.get("NETSENTINEL_API_TOKEN", "").strip()
        if api_token:
            auth_header = websocket.headers.get("authorization", "")
            bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
            x_key = websocket.headers.get("x-api-key", "").strip()
            provided = bearer or x_key
            if not provided or not hmac.compare_digest(provided, api_token):
                await websocket.close(code=1008)
                return

        async with runtime._ws_lock:
            if len(runtime.ws_clients) >= MAX_WS_CLIENTS:
                await websocket.close(code=1008)
                return
            await websocket.accept()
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
