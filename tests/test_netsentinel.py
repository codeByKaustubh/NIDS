"""Automated tests for NetSentinel Hybrid NIDS."""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
import unittest
from pathlib import Path

import httpx

from netsentinel.app import create_app
from netsentinel.config import default_rules
from netsentinel.db import Database
from netsentinel.detectors import PacketEvent, TelemetryEngine
from netsentinel.suricata import parse_eve_line


class TestDetectors(unittest.TestCase):
    def test_port_scan_detection(self) -> None:
        rules = default_rules()
        rules["PORT_SCAN"].threshold = 10
        emitted = []
        engine = TelemetryEngine(rules=rules, on_alert=emitted.append)

        now = time.time()
        for port in range(1000, 1012):
            engine.process_packet(
                PacketEvent(
                    timestamp=now,
                    time_hms="12:00:00",
                    protocol="TCP",
                    src_ip="192.168.1.99",
                    src_port=50000 + port,
                    dst_ip="192.168.1.42",
                    dst_port=port,
                    length=60,
                    flags="S",
                )
            )
        self.assertTrue(any(a["rule_id"] == "PORT_SCAN" for a in emitted))

    def test_syn_flood_detection(self) -> None:
        rules = default_rules()
        rules["SYN_FLOOD_PATTERN"].threshold = 20
        emitted = []
        engine = TelemetryEngine(rules=rules, on_alert=emitted.append)

        now = time.time()
        for i in range(25):
            engine.process_packet(
                PacketEvent(
                    timestamp=now,
                    time_hms="12:00:01",
                    protocol="TCP",
                    src_ip="10.0.0.50",
                    src_port=30000 + i,
                    dst_ip="192.168.1.42",
                    dst_port=80,
                    length=54,
                    flags="S",
                )
            )
        self.assertTrue(any(a["rule_id"] == "SYN_FLOOD_PATTERN" for a in emitted))

    def test_icmp_anomaly_detection(self) -> None:
        rules = default_rules()
        rules["ICMP_ANOMALY"].threshold = 10
        emitted = []
        engine = TelemetryEngine(rules=rules, on_alert=emitted.append)

        now = time.time()
        for _ in range(12):
            engine.process_packet(
                PacketEvent(
                    timestamp=now,
                    time_hms="12:00:02",
                    protocol="ICMP",
                    src_ip="192.168.1.77",
                    src_port=None,
                    dst_ip="192.168.1.42",
                    dst_port=None,
                    length=98,
                )
            )
        self.assertTrue(any(a["rule_id"] == "ICMP_ANOMALY" for a in emitted))


class TestSuricataParser(unittest.TestCase):
    def test_parse_eve_alert(self) -> None:
        eve = json.dumps(
            {
                "timestamp": "2026-12-07T12:00:00Z",
                "event_type": "alert",
                "src_ip": "45.33.32.156",
                "src_port": 51920,
                "dest_ip": "192.168.1.42",
                "dest_port": 443,
                "proto": "TCP",
                "alert": {
                    "signature_id": 2009582,
                    "signature": "ET SCAN Nmap Scripting Engine User-Agent detected",
                    "category": "Web Application Attack",
                    "severity": 1,
                },
            }
        )
        parsed = parse_eve_line(eve)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["source"], "SURICATA")
        self.assertEqual(parsed["severity"], "Critical")
        self.assertEqual(parsed["rule_id"], "SID 2009582")
        self.assertEqual(parsed["src_ip"], "45.33.32.156")

    def test_ignore_non_alert_eve_event(self) -> None:
        eve = json.dumps({"event_type": "stats", "uptime": 100})
        self.assertIsNone(parse_eve_line(eve))


class TestDatabaseAndAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        tmp = Path(self.tmpdir.name)
        self.db_path = tmp / "test.db"
        self.cfg_path = tmp / "config.json"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_database_crud_and_csv(self) -> None:
        db = Database(self.db_path)
        saved = db.insert_alert(
            severity="High",
            source="CUSTOM",
            protocol="TCP",
            src_ip="192.168.1.105",
            dst_ip="192.168.1.42",
            rule_id="PORT_SCAN",
            description="Test port scan",
        )
        self.assertTrue(saved["alert_code"].startswith("ALT-"))
        self.assertEqual(saved["status"], "Open")

        acked = db.acknowledge_alert(saved["id"])
        self.assertIsNotNone(acked)
        assert acked is not None
        self.assertEqual(acked["status"], "Acknowledged")

        csv_out = db.export_csv()
        self.assertIn("PORT_SCAN", csv_out)
        self.assertIn("192.168.1.105", csv_out)

    def test_fastapi_endpoints(self) -> None:
        app = create_app(
            config_path=self.cfg_path,
            db_path=self.db_path,
            auto_start_override=False,
        )

        async def _run() -> None:
            await app.state.runtime.start_services()
            try:
                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://testserver"
                ) as client:
                    r = await client.get("/")
                    self.assertEqual(r.status_code, 200)
                    self.assertIn("NetSentinel", r.text)

                    health = (await client.get("/api/health")).json()
                    self.assertEqual(health["status"], "ok")

                    adapters = (await client.get("/api/adapters")).json()
                    self.assertIn("adapters", adapters)

                    overview = (await client.get("/api/overview?window=1m")).json()
                    self.assertIn("kpis", overview)
                    self.assertGreaterEqual(overview["kpis"]["alerts_total"], 1)

                    start_res = (
                        await client.post("/api/capture/start", json={"mode": "simulation"})
                    ).json()
                    self.assertTrue(start_res["capture"]["is_capturing"])
                    await asyncio.sleep(0.6)
                    traffic = (await client.get("/api/traffic")).json()
                    self.assertGreater(traffic["total_packets"], 0)
                    stop_res = (await client.post("/api/capture/stop")).json()
                    self.assertFalse(stop_res["capture"]["is_capturing"])

                    sim = (await client.post("/api/simulate/port_scan")).json()
                    self.assertGreaterEqual(sim["alerts_triggered"], 1)

                    sim_eve = (await client.post("/api/simulate/suricata_eve")).json()
                    self.assertTrue(sim_eve["injected_eve"])

                    rules = (await client.get("/api/rules")).json()
                    self.assertEqual(len(rules["custom_rules"]), 5)

                    patch = (
                        await client.patch(
                            "/api/rules/PORT_SCAN", json={"threshold": 25}
                        )
                    ).json()
                    self.assertEqual(patch["rule"]["threshold"], 25)

                    csv_res = await client.get("/api/alerts/export")
                    self.assertEqual(csv_res.status_code, 200)
                    self.assertIn("text/csv", csv_res.headers["content-type"])
            finally:
                await app.state.runtime.stop_services()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
