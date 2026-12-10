"""Windows network adapter discovery and dual-mode packet capture engine (Live Scapy/Npcap + Simulation)."""

from __future__ import annotations

import os
import random
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

import psutil

from .config import resolve_safe_eve_path
from .detectors import PacketEvent, TelemetryEngine
from .suricata import append_eve_event

try:
    from scapy.all import DNS, ICMP, IP, TCP, UDP, conf as scapy_conf, sniff  # type: ignore

    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False


def list_network_adapters() -> List[dict]:
    """Enumerate Windows network interfaces with IPv4 addresses and link status."""
    adapters: List[dict] = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()

    for name, addr_list in addrs.items():
        ipv4 = None
        mac = None
        for addr in addr_list:
            if addr.family == socket.AF_INET:
                ipv4 = addr.address
            elif getattr(psutil, "AF_LINK", None) == addr.family:
                mac = addr.address
        st = stats.get(name)
        is_up = bool(st.isup) if st else False
        speed = int(st.speed) if st else 0
        if not ipv4 and not is_up:
            continue
        adapters.append(
            {
                "id": name,
                "name": name,
                "ipv4": ipv4 or "No IPv4",
                "mac": mac or "",
                "is_up": is_up,
                "speed_mbps": speed,
                "label": f"{name} ({ipv4 or 'No IPv4'})",
            }
        )

    # Sort active non-loopback interfaces first
    adapters.sort(key=lambda a: (not a["is_up"], a["ipv4"] == "127.0.0.1", a["name"]))
    return adapters


def npcap_installed() -> bool:
    """Check whether Npcap driver directory exists on Windows."""
    return os.name == "nt" and Path(r"C:\Windows\System32\Npcap").exists()


class CaptureManager:
    """Controls packet capture in either live (Scapy/Npcap) or simulation mode."""

    def __init__(
        self,
        telemetry: TelemetryEngine,
        eve_path: Path,
        mode: str = "simulation",
        selected_adapter: str = "auto",
    ) -> None:
        self.telemetry = telemetry
        self.eve_path = eve_path
        self.requested_mode = mode
        self.active_mode = mode
        self.selected_adapter = selected_adapter

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.is_capturing: bool = False
        self.last_error: Optional[str] = None
        self.started_at: Optional[float] = None

    def _get_status_locked(self) -> dict:
        return {
            "is_capturing": self.is_capturing,
            "requested_mode": self.requested_mode,
            "active_mode": self.active_mode,
            "selected_adapter": self.selected_adapter,
            "scapy_available": SCAPY_AVAILABLE,
            "npcap_installed": npcap_installed(),
            "last_error": self.last_error,
            "started_at": self.started_at,
        }

    def get_status(self) -> dict:
        with self._lock:
            return self._get_status_locked()

    def start(self, adapter: Optional[str] = None, mode: Optional[str] = None) -> dict:
        with self._lock:
            if adapter:
                self.selected_adapter = adapter
            if mode:
                if mode not in {"simulation", "live", "auto"}:
                    raise ValueError(f"Unsupported capture mode: {mode}")
                self.requested_mode = mode
            if self.is_capturing:
                return self.get_status()

            self._stop_event.clear()
            self.last_error = None
            self.is_capturing = True
            self.started_at = time.time()

            if self.requested_mode == "live":
                if not SCAPY_AVAILABLE:
                    self.is_capturing = False
                    self.last_error = "Scapy is not installed. Install scapy or switch to Simulation mode."
                    return self.get_status()
                self.active_mode = "live"
                target = self._run_live_scapy
            elif self.requested_mode == "auto":
                if SCAPY_AVAILABLE and npcap_installed():
                    self.active_mode = "live"
                    target = self._run_live_scapy_with_fallback
                else:
                    self.active_mode = "simulation"
                    target = self._run_simulation
            else:
                self.active_mode = "simulation"
                target = self._run_simulation

            self._thread = threading.Thread(
                target=target, name="NetSentinelCapture", daemon=True
            )
            self._thread.start()
            return self.get_status()

    def stop(self) -> dict:
        self._stop_event.set()
        thread = None
        with self._lock:
            self.is_capturing = False
            thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=2.0)
        return self.get_status()

    def _resolve_iface(self) -> Optional[str]:
        if self.selected_adapter and self.selected_adapter != "auto":
            return self.selected_adapter
        adapters = list_network_adapters()
        for a in adapters:
            if a["is_up"] and a["ipv4"] not in ("127.0.0.1", "No IPv4"):
                return a["id"]
        return adapters[0]["id"] if adapters else None

    def _scapy_packet_handler(self, pkt) -> None:
        if not IP in pkt:
            return
        ip_layer = pkt[IP]
        now = time.time()
        hms = datetime.fromtimestamp(now).strftime("%H:%M:%S")
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        length = len(pkt)
        src_port: Optional[int] = None
        dst_port: Optional[int] = None
        flags = ""
        info = ""
        proto = "Other"

        if pkt.haslayer(DNS):
            proto = "DNS"
            if pkt.haslayer(UDP):
                src_port = int(pkt[UDP].sport)
                dst_port = int(pkt[UDP].dport)
            info = "DNS Query/Response"
        elif pkt.haslayer(TCP):
            proto = "TCP"
            tcp = pkt[TCP]
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            flags = str(tcp.flags)
            info = f"TCP {src_port} -> {dst_port} [{flags}]"
        elif pkt.haslayer(UDP):
            proto = "UDP"
            udp = pkt[UDP]
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            if src_port == 53 or dst_port == 53:
                proto = "DNS"
            info = f"UDP {src_port} -> {dst_port}"
        elif pkt.haslayer(ICMP):
            proto = "ICMP"
            info = f"ICMP type={pkt[ICMP].type} code={pkt[ICMP].code}"

        self.telemetry.process_packet(
            PacketEvent(
                timestamp=now,
                time_hms=hms,
                protocol=proto,
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                length=length,
                flags=flags,
                info=info,
            )
        )

    def _run_live_scapy(self) -> None:
        iface = self._resolve_iface()
        try:
            if SCAPY_AVAILABLE:
                scapy_conf.use_pcap = True
            while not self._stop_event.is_set():
                sniff(
                    iface=iface,
                    prn=self._scapy_packet_handler,
                    store=False,
                    timeout=1,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
        except Exception as exc:
            with self._lock:
                self.last_error = f"Live Npcap capture failed ({exc}). Run as Administrator or use Simulation mode."
                self.is_capturing = False

    def _run_live_scapy_with_fallback(self) -> None:
        iface = self._resolve_iface()
        try:
            if SCAPY_AVAILABLE:
                scapy_conf.use_pcap = True
            sniff(
                iface=iface,
                prn=self._scapy_packet_handler,
                store=False,
                timeout=1,
                stop_filter=lambda _: self._stop_event.is_set(),
            )
            while not self._stop_event.is_set():
                sniff(
                    iface=iface,
                    prn=self._scapy_packet_handler,
                    store=False,
                    timeout=1,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
        except Exception as exc:
            with self._lock:
                self.last_error = f"Live capture unavailable ({exc}); switched to Simulation mode."
                self.active_mode = "simulation"
            self._run_simulation()

    def _run_simulation(self) -> None:
        """Emit realistic baseline network telemetry and occasional anomaly bursts."""
        local_ip = "192.168.1.42"
        peers = [
            "192.168.1.1",
            "192.168.1.12",
            "192.168.1.77",
            "142.250.190.78",
            "104.16.132.229",
            "13.107.42.14",
            "1.1.1.1",
            "8.8.8.8",
        ]
        domains = [
            "api.github.com",
            "cdn.jsdelivr.net",
            "login.microsoftonline.com",
            "telemetry.windows.com",
            "fonts.googleapis.com",
        ]
        tick = 0
        while not self._stop_event.is_set():
            tick += 1
            burst = random.randint(12, 24)
            now = time.time()
            hms = datetime.fromtimestamp(now).strftime("%H:%M:%S")
            for _ in range(burst):
                if self._stop_event.is_set():
                    break
                r = random.random()
                peer = random.choice(peers)
                inbound = random.random() < 0.45
                src_ip = peer if inbound else local_ip
                dst_ip = local_ip if inbound else peer

                if r < 0.62:
                    proto = "TCP"
                    dport = random.choice([443, 80, 8080, 5432])
                    sport = random.randint(40000, 65000)
                    flags = random.choice(["PA", "A", "S", "SA"])
                    length = random.randint(64, 1460)
                    info = f"TCP {sport} -> {dport} [{flags}]"
                elif r < 0.84:
                    proto = "UDP"
                    dport = random.choice([443, 5353, 123, 3478])
                    sport = random.randint(32000, 62000)
                    flags = ""
                    length = random.randint(72, 1280)
                    info = f"UDP QUIC/Datagram {sport} -> {dport}"
                elif r < 0.93:
                    proto = "DNS"
                    sport = random.randint(42000, 61000)
                    dport = 53
                    flags = ""
                    length = random.randint(68, 190)
                    info = f"Standard query A {random.choice(domains)}"
                    src_ip, dst_ip = local_ip, random.choice(["1.1.1.1", "8.8.8.8"])
                elif r < 0.98:
                    proto = "ICMP"
                    sport = None
                    dport = None
                    flags = ""
                    length = 74
                    info = "Echo (ping) request/reply"
                else:
                    proto = "Other"
                    sport = None
                    dport = None
                    flags = ""
                    length = 60
                    info = "ARP / IGMP / Link-local frame"

                self.telemetry.process_packet(
                    PacketEvent(
                        timestamp=now,
                        time_hms=hms,
                        protocol=proto,
                        src_ip=src_ip,
                        src_port=sport,
                        dst_ip=dst_ip,
                        dst_port=dport,
                        length=length,
                        flags=flags,
                        info=info,
                    )
                )

            # Periodic organic anomaly burst every ~45 seconds in simulation mode
            if tick % 90 == 45:
                self.simulate_scenario("port_scan")
            elif tick % 120 == 90:
                self.simulate_scenario("suricata_eve")

            self._stop_event.wait(0.5)

    def simulate_scenario(self, scenario: str) -> dict:
        """Inject a realistic controlled threat scenario to test detection engines."""
        now = time.time()
        hms = datetime.fromtimestamp(now).strftime("%H:%M:%S")
        local_ip = "192.168.1.42"
        triggered: List[dict] = []

        if scenario == "port_scan":
            attacker = "192.168.1.105"
            for port in range(20, 44):
                triggered.extend(
                    self.telemetry.process_packet(
                        PacketEvent(
                            timestamp=now,
                            time_hms=hms,
                            protocol="TCP",
                            src_ip=attacker,
                            src_port=54100 + port,
                            dst_ip=local_ip,
                            dst_port=port,
                            length=60,
                            flags="S",
                            info=f"SYN probe to port {port}",
                        )
                    )
                )
        elif scenario == "syn_flood":
            attacker = "10.0.4.88"
            for i in range(115):
                triggered.extend(
                    self.telemetry.process_packet(
                        PacketEvent(
                            timestamp=now,
                            time_hms=hms,
                            protocol="TCP",
                            src_ip=attacker,
                            src_port=30000 + (i % 1000),
                            dst_ip=local_ip,
                            dst_port=80,
                            length=54,
                            flags="S",
                            info="SYN-only flood frame",
                        )
                    )
                )
        elif scenario == "icmp_burst":
            attacker = "192.168.1.77"
            for i in range(60):
                triggered.extend(
                    self.telemetry.process_packet(
                        PacketEvent(
                            timestamp=now,
                            time_hms=hms,
                            protocol="ICMP",
                            src_ip=attacker,
                            src_port=None,
                            dst_ip=local_ip,
                            dst_port=None,
                            length=98,
                            flags="",
                            info=f"ICMP Echo request seq={i + 1}",
                        )
                    )
                )
        elif scenario == "brute_force":
            attacker = "172.16.8.19"
            for i in range(25):
                triggered.extend(
                    self.telemetry.process_packet(
                        PacketEvent(
                            timestamp=now,
                            time_hms=hms,
                            protocol="TCP",
                            src_ip=attacker,
                            src_port=48000 + i,
                            dst_ip=local_ip,
                            dst_port=3389,
                            length=66,
                            flags="S",
                            info="RDP handshake attempt on 3389",
                        )
                    )
                )
        elif scenario == "suricata_eve":
            safe_eve_path = resolve_safe_eve_path(
                str(self.eve_path), allow_system_suricata=False
            )
            eve_sample = random.choice(
                [
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "event_type": "alert",
                        "src_ip": "45.33.32.156",
                        "src_port": random.randint(40000, 60000),
                        "dest_ip": local_ip,
                        "dest_port": 443,
                        "proto": "TCP",
                        "alert": {
                            "action": "allowed",
                            "gid": 1,
                            "signature_id": 2009582,
                            "rev": 3,
                            "signature": "ET SCAN Nmap Scripting Engine User-Agent detected",
                            "category": "Web Application Attack",
                            "severity": 1,
                        },
                    },
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "event_type": "alert",
                        "src_ip": "185.220.101.4",
                        "src_port": 53,
                        "dest_ip": local_ip,
                        "dest_port": 53,
                        "proto": "UDP",
                        "app_proto": "dns",
                        "alert": {
                            "action": "allowed",
                            "gid": 1,
                            "signature_id": 2027865,
                            "rev": 2,
                            "signature": "ET DNS Query to suspicious .top C2 domain",
                            "category": "Potentially Bad Traffic",
                            "severity": 2,
                        },
                    },
                ]
            )
            append_eve_event(safe_eve_path, eve_sample)
            return {
                "scenario": scenario,
                "injected_eve": True,
                "eve_path": safe_eve_path.name,
                "alerts_triggered": 1,
            }
        else:
            raise ValueError(f"Unknown simulation scenario: {scenario}")

        return {
            "scenario": scenario,
            "alerts_triggered": len(triggered),
        }
