"""Custom sliding-window anomaly detectors and real-time packet telemetry aggregator."""

from __future__ import annotations

import threading
import time
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Callable, Deque, Dict, List, Optional, Set, Tuple

from .config import RuleConfig


@dataclass
class PacketEvent:
    """Normalized packet metadata extracted from Scapy or simulation."""

    timestamp: float
    time_hms: str
    protocol: str  # TCP | UDP | DNS | ICMP | Other
    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    length: int
    flags: str = ""
    info: str = ""
    flagged: bool = False


class TelemetryEngine:
    """Maintains sliding-window detectors, protocol counters, and live packet/throughput buffers."""

    AUTH_PORTS: Set[int] = {21, 22, 23, 445, 3389}
    MAX_TRACKED_KEYS: int = 5000
    MAX_ACTIVE_IPS: int = 10000
    MAX_COOLDOWNS: int = 5000

    def __init__(
        self,
        rules: Dict[str, RuleConfig],
        max_packet_buffer: int = 300,
        on_alert: Optional[Callable[[dict], None]] = None,
    ) -> None:
        self._lock = threading.Lock()
        self.rules = rules
        self.on_alert = on_alert

        # Cumulative counters
        self.total_packets: int = 0
        self.total_bytes: int = 0
        self.protocol_counts: Counter[str] = Counter()
        self.active_ips: Set[str] = set()
        self.talker_packets: Counter[str] = Counter()
        self.talker_bytes: Counter[str] = Counter()

        # Rolling packet ring buffer for Live Traffic view
        self.recent_packets: Deque[dict] = deque(maxlen=max_packet_buffer)

        # Per-second throughput history (up to 15 minutes = 900 buckets)
        self.throughput_history: Deque[dict] = deque(maxlen=900)
        self._cur_sec: int = int(time.time())
        self._cur_normal_pkts: int = 0
        self._cur_anomaly_pkts: int = 0
        self._cur_bytes: int = 0
        self.last_latency_ms: float = 0.35

        # Sliding-window state
        # (src_ip, dst_ip) -> deque[(ts, dst_port)]
        self._port_scan_win: Dict[Tuple[str, str], Deque[Tuple[float, int]]] = defaultdict(deque)
        # (src_ip, dst_ip, dst_port) -> deque[ts]
        self._syn_flood_win: Dict[Tuple[str, str, int], Deque[float]] = defaultdict(deque)
        # src_ip -> deque[ts]
        self._icmp_win: Dict[str, Deque[float]] = defaultdict(deque)
        # (src_ip, dst_ip, dst_port) -> deque[ts]
        self._brute_win: Dict[Tuple[str, str, int], Deque[float]] = defaultdict(deque)
        # src_ip -> deque[(ts, info)]
        self._dns_win: Dict[str, Deque[Tuple[float, str]]] = defaultdict(deque)

        # Alert cooldown tracking: (rule_id, key) -> last_fired_ts
        self._cooldowns: Dict[Tuple[str, str], float] = {}

        # Seed initial throughput curve (last 10 seconds idle baseline)
        now_sec = int(time.time())
        for offset in range(10, 0, -1):
            t = now_sec - offset
            self.throughput_history.append(
                {
                    "ts": t,
                    "label": datetime.fromtimestamp(t).strftime("%H:%M:%S"),
                    "normal_pps": 0,
                    "anomaly_pps": 0,
                    "bytes_per_sec": 0,
                }
            )

    def update_rules(self, rules: Dict[str, RuleConfig]) -> None:
        with self._lock:
            self.rules = rules

    def _roll_second_locked(self, now_sec: int) -> None:
        if now_sec <= self._cur_sec:
            return
        # Flush finished second
        self.throughput_history.append(
            {
                "ts": self._cur_sec,
                "label": datetime.fromtimestamp(self._cur_sec).strftime("%H:%M:%S"),
                "normal_pps": self._cur_normal_pkts,
                "anomaly_pps": self._cur_anomaly_pkts,
                "bytes_per_sec": self._cur_bytes,
            }
        )
        # Fill gaps if idle for a few seconds (cap at 30 gap ticks)
        gap = min(now_sec - self._cur_sec - 1, 30)
        for i in range(1, gap + 1):
            t = self._cur_sec + i
            self.throughput_history.append(
                {
                    "ts": t,
                    "label": datetime.fromtimestamp(t).strftime("%H:%M:%S"),
                    "normal_pps": 0,
                    "anomaly_pps": 0,
                    "bytes_per_sec": 0,
                }
            )
        self._cur_sec = now_sec
        self._cur_normal_pkts = 0
        self._cur_anomaly_pkts = 0
        self._cur_bytes = 0

    def process_packet(self, pkt: PacketEvent) -> List[dict]:
        """Ingest one packet, update metrics, run sliding-window detectors, and return triggered alerts."""
        t0 = time.perf_counter()
        alerts_to_emit: List[dict] = []

        with self._lock:
            now_sec = int(pkt.timestamp)
            self._roll_second_locked(now_sec)

            self.total_packets += 1
            self.total_bytes += pkt.length
            proto_key = pkt.protocol if pkt.protocol in {"TCP", "UDP", "DNS", "ICMP"} else "Other"
            self.protocol_counts[proto_key] += 1
            if len(self.active_ips) >= self.MAX_ACTIVE_IPS:
                self.active_ips.clear()
            self.active_ips.add(pkt.src_ip)
            self.active_ips.add(pkt.dst_ip)
            if len(self.talker_packets) >= self.MAX_TRACKED_KEYS and pkt.src_ip not in self.talker_packets:
                # Keep top talkers bounded under high-cardinality IP floods
                self.talker_packets = Counter(dict(self.talker_packets.most_common(self.MAX_TRACKED_KEYS // 2)))
                self.talker_bytes = Counter({ip: self.talker_bytes[ip] for ip in self.talker_packets})
            self.talker_packets[pkt.src_ip] += 1
            self.talker_bytes[pkt.src_ip] += pkt.length

            # Run custom sliding-window detectors
            detected = self._evaluate_detectors_locked(pkt)
            if detected:
                pkt.flagged = True
                alerts_to_emit.extend(detected)

            if pkt.flagged:
                self._cur_anomaly_pkts += 1
            else:
                self._cur_normal_pkts += 1
            self._cur_bytes += pkt.length

            self.recent_packets.appendleft(asdict(pkt))
            self.last_latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if self.on_alert:
            for alert in alerts_to_emit:
                self.on_alert(alert)

        return alerts_to_emit

    def _prune_window_dict(self, store: dict) -> None:
        """Evict oldest window buckets if unique source/flow cardinality grows too high."""
        if len(store) >= self.MAX_TRACKED_KEYS:
            for k in list(store.keys())[: len(store) // 2]:
                store.pop(k, None)

    def _can_fire_locked(self, rule: RuleConfig, key: str, now: float) -> bool:
        if len(self._cooldowns) >= self.MAX_COOLDOWNS:
            cutoff = now - 3600
            self._cooldowns = {k: v for k, v in self._cooldowns.items() if v >= cutoff}
            if len(self._cooldowns) >= self.MAX_COOLDOWNS:
                self._cooldowns.clear()
        last = self._cooldowns.get((rule.id, key), 0.0)
        if now - last < rule.cooldown_seconds:
            return False
        self._cooldowns[(rule.id, key)] = now
        return True

    def _evaluate_detectors_locked(self, pkt: PacketEvent) -> List[dict]:
        now = pkt.timestamp
        fired: List[dict] = []

        # 1. TCP Port Scan
        ps_rule = self.rules.get("PORT_SCAN")
        if ps_rule and ps_rule.enabled and pkt.protocol == "TCP" and pkt.dst_port is not None:
            key = (pkt.src_ip, pkt.dst_ip)
            if key not in self._port_scan_win:
                self._prune_window_dict(self._port_scan_win)
            dq = self._port_scan_win[key]
            dq.append((now, pkt.dst_port))
            cutoff = now - ps_rule.window_seconds
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            unique_ports = {p for _, p in dq}
            if len(unique_ports) >= ps_rule.threshold and self._can_fire_locked(
                ps_rule, f"{pkt.src_ip}->{pkt.dst_ip}", now
            ):
                elapsed = max(0.1, round(now - dq[0][0], 1))
                fired.append(
                    {
                        "severity": ps_rule.severity,
                        "source": "CUSTOM",
                        "protocol": "TCP",
                        "src_ip": pkt.src_ip,
                        "src_port": pkt.src_port,
                        "dst_ip": pkt.dst_ip,
                        "dst_port": pkt.dst_port,
                        "rule_id": ps_rule.id,
                        "description": (
                            f"TCP Port Scan: {len(unique_ports)} unique destination ports "
                            f"probed in {elapsed}s (threshold >= {ps_rule.threshold})"
                        ),
                    }
                )

        # 2. TCP SYN Flood Pattern
        sf_rule = self.rules.get("SYN_FLOOD_PATTERN")
        if (
            sf_rule
            and sf_rule.enabled
            and pkt.protocol == "TCP"
            and pkt.dst_port is not None
            and "S" in pkt.flags
            and "A" not in pkt.flags
        ):
            key3 = (pkt.src_ip, pkt.dst_ip, pkt.dst_port)
            if key3 not in self._syn_flood_win:
                self._prune_window_dict(self._syn_flood_win)
            dq_sf = self._syn_flood_win[key3]
            dq_sf.append(now)
            cutoff = now - sf_rule.window_seconds
            while dq_sf and dq_sf[0] < cutoff:
                dq_sf.popleft()
            if len(dq_sf) >= sf_rule.threshold and self._can_fire_locked(
                sf_rule, f"{pkt.src_ip}->{pkt.dst_ip}:{pkt.dst_port}", now
            ):
                fired.append(
                    {
                        "severity": sf_rule.severity,
                        "source": "CUSTOM",
                        "protocol": "TCP",
                        "src_ip": pkt.src_ip,
                        "src_port": pkt.src_port,
                        "dst_ip": pkt.dst_ip,
                        "dst_port": pkt.dst_port,
                        "rule_id": sf_rule.id,
                        "description": (
                            f"TCP SYN Flood: {len(dq_sf)} SYN-only frames in "
                            f"{sf_rule.window_seconds}s window (>={sf_rule.threshold})"
                        ),
                    }
                )

        # 3. ICMP Echo Burst
        icmp_rule = self.rules.get("ICMP_ANOMALY")
        if icmp_rule and icmp_rule.enabled and pkt.protocol == "ICMP":
            if pkt.src_ip not in self._icmp_win:
                self._prune_window_dict(self._icmp_win)
            dq_ic = self._icmp_win[pkt.src_ip]
            dq_ic.append(now)
            cutoff = now - icmp_rule.window_seconds
            while dq_ic and dq_ic[0] < cutoff:
                dq_ic.popleft()
            if len(dq_ic) >= icmp_rule.threshold and self._can_fire_locked(
                icmp_rule, pkt.src_ip, now
            ):
                fired.append(
                    {
                        "severity": icmp_rule.severity,
                        "source": "CUSTOM",
                        "protocol": "ICMP",
                        "src_ip": pkt.src_ip,
                        "src_port": None,
                        "dst_ip": pkt.dst_ip,
                        "dst_port": None,
                        "rule_id": icmp_rule.id,
                        "description": (
                            f"ICMP Echo burst: {len(dq_ic)} requests in "
                            f"{icmp_rule.window_seconds}s exceeding threshold ({icmp_rule.threshold})"
                        ),
                    }
                )

        # 4. Brute Force Auth Port Pattern
        bf_rule = self.rules.get("BRUTE_FORCE_AUTH")
        if (
            bf_rule
            and bf_rule.enabled
            and pkt.protocol == "TCP"
            and pkt.dst_port in self.AUTH_PORTS
            and ("S" in pkt.flags or not pkt.flags)
        ):
            key3 = (pkt.src_ip, pkt.dst_ip, pkt.dst_port)
            if key3 not in self._brute_win:
                self._prune_window_dict(self._brute_win)
            dq_bf = self._brute_win[key3]
            dq_bf.append(now)
            cutoff = now - bf_rule.window_seconds
            while dq_bf and dq_bf[0] < cutoff:
                dq_bf.popleft()
            if len(dq_bf) >= bf_rule.threshold and self._can_fire_locked(
                bf_rule, f"{pkt.src_ip}->{pkt.dst_ip}:{pkt.dst_port}", now
            ):
                fired.append(
                    {
                        "severity": bf_rule.severity,
                        "source": "CUSTOM",
                        "protocol": "TCP",
                        "src_ip": pkt.src_ip,
                        "src_port": pkt.src_port,
                        "dst_ip": pkt.dst_ip,
                        "dst_port": pkt.dst_port,
                        "rule_id": bf_rule.id,
                        "description": (
                            f"Auth Brute Force: {len(dq_bf)} connection attempts to port "
                            f"{pkt.dst_port} in {bf_rule.window_seconds}s"
                        ),
                    }
                )

        # 5. Suspicious DNS Burst
        dns_rule = self.rules.get("DNS_ANOMALY")
        if dns_rule and dns_rule.enabled and pkt.protocol == "DNS":
            if pkt.src_ip not in self._dns_win:
                self._prune_window_dict(self._dns_win)
            dq_dns = self._dns_win[pkt.src_ip]
            dq_dns.append((now, pkt.info))
            cutoff = now - dns_rule.window_seconds
            while dq_dns and dq_dns[0][0] < cutoff:
                dq_dns.popleft()
            if len(dq_dns) >= dns_rule.threshold and self._can_fire_locked(
                dns_rule, pkt.src_ip, now
            ):
                fired.append(
                    {
                        "severity": dns_rule.severity,
                        "source": "CUSTOM",
                        "protocol": "DNS",
                        "src_ip": pkt.src_ip,
                        "src_port": pkt.src_port,
                        "dst_ip": pkt.dst_ip,
                        "dst_port": pkt.dst_port,
                        "rule_id": dns_rule.id,
                        "description": (
                            f"DNS Anomaly: {len(dq_dns)} DNS queries from {pkt.src_ip} "
                            f"in {dns_rule.window_seconds}s"
                        ),
                    }
                )

        return fired

    def get_snapshot(self, window: str = "1m") -> dict:
        """Return current KPIs, throughput chart series, and protocol distribution."""
        window_map = {"1m": 30, "5m": 120, "15m": 300}
        bucket_limit = window_map.get(window, 30)

        with self._lock:
            now_sec = int(time.time())
            self._roll_second_locked(now_sec)

            history = list(self.throughput_history)[-bucket_limit:]
            latest = history[-1] if history else {"normal_pps": 0, "anomaly_pps": 0}
            current_pps = latest["normal_pps"] + latest["anomaly_pps"]

            total = max(self.total_packets, 1)
            proto_order = ["TCP", "UDP", "DNS", "ICMP", "Other"]
            proto_breakdown = []
            for p in proto_order:
                cnt = self.protocol_counts.get(p, 0)
                pct = round((cnt / total) * 100.0, 1) if self.total_packets > 0 else 0.0
                proto_breakdown.append({"protocol": p, "count": cnt, "percent": pct})

            top_talkers = [
                {
                    "ip": ip,
                    "packets": cnt,
                    "bytes": self.talker_bytes.get(ip, 0),
                }
                for ip, cnt in self.talker_packets.most_common(6)
            ]

            return {
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "current_pps": current_pps,
                "active_ips": len(self.active_ips),
                "latency_ms": self.last_latency_ms,
                "throughput": history,
                "protocols": proto_breakdown,
                "top_talkers": top_talkers,
            }

    def get_packets(
        self, protocol: str = "ALL", search: str = "", limit: int = 100
    ) -> List[dict]:
        """Return filtered recent packets from the ring buffer."""
        with self._lock:
            packets = list(self.recent_packets)

        proto_u = protocol.upper() if protocol else "ALL"
        q = search.strip().lower()
        out: List[dict] = []
        for p in packets:
            if proto_u != "ALL" and p["protocol"].upper() != proto_u:
                continue
            if q:
                hay = f"{p['src_ip']} {p['dst_ip']} {p['src_port']} {p['dst_port']} {p['info']} {p['flags']}".lower()
                if q not in hay:
                    continue
            out.append(p)
            if len(out) >= limit:
                break
        return out
