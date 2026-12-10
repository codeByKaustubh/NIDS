"""Configuration and runtime settings for NetSentinel Hybrid NIDS."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Dict

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "netsentinel.db"
CONFIG_PATH = DATA_DIR / "netsentinel_config.json"
DEFAULT_EVE_PATH = DATA_DIR / "suricata_eve.json"
ALLOWED_EVE_EXTENSIONS = {".json", ".jsonl"}
SURICATA_SYSTEM_LOG_DIR = Path(r"C:\Program Files\Suricata\log")


def resolve_safe_eve_path(raw_path: str, *, allow_system_suricata: bool = True) -> Path:
    """Validate and resolve a Suricata EVE JSON path inside approved directories."""
    cleaned = (raw_path or "").strip()
    if not cleaned or "\x00" in cleaned:
        raise ValueError("Suricata EVE path cannot be empty.")
    if cleaned.startswith("\\\\") or cleaned.startswith("//"):
        raise ValueError("UNC network paths are not permitted for Suricata EVE path.")

    candidate = Path(cleaned)
    if ".." in candidate.parts:
        raise ValueError("Path traversal segments ('..') are not permitted.")

    if not candidate.is_absolute():
        candidate = BASE_DIR / candidate

    resolved = candidate.resolve()
    if resolved.suffix.lower() not in ALLOWED_EVE_EXTENSIONS:
        raise ValueError("Suricata EVE path must end with .json or .jsonl.")

    allowed_roots = [DATA_DIR.resolve()]
    if allow_system_suricata and os.name == "nt":
        allowed_roots.append(SURICATA_SYSTEM_LOG_DIR.resolve())

    for root in allowed_roots:
        try:
            resolved.relative_to(root)
            return resolved
        except ValueError:
            continue

    raise ValueError(
        "Suricata EVE path must reside inside the application data directory or C:\\Program Files\\Suricata\\log."
    )


@dataclass
class RuleConfig:
    """Configuration for a single custom sliding-window detection rule."""

    id: str
    name: str
    description: str
    protocol: str
    severity: str
    threshold: int
    window_seconds: int
    cooldown_seconds: int = 10
    enabled: bool = True


def default_rules() -> Dict[str, RuleConfig]:
    """Return the default custom sliding-window detection rules."""
    return {
        "PORT_SCAN": RuleConfig(
            id="PORT_SCAN",
            name="TCP Port Scan",
            description="Detects a single source probing many unique destination ports in a short window.",
            protocol="TCP",
            severity="High",
            threshold=15,
            window_seconds=10,
            cooldown_seconds=8,
            enabled=True,
        ),
        "SYN_FLOOD_PATTERN": RuleConfig(
            id="SYN_FLOOD_PATTERN",
            name="TCP SYN Flood Pattern",
            description="Detects high-rate TCP SYN-only frames targeting a host/port without handshake completion.",
            protocol="TCP",
            severity="Critical",
            threshold=100,
            window_seconds=10,
            cooldown_seconds=8,
            enabled=True,
        ),
        "ICMP_ANOMALY": RuleConfig(
            id="ICMP_ANOMALY",
            name="ICMP Echo Burst",
            description="Detects abnormal ICMP Echo request bursts exceeding baseline threshold.",
            protocol="ICMP",
            severity="Medium",
            threshold=50,
            window_seconds=5,
            cooldown_seconds=8,
            enabled=True,
        ),
        "BRUTE_FORCE_AUTH": RuleConfig(
            id="BRUTE_FORCE_AUTH",
            name="Auth Service Brute Force",
            description="Detects repeated connection attempts to SSH/RDP/SMB/FTP ports (21, 22, 445, 3389).",
            protocol="TCP",
            severity="High",
            threshold=20,
            window_seconds=15,
            cooldown_seconds=10,
            enabled=True,
        ),
        "DNS_ANOMALY": RuleConfig(
            id="DNS_ANOMALY",
            name="Suspicious DNS Burst",
            description="Detects high-frequency DNS queries or suspicious high-entropy/C2-like domains.",
            protocol="DNS",
            severity="Medium",
            threshold=80,
            window_seconds=10,
            cooldown_seconds=10,
            enabled=True,
        ),
    }


@dataclass
class AppConfig:
    """Persisted NetSentinel application settings."""

    capture_mode: str = "simulation"  # "simulation" | "live" | "auto"
    selected_adapter: str = "auto"
    suricata_eve_path: str = str(DEFAULT_EVE_PATH)
    suricata_enabled: bool = True
    suricata_rule_count: int = 1842
    max_packet_buffer: int = 300
    retention_days: int = 30
    auto_start_capture: bool = True
    theme: str = "light"  # "light" | "dark"
    rules: Dict[str, RuleConfig] = field(default_factory=default_rules)

    def to_dict(self) -> dict:
        data = asdict(self)
        return data

    @classmethod
    def from_dict(cls, raw: dict) -> "AppConfig":
        defaults = default_rules()
        raw_rules = raw.get("rules", {})
        rule_field_names = {f.name for f in fields(RuleConfig)}
        merged_rules: Dict[str, RuleConfig] = {}
        for key, default_rule in defaults.items():
            if isinstance(raw_rules, dict) and key in raw_rules and isinstance(raw_rules[key], dict):
                filtered = {
                    k: v for k, v in raw_rules[key].items() if k in rule_field_names
                }
                merged = {**asdict(default_rule), **filtered}
                merged["threshold"] = max(1, min(100000, int(merged["threshold"])))
                merged["window_seconds"] = max(1, min(3600, int(merged["window_seconds"])))
                merged["cooldown_seconds"] = max(1, min(3600, int(merged["cooldown_seconds"])))
                if merged["severity"] not in {"Critical", "High", "Medium", "Low"}:
                    merged["severity"] = default_rule.severity
                merged["enabled"] = bool(merged["enabled"])
                merged_rules[key] = RuleConfig(**merged)
            else:
                merged_rules[key] = default_rule

        capture_mode = raw.get("capture_mode", "simulation")
        if capture_mode not in {"simulation", "live", "auto"}:
            capture_mode = "simulation"

        theme = raw.get("theme", "light")
        if theme not in {"light", "dark"}:
            theme = "light"

        raw_eve = str(raw.get("suricata_eve_path", str(DEFAULT_EVE_PATH)))
        try:
            eve_path = str(resolve_safe_eve_path(raw_eve))
        except ValueError:
            eve_path = str(DEFAULT_EVE_PATH)

        retention_days = max(1, min(3650, int(raw.get("retention_days", 30))))
        max_buffer = max(50, min(1000, int(raw.get("max_packet_buffer", 300))))

        return cls(
            capture_mode=capture_mode,
            selected_adapter=str(raw.get("selected_adapter", "auto"))[:200],
            suricata_eve_path=eve_path,
            suricata_enabled=bool(raw.get("suricata_enabled", True)),
            suricata_rule_count=max(0, int(raw.get("suricata_rule_count", 1842))),
            max_packet_buffer=max_buffer,
            retention_days=retention_days,
            auto_start_capture=bool(raw.get("auto_start_capture", True)),
            theme=theme,
            rules=merged_rules,
        )


def load_config(config_path: Path = CONFIG_PATH) -> AppConfig:
    """Load configuration from disk or create defaults."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if config_path.exists():
        try:
            raw = json.loads(config_path.read_text(encoding="utf-8"))
            return AppConfig.from_dict(raw)
        except Exception:
            pass
    cfg = AppConfig()
    save_config(cfg, config_path)
    return cfg


def save_config(cfg: AppConfig, config_path: Path = CONFIG_PATH) -> None:
    """Persist configuration to disk."""
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(json.dumps(cfg.to_dict(), indent=2), encoding="utf-8")
