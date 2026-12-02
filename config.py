"""Configurable IDS thresholds, persisted in config.json (feature: Rule Configuration)."""
import os, json, threading
from detector import DEFAULT_CFG

BASE_DIR = os.environ.get("SECUREFLOW_HOME") or os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
LIMITS = {"scan_ports": (2, 1000), "scan_window": (1, 3600), "repeat_syn": (2, 10000), "repeat_window": (1, 3600),
          "rate_pkts": (10, 1000000), "rate_window": (1, 3600), "icmp_pkts": (5, 100000), "icmp_window": (1, 3600),
          "cooldown": (0, 86400)}
KEYS = list(LIMITS) + ["sensitive_ports"]
_lock = threading.Lock()

def defaults():
    return {k: (list(DEFAULT_CFG[k]) if isinstance(DEFAULT_CFG[k], list) else DEFAULT_CFG[k]) for k in KEYS}

def validate(data):
    clean, errors = {}, []
    for k, (lo, hi) in LIMITS.items():
        if k in data:
            try:
                v = int(data[k])
                if not lo <= v <= hi: raise ValueError
                clean[k] = v
            except (ValueError, TypeError):
                errors.append(f"{k} must be an integer between {lo} and {hi}")
    if "sensitive_ports" in data:
        raw = data["sensitive_ports"]
        try:
            ports = [int(x) for x in (raw.split(",") if isinstance(raw, str) else raw) if str(x).strip() != ""]
            if any(not 1 <= p <= 65535 for p in ports): raise ValueError
            clean["sensitive_ports"] = sorted(set(ports))
        except (ValueError, TypeError):
            errors.append("sensitive_ports must be comma-separated ports (1-65535)")
    return clean, errors

def load():
    cfg = defaults()
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            clean, _ = validate(json.load(f)); cfg.update(clean)
    except (OSError, ValueError):
        pass
    return cfg

def save(clean):
    with _lock:
        cfg = load(); cfg.update(clean)
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    return cfg

def reset():
    with _lock:
        cfg = defaults()
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    return cfg
