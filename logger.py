"""Application & error logging (feature: Logging). Files: logs/secureflow.log, logs/error.log"""
import os, logging
from logging.handlers import RotatingFileHandler
import config

LOG_DIR = os.path.join(config.BASE_DIR, "logs")
FILES = ("secureflow.log", "error.log")

def setup():
    log = logging.getLogger("secureflow")
    if log.handlers:
        return log
    os.makedirs(LOG_DIR, exist_ok=True)
    log.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
    for name, level in zip(FILES, (logging.INFO, logging.ERROR)):
        h = RotatingFileHandler(os.path.join(LOG_DIR, name), maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        h.setLevel(level); h.setFormatter(fmt); log.addHandler(h)
    sh = logging.StreamHandler(); sh.setFormatter(fmt); log.addHandler(sh)
    return log

def tail(name="secureflow.log", n=150):
    if name not in FILES:
        name = FILES[0]
    try:
        with open(os.path.join(LOG_DIR, name), encoding="utf-8", errors="replace") as f:
            return f.readlines()[-n:]
    except OSError:
        return []
