import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB_PATH = PROJECT_ROOT / "netcause.db"
DEFAULT_DATA_DIR = PROJECT_ROOT / "data" / "fox"

# Syslog-style lines ("Oct 12 10:16:04 ...") carry no year.
# We take the year from this constant. CHECK IT after the dataset inventory
# (Step 1.7) and change it to the year seen in the Apache logs.
DEFAULT_SYSLOG_YEAR = 2022

SUPPORTED_SOURCES = ["apache", "auth", "dns", "vpn", "firewall", "pcap", "suricata", "zeek", "audit", "evtx"]


def database_path():
    return os.environ.get("NETCAUSE_DB", str(DEFAULT_DB_PATH))


SCOPE_LIMIT = max(1, int(os.getenv("NETCAUSE_SCOPE_LIMIT", "400000")))
UPLOAD_MB = max(1, int(os.getenv("NETCAUSE_UPLOAD_MB", "1024")))
CACHE_KB = max(1024, int(os.getenv("NETCAUSE_CACHE_KB", "65536")))
VERSION = "0.12.0-rc22"
