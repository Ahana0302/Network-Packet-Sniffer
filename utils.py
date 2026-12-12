"""
utils.py
---------------------------------------------------------
Utility functions for the
Network Packet Sniffer & Analyzer

Author: Soumik Saha
"""

from __future__ import annotations

import csv
import json
import logging
import socket
import sqlite3
from datetime import datetime
from ipaddress import ip_address
from pathlib import Path

from config import (
    EXPORT_DIR,
    LOG_DIR,
    LOG_FILE,
    LOG_FORMAT,
    LOG_LEVEL,
)


# =========================================================
# Logging
# =========================================================

def setup_logging():
    """
    Configure application logging.
    """

    LOG_DIR.mkdir(exist_ok=True)

    logging.basicConfig(
        filename=str(LOG_FILE),
        level=getattr(logging, LOG_LEVEL.upper(), logging.INFO),
        format=LOG_FORMAT,
    )


logger = logging.getLogger(__name__)


# =========================================================
# Log Viewing / Clearing
# =========================================================
#
# No automatic rotation or deletion here — packet_sniffer.log
# grows for as long as the user chooses to keep it. It's the
# user's call whether/when to clear it, via Tools > Clear Log
# in the GUI, the same way packets.db is only ever cleared
# explicitly via Tools > Clear Database.

def read_log() -> str:
    """
    Return the full current contents of the log file, or an
    explanatory placeholder if it doesn't exist yet.
    """
    if not LOG_FILE.exists():
        return "No log entries yet."

    try:
        return LOG_FILE.read_text(encoding="utf-8")
    except Exception:
        logger.exception("Failed to read log file.")
        return "Failed to read log file — see console for details."


def clear_log():
    """
    Truncate the log file to empty. Only ever called explicitly
    by the user (Tools > Clear Log) — never automatically.
    """
    try:
        LOG_FILE.write_text("", encoding="utf-8")
        logger.info("Log file cleared by user.")
    except Exception:
        logger.exception("Failed to clear log file.")
        raise


# =========================================================
# Time
# =========================================================

def current_timestamp() -> str:
    """
    Return current timestamp.
    """

    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def timestamped_filename(base_name: str) -> str:
    """
    Insert a filename-safe timestamp right before the extension,
    so successive exports never overwrite each other.

    e.g. "captured_packets.csv" -> "captured_packets_20260807_094512.csv"

    Uses %Y%m%d_%H%M%S (no colons/spaces) rather than
    current_timestamp()'s format, since colons aren't valid in
    Windows filenames.
    """

    path = Path(base_name)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    return f"{path.stem}_{timestamp}{path.suffix}"


# =========================================================
# Directories
# =========================================================

def ensure_directory(path: Path):
    """
    Create directory if missing.
    """

    Path(path).mkdir(parents=True, exist_ok=True)


# =========================================================
# IP Validation
# =========================================================

def is_valid_ip(ip: str) -> bool:

    try:

        ip_address(ip)

        return True

    except ValueError:

        return False


# =========================================================
# MAC Validation
# =========================================================

def is_valid_mac(mac: str) -> bool:

    parts = mac.split(":")

    if len(parts) != 6:
        return False

    try:

        return all(
            len(part) == 2 and
            int(part, 16) >= 0
            for part in parts
        )

    except ValueError:

        return False


# =========================================================
# Hostname
# =========================================================

# AFTER
# =========================================================
# Hostname
# =========================================================
#
# Deliberately removed: this used to be a plain blocking
# socket.gethostbyaddr() call with no timeout. If called
# from the Tkinter/GUI thread it can hang the whole app on
# a slow DNS server. PacketParser._resolve_hostname() in
# parser.py already solves this correctly (bounded thread
# pool + 0.3s timeout + lru_cache) — import and use that
# instead of resolving hostnames here.


# =========================================================
# Human Readable Size
# =========================================================

def format_bytes(num_bytes: int) -> str:
    """
    Convert bytes to readable units.
    """

    size = float(num_bytes)

    for unit in ("B", "KB", "MB", "GB", "TB"):

        if size < 1024:

            return f"{size:.2f} {unit}"

        size /= 1024

    return f"{size:.2f} PB"


# =========================================================
# CSV Export
# =========================================================

def export_to_csv(filename: str, rows):

    ensure_directory(EXPORT_DIR)

    filepath = EXPORT_DIR / filename

    with open(filepath, "w", newline="", encoding="utf-8") as file:

        writer = csv.writer(file)

        writer.writerow([
            "Timestamp",
            "Source MAC",
            "Destination MAC",
            "Source IP",
            "Destination IP",
            "IP Version",
            "TTL",
            "Source Port",
            "Destination Port",
            "Protocol",
            "TCP Flags",
            "Packet Size",
            "Payload Size",
            "Hostname",
            "Direction"
        ])

        writer.writerows(rows)

    logger.info("CSV exported to %s", filepath)

    return filepath


# =========================================================
# JSON Export
# =========================================================

def export_to_json(filename: str, packets):
    """
    Export packets to JSON.

    Accepts a list of dicts, PacketData objects, or
    sqlite3.Row objects — all are normalized to plain
    dicts before serialization.
    """

    ensure_directory(EXPORT_DIR)

    filepath = EXPORT_DIR / filename

    def normalize(packet):
        if isinstance(packet, dict):
            return packet
        if hasattr(packet, "to_dict"):
            return packet.to_dict()
        if isinstance(packet, sqlite3.Row):
            return dict(packet)
        raise TypeError(
            f"Cannot export packet of type {type(packet)!r} to JSON."
        )

    normalized = [normalize(p) for p in packets]

    with open(filepath, "w", encoding="utf-8") as file:

        json.dump(
            normalized,
            file,
            indent=4
        )

    logger.info("JSON exported to %s", filepath)

    return filepath


# =========================================================
# Exception Logging
# =========================================================

def log_exception(exception: Exception):

    logger.exception(str(exception))