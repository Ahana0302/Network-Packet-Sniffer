"""
config.py
---------------------------------------------------------
Configuration file for the
Network Packet Sniffer & Analyzer

Author: Soumik Saha
"""

from pathlib import Path

# ==========================================================
# APPLICATION INFORMATION
# ==========================================================

APP_NAME = "Network Packet Sniffer & Analyzer"

APP_VERSION = "1.0.0"

AUTHOR = "Soumik Saha"

# ==========================================================
# PROJECT DIRECTORIES
# ==========================================================

BASE_DIR = Path(__file__).resolve().parent

DATABASE_DIR = BASE_DIR

LOG_DIR = BASE_DIR / "logs"

EXPORT_DIR = BASE_DIR / "exports"

# Create required directories automatically
LOG_DIR.mkdir(exist_ok=True)
EXPORT_DIR.mkdir(exist_ok=True)

# ==========================================================
# DATABASE
# ==========================================================

DATABASE_NAME = "packets.db"

DATABASE_PATH = DATABASE_DIR / DATABASE_NAME

# ==========================================================
# DATABASE PERFORMANCE
# ==========================================================

DATABASE_BATCH_SIZE = 100

DATABASE_AUTO_FLUSH = True

DATABASE_FLUSH_INTERVAL = 1.0

# ==========================================================
# GUI
# ==========================================================

WINDOW_TITLE = APP_NAME

WINDOW_WIDTH = 1400

WINDOW_HEIGHT = 800

MIN_WINDOW_WIDTH = 1200

MIN_WINDOW_HEIGHT = 700

GUI_REFRESH_INTERVAL = 100  # milliseconds

MAX_VISIBLE_PACKETS = 1000

THEME = "default"

# ==========================================================
# NETWORK CAPTURE
# ==========================================================

DEFAULT_INTERFACE = None

DEFAULT_CAPTURE_FILTER = None

PROMISCUOUS_MODE = True

STORE_RAW_PACKETS = False

# ==========================================================
# PROTOCOLS
# ==========================================================

SUPPORTED_PROTOCOLS = (
    "ALL",
    "TCP",
    "UDP",
    "ICMP",
    "ARP",
    "OTHER"
)

# ==========================================================
# TREEVIEW SETTINGS
# ==========================================================

TREE_COLUMNS = (

    "ID",

    "Timestamp",

    "Source IP",

    "Destination IP",

    "Source Port",

    "Destination Port",

    "Protocol",

    "Packet Size",

    "TTL",

    "Direction"

)

# NOTE: This order (after "ID") must always match
# PacketData.to_display_tuple() in packet.py exactly,
# field for field. If you add/remove a column here,
# update to_display_tuple() the same way.

COLUMN_WIDTH = {

    "ID": 60,

    "Timestamp": 170,

    "Source IP": 170,

    "Destination IP": 170,

    "Source Port": 100,

    "Destination Port": 120,

    "Protocol": 90,

    "Packet Size": 90,

    "TTL": 70,

    "Direction": 100

}

# ==========================================================
# PROTOCOL COLORS
# ==========================================================

PROTOCOL_COLORS = {

    "TCP": "#CCE5FF",

    "UDP": "#D4EDDA",

    "ICMP": "#FFF3CD",

    "ARP": "#F8D7DA",

    "OTHER": "#F2F2F2"

}

# ==========================================================
# EXPORT
# ==========================================================

CSV_EXPORT_NAME = "captured_packets.csv"

JSON_EXPORT_NAME = "captured_packets.json"

PCAP_EXPORT_NAME = "captured_packets.pcap"

# ==========================================================
# LOGGING
# ==========================================================

LOG_FILE = LOG_DIR / "packet_sniffer.log"

LOG_LEVEL = "INFO"

LOG_FORMAT = (
    "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
)

# ==========================================================
# SEARCH
# ==========================================================

SEARCH_PLACEHOLDER = "Search by IP or Protocol..."

# ==========================================================
# STATUS BAR
# ==========================================================

STATUS_READY = "Ready"

STATUS_SNIFFING = "Capturing Packets..."

STATUS_STOPPED = "Capture Stopped"

STATUS_EXPORTING = "Exporting..."

STATUS_SEARCHING = "Searching..."

# ==========================================================
# STATISTICS
# ==========================================================

ENABLE_PROTOCOL_STATISTICS = True

ENABLE_PACKET_COUNTER = True

# ==========================================================
# SECURITY
# ==========================================================

ALLOW_NON_IP_PACKETS = True

MAX_PACKET_SIZE = 65535

SAVE_UNKNOWN_PROTOCOLS = True

# ==========================================================
# PERFORMANCE
# ==========================================================

QUEUE_SIZE = 5000  # max packets buffered for the GUI live-view queue (see gui.py)

# DATABASE_COMMIT_INTERVAL = 1

AUTO_SCROLL = True

AUTO_REFRESH_STATISTICS = True
# ==========================================================
# DNS / HOSTNAME LOOKUP
# ==========================================================

ENABLE_HOSTNAME_LOOKUP = False

HOSTNAME_CACHE_SIZE = 512