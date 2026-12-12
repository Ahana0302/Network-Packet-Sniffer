"""
packet.py
---------------------------------------------------------
Packet Data Model

Network Packet Sniffer & Analyzer

Author: Soumik Saha
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class PacketData:
    """
    Represents a parsed network packet.
    """

    # --------------------------------------------------
    # Time
    # --------------------------------------------------

    timestamp: str

    # --------------------------------------------------
    # Layer 2
    # --------------------------------------------------

    source_mac: str

    destination_mac: str

    # --------------------------------------------------
    # Layer 3
    # --------------------------------------------------

    source_ip: str

    destination_ip: str

    ip_version: str

    ttl: int

    # --------------------------------------------------
    # Layer 4
    # --------------------------------------------------

    source_port: int

    destination_port: int

    protocol: str

    tcp_flags: str

    # --------------------------------------------------
    # Packet Information
    # --------------------------------------------------

    packet_size: int

    payload_size: int

    hostname: str

    direction: str

    # --------------------------------------------------
    # Database Row ID
    # --------------------------------------------------
    #
    # Only populated after a packet has been read back
    # from SQLite (see from_row()). Freshly parsed packets
    # (straight out of PacketParser.parse()) won't have
    # this yet since the id is assigned by SQLite on
    # insert. Must stay last since it's the only field
    # with a default (dataclass rule: fields with defaults
    # must follow fields without defaults).
    # --------------------------------------------------

    id: int | None = None

    # ==================================================
    # SQLite Row -> PacketData
    # ==================================================

    @classmethod
    def from_row(cls, row) -> "PacketData":
        """
        Reconstruct a PacketData object from a sqlite3.Row
        (or any mapping with the same keys) fetched from
        the packets table.
        """

        return cls(

            timestamp=row["timestamp"],

            source_mac=row["source_mac"],

            destination_mac=row["destination_mac"],

            source_ip=row["source_ip"],

            destination_ip=row["destination_ip"],

            ip_version=row["ip_version"],

            ttl=row["ttl"],

            source_port=row["source_port"],

            destination_port=row["destination_port"],

            protocol=row["protocol"],

            tcp_flags=row["tcp_flags"],

            packet_size=row["packet_size"],

            payload_size=row["payload_size"],

            hostname=row["hostname"],

            direction=row["direction"],

            id=row["id"]

        )

    # ==================================================
    # SQLite
    # ==================================================

    def to_tuple(self):
        """
        Convert packet into a tuple for SQLite insertion.
        """

        return (

            self.timestamp,

            self.source_mac,

            self.destination_mac,

            self.source_ip,

            self.destination_ip,

            self.ip_version,

            self.ttl,

            self.source_port,

            self.destination_port,

            self.protocol,

            self.tcp_flags,

            self.packet_size,

            self.payload_size,

            self.hostname,

            self.direction

        )

    # ==================================================
    # GUI
    # ==================================================

    def to_display_tuple(self):
        """
        Returns the fields displayed in Treeview, in the
        same order as config.TREE_COLUMNS (ID first).
        """

        return (

            self.id,

            self.timestamp,

            self.source_ip,

            self.destination_ip,

            self.source_port,

            self.destination_port,

            self.protocol,

            self.packet_size,

            self.ttl,

            self.direction

        )

    # ==================================================
    # Dictionary
    # ==================================================

    def to_dict(self):

        return {

            "id": self.id,

            "timestamp": self.timestamp,

            "source_mac": self.source_mac,

            "destination_mac": self.destination_mac,

            "source_ip": self.source_ip,

            "destination_ip": self.destination_ip,

            "ip_version": self.ip_version,

            "ttl": self.ttl,

            "source_port": self.source_port,

            "destination_port": self.destination_port,

            "protocol": self.protocol,

            "tcp_flags": self.tcp_flags,

            "packet_size": self.packet_size,

            "payload_size": self.payload_size,

            "hostname": self.hostname,

            "direction": self.direction

        }

    # ==================================================
    # String
    # ==================================================

    def __str__(self):

        return (

            f"[{self.timestamp}] "

            f"{self.source_ip}:{self.source_port}"

            f" -> "

            f"{self.destination_ip}:{self.destination_port}"

            f" | "

            f"{self.protocol}"

            f" | "

            f"TTL={self.ttl}"

            f" | "

            f"{self.packet_size} Bytes"

        )