"""
parser.py
---------------------------------------------------------
Professional Packet Parser

Parses Scapy packets into PacketData objects.

Author: Soumik Saha
"""

from __future__ import annotations

import socket
import ipaddress
import logging

from functools import lru_cache
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether, ARP

from packet import PacketData
from config import ENABLE_HOSTNAME_LOOKUP, HOSTNAME_CACHE_SIZE

logger = logging.getLogger(__name__)

# -----------------------------------------------------
# Background DNS Resolution
# -----------------------------------------------------
#
# socket.gethostbyaddr() is a blocking network call and
# has no built-in timeout. Running it directly on the
# capture thread (inside parse()) can stall/drop packets
# if a DNS server is slow or unresponsive. Lookups are
# submitted to a small worker pool instead, and parse()
# only waits up to _HOSTNAME_LOOKUP_TIMEOUT seconds for
# a result — if it isn't ready yet, the packet still
# gets processed immediately and the lookup finishes in
# the background, populating the cache for next time.
# -----------------------------------------------------

_HOSTNAME_EXECUTOR = ThreadPoolExecutor(
    max_workers=4,
    thread_name_prefix="dns-lookup"
)

_HOSTNAME_LOOKUP_TIMEOUT = 0.3  # seconds


class PacketParser:
    """
    Parses raw Scapy packets into PacketData.
    """

    # -----------------------------------------------------
    # Reverse DNS Lookup (blocking, runs in worker thread)
    # -----------------------------------------------------

    @staticmethod
    @lru_cache(maxsize=HOSTNAME_CACHE_SIZE)
    def _blocking_resolve(ip: str) -> str:
        """
        Actual blocking reverse-DNS lookup. Only ever
        called from the background thread pool, never
        directly from the capture thread.
        """
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return "Unknown"

    # -----------------------------------------------------
    # Reverse DNS Lookup (non-blocking entry point)
    # -----------------------------------------------------

    @staticmethod
    def _resolve_hostname(ip: str) -> str:
        """
        Resolve hostname without blocking the capture
        thread for more than _HOSTNAME_LOOKUP_TIMEOUT
        seconds. Successful lookups are cached, so once
        a hostname has been resolved once, later packets
        to/from the same IP return instantly.
        """
        if not ENABLE_HOSTNAME_LOOKUP:
            return "Disabled"

        future = _HOSTNAME_EXECUTOR.submit(
            PacketParser._blocking_resolve, ip
        )

        try:
            return future.result(timeout=_HOSTNAME_LOOKUP_TIMEOUT)
        except FutureTimeoutError:
            return "Resolving..."
        except Exception:
            return "Unknown"
    # -----------------------------------------------------
    # Determine Packet Direction
    # -----------------------------------------------------

    @staticmethod
    def _direction(src_ip: str) -> str:
        """
        Determine packet direction using ipaddress.
        """

        try:

            address = ipaddress.ip_address(src_ip)

            if address.is_private:
                return "Outgoing"

            if address.is_loopback:
                return "Loopback"

            if address.is_multicast:
                return "Multicast"

            if address.is_reserved:
                return "Reserved"

            if address.is_unspecified:
                return "Unspecified"

            return "Incoming"

        except ValueError:

            return "Unknown"
    # -----------------------------------------------------
    # Main Parser
    # -----------------------------------------------------

    @staticmethod
    def parse(packet):

        try:

            timestamp = datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )

            source_mac = "N/A"
            destination_mac = "N/A"

            source_ip = "N/A"
            destination_ip = "N/A"

            ip_version = "N/A"

            ttl = 0

            source_port = 0
            destination_port = 0

            protocol = "OTHER"

            tcp_flags = "-"

            packet_size = len(packet)

            payload_size = 0

            hostname = "Unknown"

            direction = "Unknown"

            # -----------------------------------------
            # Ethernet
            # -----------------------------------------

            if packet.haslayer(Ether):

                source_mac = packet[Ether].src
                destination_mac = packet[Ether].dst

            # -----------------------------------------
            # IPv4
            # -----------------------------------------

            if packet.haslayer(IP):

                ip = packet[IP]

                source_ip = ip.src
                destination_ip = ip.dst

                ttl = ip.ttl

                ip_version = "IPv4"

                hostname = PacketParser._resolve_hostname(
                    destination_ip
                )

                direction = PacketParser._direction(
                    source_ip
                )

            # -----------------------------------------
            # IPv6
            # -----------------------------------------

            elif packet.haslayer(IPv6):

                ip = packet[IPv6]

                source_ip = ip.src
                destination_ip = ip.dst

                ttl = ip.hlim

                ip_version = "IPv6"

                hostname = PacketParser._resolve_hostname(
                    destination_ip
                )

                direction = PacketParser._direction(
                    source_ip
                )

            # -----------------------------------------
            # ARP
            # -----------------------------------------

            elif packet.haslayer(ARP):

                arp = packet[ARP]

                protocol = "ARP"

                source_ip = arp.psrc
                destination_ip = arp.pdst

                direction = "LAN"

            # -----------------------------------------
            # TCP
            # -----------------------------------------

            if packet.haslayer(TCP):

                tcp = packet[TCP]

                protocol = "TCP"

                source_port = tcp.sport
                destination_port = tcp.dport

                tcp_flags = str(tcp.flags)

                payload_size = len(bytes(tcp.payload))

            # -----------------------------------------
            # UDP
            # -----------------------------------------

            elif packet.haslayer(UDP):

                udp = packet[UDP]

                protocol = "UDP"

                source_port = udp.sport
                destination_port = udp.dport

                payload_size = len(bytes(udp.payload))

            # -----------------------------------------
            # ICMP
            # -----------------------------------------

            elif packet.haslayer(ICMP):

                protocol = "ICMP"

                payload_size = len(bytes(packet[ICMP].payload))

            return PacketData(

                timestamp=timestamp,

                source_mac=source_mac,
                destination_mac=destination_mac,

                source_ip=source_ip,
                destination_ip=destination_ip,

                ip_version=ip_version,

                ttl=ttl,

                source_port=source_port,
                destination_port=destination_port,

                protocol=protocol,

                tcp_flags=tcp_flags,

                packet_size=packet_size,

                payload_size=payload_size,

                hostname=hostname,

                direction=direction

            )

        except Exception as e:

            logger.exception(
                "Packet parsing failed: %s", e
            )

            return None