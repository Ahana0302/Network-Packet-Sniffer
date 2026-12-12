"""
sniffer.py
------------------------------------------------------------
Professional Packet Capture Engine

Uses Scapy AsyncSniffer for reliable packet capture.

Author: Soumik Saha
"""

from __future__ import annotations

import logging
import threading
from typing import Callable, Optional

from scapy.all import AsyncSniffer

from parser import PacketParser
from packet import PacketData
from config import (
    DEFAULT_INTERFACE,
    DEFAULT_CAPTURE_FILTER,
    PROMISCUOUS_MODE
)


logger = logging.getLogger(__name__)


class PacketSniffer:
    """
    Professional packet capture engine.

    Responsibilities
    ----------------
    • Capture packets
    • Parse packets
    • Store packets
    • Notify GUI

    Does NOT update Tkinter directly.
    """

    def __init__(
        self,
        database,
        packet_callback: Optional[Callable[[PacketData], None]] = None,
        interface: Optional[str] = DEFAULT_INTERFACE,
        packet_filter: Optional[str] = DEFAULT_CAPTURE_FILTER,
        promiscuous: bool = PROMISCUOUS_MODE,
    ):

        self.database = database

        self.packet_callback = packet_callback

        self.interface = interface

        self.packet_filter = packet_filter

        self.promiscuous = promiscuous

        self.sniffer: Optional[AsyncSniffer] = None

        self.running = False

        self._state_lock = threading.Lock()

    # ---------------------------------------------------------
    # Packet Callback
    # ---------------------------------------------------------

    def _handle_packet(self, raw_packet):

        try:

            parsed = PacketParser.parse(raw_packet)

            if parsed is None:
                return

            self.database.insert_packet(parsed)

            if self.packet_callback:

                self.packet_callback(parsed)

        except Exception:

            logger.exception("Error processing packet")

    # ---------------------------------------------------------
    # Start Capture
    # ---------------------------------------------------------

    def start(self):

        with self._state_lock:

            if self.running:
                logger.info("Sniffer already running.")
                return

            logger.info("Starting packet capture...")

            try:

                self.sniffer = AsyncSniffer(

                    iface=self.interface,

                    filter=self.packet_filter,

                    promisc=self.promiscuous,

                    prn=self._handle_packet,

                    store=False

                )

                self.sniffer.start()

            except PermissionError as e:

                self.sniffer = None

                logger.error(
                    "Packet capture failed due to insufficient "
                    "privileges. Run the application as "
                    "Administrator (Windows) or with root / "
                    "CAP_NET_RAW (Linux/macOS). Details: %s", e
                )

                raise PermissionError(
                    "Packet capture requires elevated privileges. "
                    "Run as Administrator (Windows) or with sudo / "
                    "CAP_NET_RAW (Linux/macOS)."
                ) from e

            except Exception as e:

                self.sniffer = None

                logger.exception(
                    "Failed to start packet capture on "
                    "interface %r.", self.interface
                )

                raise

            self.running = True

            logger.info("Packet capture started.")
    # ---------------------------------------------------------
    # Stop Capture
    # ---------------------------------------------------------

    def stop(self):

        with self._state_lock:

            if not self.running:
                return

            try:

                if self.sniffer is not None:

                    self.sniffer.stop(join=True)

            except Exception:

                logger.exception(
                    "Error while stopping packet capture "
                    "(sniffer may have already stopped)."
                )

            finally:

                self.sniffer = None

                self.running = False

                logger.info("Packet capture stopped.")

    # ---------------------------------------------------------
    # Restart
    # ---------------------------------------------------------

    def restart(self):

        self.stop()

        self.start()

    # ---------------------------------------------------------
    # Change Interface
    # ---------------------------------------------------------

    def set_interface(self, interface: str):
        with self._state_lock:
            self.interface = interface

    # ---------------------------------------------------------
    # Change Capture Filter
    # ---------------------------------------------------------

    def set_filter(self, capture_filter: Optional[str]):
        with self._state_lock:
            self.packet_filter = capture_filter

    # ---------------------------------------------------------
    # Change Promiscuous Mode
    # ---------------------------------------------------------

    def set_promiscuous(self, promiscuous: bool):
        with self._state_lock:
            self.promiscuous = promiscuous

    # ---------------------------------------------------------
    # Running Status
    # ---------------------------------------------------------

    @property
    def is_running(self) -> bool:

        return self.running