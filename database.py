"""
database.py
---------------------------------------------------------
Professional SQLite Database Manager

Network Packet Sniffer & Analyzer

Author: Soumik Saha
"""

from __future__ import annotations

import sqlite3
import threading
import time
import logging
from packet import PacketData
from pathlib import Path
from typing import Iterable
from collections import deque
from config import (

    DATABASE_PATH,

    DATABASE_BATCH_SIZE,

    DATABASE_FLUSH_INTERVAL,

    DATABASE_AUTO_FLUSH

)

logger = logging.getLogger(__name__)


class Database:
    """
    High-performance SQLite database manager.

    Features
    --------
    ✔ Thread-safe
    ✔ WAL mode
    ✔ Buffered insertion
    ✔ Background auto-flush
    ✔ Bulk insert
    ✔ Context manager
    ✔ Automatic cleanup
    """

    def __init__(self, db_name: Path = DATABASE_PATH):

        self.db_name = str(db_name)

        self.lock = threading.RLock()

        self.connection = sqlite3.connect(

            self.db_name,

            check_same_thread=False

        )

        self.connection.row_factory = sqlite3.Row

        self.cursor = self.connection.cursor()

        # -------------------------------
        # Packet Buffer
        # -------------------------------

        self.packet_buffer = deque(maxlen=DATABASE_BATCH_SIZE * 20)
        self.dropped_packet_count = 0

        # -------------------------------
        # Flush Thread
        # -------------------------------

        self.running = True

        # -------------------------------
        # Configure Database
        # -------------------------------

        self._configure_database()

        self.create_table()

        # -------------------------------
        # Start Background Flush Thread
        # -------------------------------

        if DATABASE_AUTO_FLUSH:

            self.flush_thread = threading.Thread(

                target=self._flush_worker,

                daemon=True

            )

            self.flush_thread.start()

            logger.info(
                "Database auto-flush thread started."
            )

    # =====================================================
    # Context Manager
    # =====================================================

    def __enter__(self):

        return self

    def __exit__(self, exc_type, exc_val, exc_tb):

        self.close()

    # =====================================================
    # SQLite Optimization
    # =====================================================

    def _configure_database(self):

        with self.lock:

            self.cursor.execute(
                "PRAGMA foreign_keys = ON"
            )

            self.cursor.execute(
                "PRAGMA journal_mode = WAL"
            )

            self.cursor.execute(
                "PRAGMA synchronous = NORMAL"
            )

            self.cursor.execute(
                "PRAGMA temp_store = MEMORY"
            )

            self.cursor.execute(
                "PRAGMA cache_size = -20000"
            )

            self.cursor.execute(
                "PRAGMA busy_timeout = 5000"
            )

            self.connection.commit()

            logger.info(
                "SQLite configured successfully."
            )

    # =====================================================
    # Background Flush Worker
    # =====================================================

    def _flush_worker(self):

        # Periodically merge the WAL back into packets.db instead
        # of only doing this on close(). Without this, the WAL
        # can grow unbounded for as long as the app stays open —
        # SQLite's own default auto-checkpoint only fires once
        # the WAL crosses ~4MB, which a light/moderate capture
        # session may never reach in one sitting.
        CHECKPOINT_EVERY_N_FLUSHES = 30

        flush_cycles = 0

        while self.running:

            time.sleep(
                DATABASE_FLUSH_INTERVAL
            )

            try:

                self.flush()

                flush_cycles += 1

                if flush_cycles >= CHECKPOINT_EVERY_N_FLUSHES:

                    flush_cycles = 0

                    with self.lock:

                        self.cursor.execute(
                            "PRAGMA wal_checkpoint(PASSIVE)"
                        )

            except Exception:

                logger.exception(
                    "Database flush failed."
                )

    # =====================================================
    # Create Table
    # =====================================================

    def create_table(self):

        with self.lock:

            self.cursor.execute("""

            CREATE TABLE IF NOT EXISTS packets(

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                timestamp TEXT NOT NULL,

                source_mac TEXT,

                destination_mac TEXT,

                source_ip TEXT,

                destination_ip TEXT,

                ip_version TEXT,

                ttl INTEGER,

                source_port INTEGER,

                destination_port INTEGER,

                protocol TEXT,

                tcp_flags TEXT,

                packet_size INTEGER,

                payload_size INTEGER,

                hostname TEXT,

                direction TEXT

            )

            """)

            # --------------------------
            # Performance Indexes
            # --------------------------

            self.cursor.execute("""

            CREATE INDEX IF NOT EXISTS idx_source_ip

            ON packets(source_ip)

            """)

            self.cursor.execute("""

            CREATE INDEX IF NOT EXISTS idx_destination_ip

            ON packets(destination_ip)

            """)

            self.cursor.execute("""

            CREATE INDEX IF NOT EXISTS idx_protocol

            ON packets(protocol)

            """)

            self.cursor.execute("""

            CREATE INDEX IF NOT EXISTS idx_timestamp

            ON packets(timestamp)

            """)

            self.connection.commit()

            logger.info(
                "Packet table initialized."
            )

    # =====================================================
    # Buffer Packet
    # =====================================================
    def insert_packet(self, packet: PacketData):
        """
        Buffer a PacketData object.

        The packet is written to SQLite later by the
        background flush thread or when the buffer
        reaches DATABASE_BATCH_SIZE.
        """

        if not self.running:
            # Shutdown already in progress / connection may be
            # closing on another thread — drop silently instead
            # of risking a write against a closed connection.
            return

        with self.lock:

            was_full = len(self.packet_buffer) == self.packet_buffer.maxlen

            self.packet_buffer.append(packet)

            if was_full:
                self.dropped_packet_count += 1
                logger.warning(
                    "Packet buffer full — oldest packet dropped "
                    "(total dropped: %d). Flush may be failing.",
                    self.dropped_packet_count
                )

            if len(self.packet_buffer) >= DATABASE_BATCH_SIZE:

                self.flush()
    # =====================================================
    # Buffer Multiple Packets
    # =====================================================

    def insert_packets(self, packets: Iterable[PacketData]):
        """
        Buffer multiple PacketData objects.
        """

        if not self.running:
            return

        with self.lock:

            self.packet_buffer.extend(packets)

            if len(self.packet_buffer) >= DATABASE_BATCH_SIZE:

                self.flush()
    # =====================================================
    # Row Conversion
    # =====================================================

    @staticmethod
    def rows_to_dicts(rows):
        """
        Convert sqlite3.Row results into plain dicts.

        sqlite3.Row objects are NOT JSON-serializable on
        their own. Use this before passing DB results to
        utils.export_to_json().
        """

        return [dict(row) for row in rows]

    # =====================================================
    # Fetch All
    # =====================================================

    def fetch_all_packets(self):

        with self.lock:

            self.cursor.execute("""

            SELECT *

            FROM packets

            ORDER BY id DESC

            """)

            return self.cursor.fetchall()

    # =====================================================
    # Fetch Latest
    # =====================================================

    def fetch_latest_packets(self, limit=100):

        with self.lock:

            self.cursor.execute(

                """

                SELECT *

                FROM packets

                ORDER BY id DESC

                LIMIT ?

                """,

                (limit,)

            )

            return self.cursor.fetchall()

    # =====================================================
    # Search
    # =====================================================

    def search_packets(self, keyword):

        keyword = f"%{keyword}%"

        with self.lock:

            self.cursor.execute(

                """

                SELECT *

                FROM packets

                WHERE

                    source_ip LIKE ?

                    OR destination_ip LIKE ?

                    OR source_mac LIKE ?

                    OR destination_mac LIKE ?

                    OR protocol LIKE ?

                    OR hostname LIKE ?

                    OR direction LIKE ?

                ORDER BY id DESC

                """,

                (

                    keyword,

                    keyword,

                    keyword,

                    keyword,

                    keyword,

                    keyword,

                    keyword

                )

            )

            return self.cursor.fetchall()

    # =====================================================
    # Filter by Protocol
    # =====================================================

    def get_packets_by_protocol(self, protocol):

        with self.lock:

            self.cursor.execute(

                """

                SELECT *

                FROM packets

                WHERE protocol=?

                ORDER BY id DESC

                """,

                (protocol,)

            )

            return self.cursor.fetchall()

    # =====================================================
    # Packet Count
    # =====================================================

    def get_packet_count(self):

        with self.lock:

            self.cursor.execute(

                """

                SELECT COUNT(*)

                FROM packets

                """

            )

            return self.cursor.fetchone()[0]

    # =====================================================
    # Protocol Statistics
    # =====================================================

    def get_protocol_statistics(self):

        with self.lock:

            self.cursor.execute(

                """

                SELECT

                    protocol,

                    COUNT(*) AS total

                FROM packets

                GROUP BY protocol

                ORDER BY total DESC

                """

            )

            return self.cursor.fetchall()

    # =====================================================
    # Top Source IPs
    # =====================================================

    def get_top_source_ips(self, limit=10):

        with self.lock:

            self.cursor.execute(

                """

                SELECT

                    source_ip,

                    COUNT(*) AS total

                FROM packets

                GROUP BY source_ip

                ORDER BY total DESC

                LIMIT ?

                """,

                (limit,)

            )

            return self.cursor.fetchall()

    # =====================================================
    # Top Destination IPs
    # =====================================================

    def get_top_destination_ips(self, limit=10):

        with self.lock:

            self.cursor.execute(

                """

                SELECT

                    destination_ip,

                    COUNT(*) AS total

                FROM packets

                GROUP BY destination_ip

                ORDER BY total DESC

                LIMIT ?

                """,

                (limit,)

            )

            return self.cursor.fetchall()

    # =====================================================
    # Delete Packet
    # =====================================================

    def delete_packet(self, packet_id):

        with self.lock:

            self.cursor.execute(

                """

                DELETE

                FROM packets

                WHERE id=?

                """,

                (packet_id,)

            )

            self.connection.commit()

    # =====================================================
    # Clear Database
    # =====================================================

    def clear_database(self):
        """
        Permanently deletes all packets — both already on disk
        and any still sitting in the in-memory write buffer that
        haven't been flushed yet. Without clearing the buffer
        too, packets captured just before this call would
        silently reappear moments later when the background
        flush thread writes them.

        VACUUM rebuilds the database, but in WAL mode that
        rebuilt content lands in packets.db-wal first — it isn't
        merged back into packets.db until a checkpoint runs. The
        background flush thread checkpoints periodically, but
        that could be up to ~30 seconds away; clearing the
        database should be reflected on disk immediately, so a
        checkpoint is forced here explicitly.
        """

        with self.lock:

            self.cursor.execute(

                "DELETE FROM packets"

            )

            self.connection.commit()

            self.packet_buffer.clear()

            self.cursor.execute("VACUUM")

            self.cursor.execute(
                "PRAGMA wal_checkpoint(TRUNCATE)"
            )

            logger.info(
                "Database cleared, compacted, and WAL checkpointed."
            )

    # =====================================================
    # Flush Buffer
    # =====================================================

    def flush(self):
        """
        Write buffered PacketData objects to SQLite.
        """

        with self.lock:

            if not self.packet_buffer:
                return

            try:

                rows = [

                    packet.to_tuple()

                    for packet in self.packet_buffer

                ]

                self.cursor.executemany(

                    """

                    INSERT INTO packets(

                        timestamp,

                        source_mac,

                        destination_mac,

                        source_ip,

                        destination_ip,

                        ip_version,

                        ttl,

                        source_port,

                        destination_port,

                        protocol,

                        tcp_flags,

                        packet_size,

                        payload_size,

                        hostname,

                        direction

                    )

                    VALUES(

                        ?,?,?,?,?,?,
                        ?,?,?,?,?,?,
                        ?,?,?

                    )

                    """,

                    rows

                )

                self.connection.commit()

                logger.info(

                    "Committed %d packets.",

                    len(rows)

                )

                self.packet_buffer.clear()

            except Exception:

                logger.exception(

                    "Database flush failed."

                )

                try:

                    self.connection.rollback()

                except Exception:

                    logger.exception(

                        "Rollback after failed flush also failed."

                    )

    # =====================================================
    # Vacuum
    # =====================================================

    def vacuum(self):
        """
        Rebuild the SQLite database to reclaim space.
        """

        with self.lock:

            try:

                self.cursor.execute(

                    "VACUUM"

                )

                logger.info(

                    "Database vacuum completed."

                )

            except Exception:

                logger.exception(

                    "VACUUM failed."

                )

    # =====================================================
    # Optimize
    # =====================================================

    def optimize(self):
        """
        Run SQLite optimization.
        """

        with self.lock:

            try:

                self.cursor.execute(

                    "PRAGMA optimize"

                )

                logger.info(

                    "SQLite optimized."

                )

            except Exception:

                logger.exception(

                    "Optimization failed."

                )

    # =====================================================
    # Close Database
    # =====================================================

    def close(self):
        """
        Gracefully close the database.

        Remaining packets are flushed before closing.
        """

        logger.info(

            "Closing database..."

        )

        self.running = False

        if hasattr(self, "flush_thread"):

            self.flush_thread.join(

                timeout=2

            )

        self.flush()

        self.optimize()

        with self.lock:

            try:

                self.connection.commit()

            except Exception:

                pass

            try:

                self.connection.close()

            except Exception:

                pass

        logger.info(

            "Database closed."

        )