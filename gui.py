"""
gui.py
----------------------------------------------------
Network Packet Sniffer GUI

Author: Soumik Saha
"""

from __future__ import annotations

import logging
import queue
import tkinter as tk
from tkinter import ttk, messagebox

from config import (
    WINDOW_TITLE,
    WINDOW_WIDTH,
    WINDOW_HEIGHT,
    MIN_WINDOW_WIDTH,
    MIN_WINDOW_HEIGHT,
    TREE_COLUMNS,
    COLUMN_WIDTH,
    PROTOCOL_COLORS,
    MAX_VISIBLE_PACKETS,
    GUI_REFRESH_INTERVAL,
    QUEUE_SIZE,
    STATUS_READY,
    STATUS_SNIFFING,
    STATUS_STOPPED,
    STATUS_EXPORTING,
    STATUS_SEARCHING,
    SEARCH_PLACEHOLDER,
    CSV_EXPORT_NAME,
    JSON_EXPORT_NAME,
    SUPPORTED_PROTOCOLS,
)

from database import Database
from packet import PacketData
from sniffer import PacketSniffer
from utils import export_to_csv, export_to_json, read_log, clear_log as clear_log_util, timestamped_filename

logger = logging.getLogger(__name__)


class PacketSnifferGUI:
    """
    Tkinter front-end for the packet sniffer.

    Responsibilities
    ----------------
    - Own a PacketSniffer instance (start/stop capture).
    - Receive parsed PacketData objects from the sniffer's
      background capture thread via a thread-safe queue, and
      drain that queue on the Tkinter main thread only —
      Tkinter itself is NOT thread-safe, so no widget is ever
      touched from _on_packet_captured().
    - Render packets in a Treeview, keep running statistics,
      and expose search/filter/export/clear actions backed by
      the Database.
    """

    def __init__(self, root, database: Database):

        self.root = root
        self.database = database

        self.root.title(WINDOW_TITLE)
        self.root.geometry(f"{WINDOW_WIDTH}x{WINDOW_HEIGHT}")
        self.root.minsize(MIN_WINDOW_WIDTH, MIN_WINDOW_HEIGHT)
        self.root.configure(bg="#f2f2f2")

        # -----------------------------------
        # Sniffer / Queue
        # -----------------------------------
        # The sniffer's capture thread never touches Tkinter
        # directly. It pushes parsed packets onto this queue;
        # _poll_queue() (scheduled via root.after, so it always
        # runs on the main thread) drains it.

        self.sniffer: PacketSniffer | None = None

        self._packet_queue: queue.Queue = queue.Queue(maxsize=QUEUE_SIZE)

        self._dropped_live_packets = 0

        # -----------------------------------
        # Variables
        # -----------------------------------

        self.packet_count = tk.IntVar(value=0)

        self.status_text = tk.StringVar(value=STATUS_READY)

        self.protocol_filter = tk.StringVar(value="ALL")

        self.search_text = tk.StringVar()

        self.protocol_counts = {
            "TCP": 0, "UDP": 0, "ICMP": 0, "ARP": 0, "OTHER": 0
        }

        # -----------------------------------
        # Build UI
        # -----------------------------------

        self.create_menu()
        self.create_toolbar()
        self.create_search_frame()
        self.create_packet_table()
        self.create_statistics_panel()
        self.create_statusbar()

        self.load_existing_packets()
        self.refresh_statistics()

        # Runs for the lifetime of the app, whether or not a
        # capture is active — a no-op tick when queue is empty.
        self.root.after(GUI_REFRESH_INTERVAL, self._poll_queue)

    # =====================================================
    # MENU BAR
    # =====================================================

    def create_menu(self):

        menubar = tk.Menu(self.root)

        file_menu = tk.Menu(menubar, tearoff=0)

        file_menu.add_command(label="Export CSV", command=self.export_csv)
        file_menu.add_command(label="Export JSON", command=self.export_json)

        menubar.add_cascade(label="File", menu=file_menu)

        tools_menu = tk.Menu(menubar, tearoff=0)
        tools_menu.add_command(label="Clear Table", command=self.clear_table)
        tools_menu.add_command(label="Clear Database", command=self.clear_database)
        tools_menu.add_separator()
        tools_menu.add_command(label="View Log", command=self.view_log)
        tools_menu.add_command(label="Clear Log", command=self.clear_log)

        menubar.add_cascade(label="Tools", menu=tools_menu)

        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="About", command=self.show_about)

        menubar.add_cascade(label="Help", menu=help_menu)

        self.root.config(menu=menubar)

    # =====================================================
    # TOOLBAR
    # =====================================================

    def create_toolbar(self):

        toolbar = ttk.Frame(self.root)
        toolbar.pack(fill="x", padx=10, pady=5)

        self.start_btn = ttk.Button(toolbar, text="\u25b6 Start", command=self.start_capture)
        self.start_btn.pack(side="left", padx=5)

        self.stop_btn = ttk.Button(
            toolbar, text="\u25a0 Stop", command=self.stop_capture, state="disabled"
        )
        self.stop_btn.pack(side="left", padx=5)

        self.clear_btn = ttk.Button(toolbar, text="Clear Table", command=self.clear_table)
        self.clear_btn.pack(side="left", padx=5)

        self.exit_btn = ttk.Button(toolbar, text="Exit", command=self.exit_app)
        self.exit_btn.pack(side="left", padx=5)

    # =====================================================
    # SEARCH BAR
    # =====================================================

    def create_search_frame(self):

        frame = ttk.LabelFrame(self.root, text="Search / Filter")
        frame.pack(fill="x", padx=10, pady=5)

        ttk.Label(frame, text="Search:").pack(side="left", padx=5)

        self.search_entry = ttk.Entry(frame, textvariable=self.search_text, width=40)
        self.search_entry.pack(side="left", padx=5)
        self._install_search_placeholder()

        ttk.Button(frame, text="Search", command=self.search_packets).pack(side="left", padx=5)
        ttk.Button(frame, text="Reset", command=self.reset_search).pack(side="left", padx=5)

        ttk.Label(frame, text="Protocol:").pack(side="left", padx=20)

        protocol_box = ttk.Combobox(
            frame, width=15, state="readonly", textvariable=self.protocol_filter
        )
        protocol_box["values"] = SUPPORTED_PROTOCOLS
        protocol_box.current(0)
        protocol_box.bind("<<ComboboxSelected>>", lambda _e: self.search_packets())
        protocol_box.pack(side="left")

    def _install_search_placeholder(self):
        """
        Tkinter has no native placeholder-text support, so this
        fakes one using SEARCH_PLACEHOLDER from config.
        """
        placeholder_color = "grey"
        default_color = self.search_entry.cget("foreground") or "black"

        def show_placeholder():
            if not self.search_entry.get():
                self.search_entry.insert(0, SEARCH_PLACEHOLDER)
                self.search_entry.configure(foreground=placeholder_color)

        def on_focus_in(_event):
            if self.search_entry.get() == SEARCH_PLACEHOLDER:
                self.search_entry.delete(0, "end")
                self.search_entry.configure(foreground=default_color)

        def on_focus_out(_event):
            if not self.search_entry.get():
                show_placeholder()

        self.search_entry.bind("<FocusIn>", on_focus_in)
        self.search_entry.bind("<FocusOut>", on_focus_out)
        show_placeholder()

    # =====================================================
    # TREEVIEW
    # =====================================================

    def create_packet_table(self):

        frame = ttk.Frame(self.root)
        frame.pack(fill="both", expand=True, padx=10, pady=5)

        # NOTE: columns come from config.TREE_COLUMNS, which is
        # documented (in config.py) to match
        # PacketData.to_display_tuple() field-for-field. Do not
        # hardcode a different column list here.
        self.tree = ttk.Treeview(frame, columns=TREE_COLUMNS, show="headings")

        for column in TREE_COLUMNS:
            self.tree.heading(column, text=column)
            self.tree.column(
                column,
                anchor="center",
                width=COLUMN_WIDTH.get(column, 120)
            )

        # One background tag per known protocol, driven by
        # config.PROTOCOL_COLORS so the mapping stays in one place.
        for protocol_name, color in PROTOCOL_COLORS.items():
            self.tree.tag_configure(protocol_name, background=color)

        vertical = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        horizontal = ttk.Scrollbar(frame, orient="horizontal", command=self.tree.xview)

        self.tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)

        self.tree.pack(side="left", fill="both", expand=True)
        vertical.pack(side="right", fill="y")
        horizontal.pack(side="bottom", fill="x")

    # =====================================================
    # STATISTICS PANEL
    # =====================================================

    def create_statistics_panel(self):

        frame = ttk.LabelFrame(self.root, text="Statistics")
        frame.pack(fill="x", padx=10, pady=5)

        ttk.Label(frame, text="Packets Captured:").grid(row=0, column=0, padx=10, pady=5)

        ttk.Label(
            frame, textvariable=self.packet_count, foreground="blue"
        ).grid(row=0, column=1, padx=10)

        self.protocol_stats = tk.Label(
            frame, text="TCP:0   UDP:0   ICMP:0   ARP:0   OTHER:0", bg="white", anchor="w"
        )
        self.protocol_stats.grid(row=0, column=2, padx=30, sticky="w")

    def refresh_statistics(self):
        """
        Recompute protocol counters and the total packet count
        from the database (the source of truth) rather than
        only from what happens to be visible in the Treeview.
        """
        try:
            rows = self.database.get_protocol_statistics()
        except Exception:
            logger.exception("Failed to load protocol statistics.")
            return

        counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "ARP": 0, "OTHER": 0}

        for row in rows:
            protocol = row["protocol"] if row["protocol"] in counts else "OTHER"
            counts[protocol] += row["total"]

        self.protocol_counts = counts

        self.protocol_stats.config(
            text=(
                f"TCP:{counts['TCP']}   "
                f"UDP:{counts['UDP']}   "
                f"ICMP:{counts['ICMP']}   "
                f"ARP:{counts['ARP']}   "
                f"OTHER:{counts['OTHER']}"
            )
        )

        try:
            total = self.database.get_packet_count()
            self.packet_count.set(total)
        except Exception:
            logger.exception("Failed to load packet count.")

    # =====================================================
    # STATUS BAR
    # =====================================================

    def create_statusbar(self):

        status = ttk.Label(
            self.root, relief="sunken", anchor="w", textvariable=self.status_text
        )
        status.pack(side="bottom", fill="x")

    # =====================================================
    # LOAD EXISTING DATABASE RECORDS
    # =====================================================

    def load_existing_packets(self):
        """
        Populate the Treeview with the most recent packets
        already sitting in the database (e.g. from a previous
        session), oldest-first, so newly captured live packets
        keep appending naturally below them.
        """
        try:
            rows = self.database.fetch_latest_packets(limit=MAX_VISIBLE_PACKETS)
        except Exception:
            logger.exception("Failed to load existing packets.")
            return

        for row in reversed(rows):
            packet = PacketData.from_row(row)
            self._insert_row(packet)

    # =====================================================
    # LIVE CAPTURE
    # =====================================================

    def start_capture(self):

        if self.sniffer is not None and self.sniffer.is_running:
            return

        self.sniffer = PacketSniffer(
            database=self.database,
            packet_callback=self._on_packet_captured,
        )

        try:
            self.sniffer.start()
        except PermissionError as e:
            messagebox.showerror("Permission Denied", str(e))
            self.sniffer = None
            return
        except Exception as e:
            logger.exception("Failed to start capture.")
            messagebox.showerror("Capture Error", f"Failed to start capture.\n\n{e}")
            self.sniffer = None
            return

        self.status_text.set(STATUS_SNIFFING)
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")

    def stop_capture(self):

        if self.sniffer is None or not self.sniffer.is_running:
            return

        self.sniffer.stop()

        self.status_text.set(STATUS_STOPPED)
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")

        # Buffered-but-not-yet-flushed packets may still land in
        # the DB shortly after stop() returns; give the flush
        # thread a moment, then refresh counters from the DB.
        self.root.after(1000, self.refresh_statistics)

    def _on_packet_captured(self, packet: PacketData):
        """
        Runs on the sniffer's capture thread. Must NOT touch any
        Tkinter widget directly — only ever pushes onto the
        thread-safe queue. _poll_queue() (main thread) does the
        actual rendering.
        """
        try:
            self._packet_queue.put_nowait(packet)
        except queue.Full:
            self._dropped_live_packets += 1
            logger.warning(
                "GUI packet queue full — dropping live packet "
                "(total dropped: %d). The UI can't keep up with "
                "the current capture rate.",
                self._dropped_live_packets
            )

    def _poll_queue(self):
        """
        Runs on the Tkinter main thread via root.after(). Drains
        the queue in a bounded batch per tick so a traffic burst
        can't freeze the UI for an unbounded amount of time.
        """
        max_per_tick = 200
        drained = 0

        while drained < max_per_tick:

            try:
                packet = self._packet_queue.get_nowait()
            except queue.Empty:
                break

            self._insert_row(packet)
            drained += 1

        if drained:
            self.packet_count.set(len(self.tree.get_children()))

        self.root.after(GUI_REFRESH_INTERVAL, self._poll_queue)

    # =====================================================
    # ROW INSERTION
    # =====================================================

    def _insert_row(self, packet: PacketData):
        """
        Insert a single packet into the Treeview, respecting the
        current protocol filter and the MAX_VISIBLE_PACKETS cap.
        """
        current_filter = self.protocol_filter.get()

        if current_filter != "ALL" and packet.protocol != current_filter:
            return

        values = list(packet.to_display_tuple())

        # Freshly captured packets are still sitting in the
        # buffered write queue and don't have a database id yet
        # (SQLite assigns it on insert, which database.py defers).
        if values[0] is None:
            values[0] = "-"

        tag = packet.protocol if packet.protocol in PROTOCOL_COLORS else "OTHER"

        self.tree.insert("", "end", values=values, tags=(tag,))

        children = self.tree.get_children()

        if len(children) > MAX_VISIBLE_PACKETS:
            self.tree.delete(children[0])

        self.tree.yview_moveto(1.0)

    # =====================================================
    # SEARCH / FILTER
    # =====================================================

    def search_packets(self):

        keyword = self.search_entry.get().strip()

        if keyword == SEARCH_PLACEHOLDER:
            keyword = ""

        protocol = self.protocol_filter.get()

        self.status_text.set(STATUS_SEARCHING)
        self.root.update_idletasks()

        try:
            if keyword:
                rows = self.database.search_packets(keyword)
            else:
                rows = self.database.fetch_latest_packets(limit=MAX_VISIBLE_PACKETS)
        except Exception:
            logger.exception("Search failed.")
            messagebox.showerror("Search Error", "Failed to search packets.")
            self.status_text.set(STATUS_READY)
            return

        if protocol != "ALL":
            rows = [row for row in rows if row["protocol"] == protocol]

        self.tree.delete(*self.tree.get_children())

        for row in reversed(rows[:MAX_VISIBLE_PACKETS]):
            packet = PacketData.from_row(row)
            self._insert_row(packet)

        self.packet_count.set(len(self.tree.get_children()))
        self.status_text.set(STATUS_READY)

    def reset_search(self):

        self.search_entry.delete(0, "end")
        self._install_search_placeholder()
        self.protocol_filter.set("ALL")

        self.tree.delete(*self.tree.get_children())
        self.load_existing_packets()
        self.packet_count.set(len(self.tree.get_children()))

    # =====================================================
    # CLEAR ACTIONS
    # =====================================================

    def clear_table(self):
        """
        Clears the Treeview view only. The database is
        untouched — use "Clear Database" (Tools menu) for that.
        """
        self.tree.delete(*self.tree.get_children())
        self.packet_count.set(0)

    def clear_database(self):

        confirmed = messagebox.askyesno(
            "Clear Database",
            "This will permanently delete all captured packets "
            "from the database. Continue?"
        )

        if not confirmed:
            return

        try:
            self.database.clear_database()
        except Exception:
            logger.exception("Failed to clear database.")
            messagebox.showerror("Error", "Failed to clear the database.")
            return

        self.clear_table()
        self.refresh_statistics()

    def view_log(self):
        """
        Opens a read-only window showing the current contents of
        packet_sniffer.log, most recent entries at the bottom.
        """
        log_window = tk.Toplevel(self.root)
        log_window.title("Application Log")
        log_window.geometry("800x500")

        text_frame = ttk.Frame(log_window)
        text_frame.pack(fill="both", expand=True, padx=10, pady=10)

        scrollbar = ttk.Scrollbar(text_frame, orient="vertical")
        scrollbar.pack(side="right", fill="y")

        text_widget = tk.Text(
            text_frame,
            wrap="none",
            yscrollcommand=scrollbar.set,
            state="normal",
        )
        text_widget.pack(side="left", fill="both", expand=True)
        scrollbar.config(command=text_widget.yview)

        text_widget.insert("1.0", read_log())
        text_widget.config(state="disabled")  # read-only after loading
        text_widget.see("end")

    def clear_log(self):
        """
        Clears packet_sniffer.log, only after explicit
        confirmation — same pattern as clear_database(). Never
        happens silently or automatically.
        """
        confirmed = messagebox.askyesno(
            "Clear Log",
            "This will permanently erase the application log "
            "(packet_sniffer.log). Continue?"
        )

        if not confirmed:
            return

        try:
            clear_log_util()
        except Exception:
            messagebox.showerror("Error", "Failed to clear the log file.")
            return

        messagebox.showinfo("Log Cleared", "The application log has been cleared.")

    # =====================================================
    # EXPORT
    # =====================================================

    def export_csv(self):

        self.status_text.set(STATUS_EXPORTING)
        self.root.update_idletasks()

        try:
            rows = self.database.fetch_all_packets()
            tuples = [PacketData.from_row(row).to_tuple() for row in rows]
            path = export_to_csv(timestamped_filename(CSV_EXPORT_NAME), tuples)
        except Exception:
            logger.exception("CSV export failed.")
            messagebox.showerror("Export Error", "Failed to export CSV.")
            self.status_text.set(STATUS_READY)
            return

        self.status_text.set(STATUS_READY)
        messagebox.showinfo("Export Complete", f"CSV exported to:\n{path}")

    def export_json(self):

        self.status_text.set(STATUS_EXPORTING)
        self.root.update_idletasks()

        try:
            rows = self.database.fetch_all_packets()
            path = export_to_json(timestamped_filename(JSON_EXPORT_NAME), rows)
        except Exception:
            logger.exception("JSON export failed.")
            messagebox.showerror("Export Error", "Failed to export JSON.")
            self.status_text.set(STATUS_READY)
            return

        self.status_text.set(STATUS_READY)
        messagebox.showinfo("Export Complete", f"JSON exported to:\n{path}")

    # =====================================================
    # ABOUT
    # =====================================================

    def show_about(self):

        messagebox.showinfo(
            "About",
            "Network Packet Sniffer & Analyzer\n"
            "Developed using Python, Scapy, Tkinter and SQLite."
        )

    # =====================================================
    # SHUTDOWN
    # =====================================================

    def shutdown(self):
        """
        Called by main.py's on_close(). Stops any active capture
        before the database connection is closed. Safe to call
        even if capture was never started.
        """
        if self.sniffer is not None and self.sniffer.is_running:
            self.sniffer.stop()

    def exit_app(self):
        """
        Toolbar "Exit" button. Runs the same shutdown sequence as
        main.py's on_close() (stop capture, close the database)
        before destroying the window — unlike a bare root.quit(),
        which only stops the Tk event loop and would skip both of
        those steps, leaking any buffered-but-not-yet-flushed
        packets and leaving the sniffer thread running.

        Calling root.destroy() here does NOT re-trigger
        WM_DELETE_WINDOW, so on_close() won't run a second time —
        this is the single, complete shutdown path for this exit
        route.
        """
        try:
            self.shutdown()
        except Exception:
            logger.exception("Error while stopping capture during Exit.")

        try:
            self.database.close()
        except Exception:
            logger.exception("Error while closing database during Exit.")

        self.root.destroy()