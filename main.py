"""
main.py
---------------------------------------------------------
Network Packet Sniffer & Analyzer

Entry point of the application.

Author: Soumik Saha
"""

import logging
import tkinter as tk
from tkinter import messagebox

from config import (
    WINDOW_TITLE,
    WINDOW_WIDTH,
    WINDOW_HEIGHT,
    MIN_WINDOW_WIDTH,
    MIN_WINDOW_HEIGHT
)

from database import Database
from gui import PacketSnifferGUI
from utils import setup_logging

logger = logging.getLogger(__name__)


class PacketSnifferApp:
    """
    Main application controller.
    """

    def __init__(self):

        try:

            # -----------------------------------------
            # Database
            # -----------------------------------------

            self.database = Database()

            # -----------------------------------------
            # Root Window
            # -----------------------------------------

            self.root = tk.Tk()

            self.root.title(WINDOW_TITLE)

            self.root.geometry(
                f"{WINDOW_WIDTH}x{WINDOW_HEIGHT}"
            )

            self.root.minsize(
                MIN_WINDOW_WIDTH,
                MIN_WINDOW_HEIGHT
            )

            # -----------------------------------------
            # GUI
            # -----------------------------------------

            self.gui = PacketSnifferGUI(

                root=self.root,

                database=self.database

            )

            # -----------------------------------------
            # Window Close Event
            # -----------------------------------------

            self.root.protocol(

                "WM_DELETE_WINDOW",

                self.on_close

            )

        except Exception as e:

            logger.exception(
                "Application failed to initialize."
            )

            messagebox.showerror(

                "Initialization Error",

                f"Application failed to start.\n\n{e}"

            )

            raise

    # -------------------------------------------------
    # Close Application
    # -------------------------------------------------

    def on_close(self):
        """
        Gracefully shut down the application.
        """

        try:

            # Preferred: let the GUI own its own shutdown
            # (stopping its sniffer, closing dialogs, etc.)
            if hasattr(self.gui, "shutdown"):

                self.gui.shutdown()

            # Fallback for now, until PacketSnifferGUI
            # exposes shutdown(). Kept only for backward
            # compatibility — remove once shutdown() exists.
            elif hasattr(self.gui, "sniffer"):

                if self.gui.sniffer.is_running:

                    self.gui.sniffer.stop()

        except Exception:

            logger.exception(
                "Error while shutting down GUI/sniffer."
            )

        try:

            self.database.close()

        except Exception:

            logger.exception(
                "Error while closing database."
            )

        self.root.destroy()

    # -------------------------------------------------
    # Run Application
    # -------------------------------------------------

    def run(self):

        self.root.mainloop()


def main():

    setup_logging()

    logger.info("Application starting...")

    app = PacketSnifferApp()

    app.run()


if __name__ == "__main__":

    main()