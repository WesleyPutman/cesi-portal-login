"""Point d'entrée : `python -m cesi_portal [--minimized]`."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from PySide6.QtCore import QLockFile, QStandardPaths
from PySide6.QtWidgets import QApplication, QSystemTrayIcon

from . import config
from .gui import MainWindow


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cesi-portal-login")
    parser.add_argument("--minimized", action="store_true", help="démarrer dans la barre des tâches")
    args = parser.parse_args(argv)

    app = QApplication(sys.argv[:1])
    app.setApplicationName("cesi-portal-login")
    app.setQuitOnLastWindowClosed(False)

    # Une seule instance à la fois (sinon deux boucles d'authentification).
    lock_dir = Path(QStandardPaths.writableLocation(QStandardPaths.TempLocation))
    lock = QLockFile(str(lock_dir / "cesi-portal-login.lock"))
    if not lock.tryLock(100):
        print("cesi-portal-login tourne déjà.", file=sys.stderr)
        return 0

    cfg = config.load()
    window = MainWindow(cfg)
    has_tray = QSystemTrayIcon.isSystemTrayAvailable()
    if not (args.minimized and has_tray and cfg.username):
        window.show()
    if not has_tray:
        app.setQuitOnLastWindowClosed(True)

    code = app.exec()
    lock.unlock()
    return code


if __name__ == "__main__":
    sys.exit(main())
