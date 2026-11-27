"""Lancement automatique à l'ouverture de session, sans droits administrateur.

- Linux   : fichier .desktop dans ~/.config/autostart/ (standard XDG)
- Windows : valeur dans HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
- macOS   : LaunchAgent dans ~/Library/LaunchAgents/ (RunAtLoad)

Pourquoi l'ouverture de session et pas le boot : c'est à ce moment que le
coffre à secrets de l'utilisateur est déverrouillé (cf. DECISIONS.md, ADR-003).
"""

from __future__ import annotations

import os
import plistlib
import shlex
import subprocess
import sys
from pathlib import Path

APP_ID = "cesi-portal-login"
MAC_LABEL = "fr.cesi.portal-login"
WIN_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def launch_command() -> list[str]:
    """Commande qui relance l'appli, minimisée dans la barre des tâches."""
    if getattr(sys, "frozen", False):  # exécutable PyInstaller
        return [sys.executable, "--minimized"]
    python = sys.executable
    if sys.platform.startswith("win"):
        # pythonw.exe = même interpréteur, sans fenêtre de console noire
        windowless = Path(python).with_name("pythonw.exe")
        if windowless.exists():
            python = str(windowless)
    return [python, "-m", "cesi_portal", "--minimized"]


# ---------------------------------------------------------------- Linux ---- #
def _linux_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "autostart" / f"{APP_ID}.desktop"


def _linux_enable() -> None:
    path = _linux_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    exec_line = " ".join(shlex.quote(p) for p in launch_command())
    path.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Portail CESI\n"
        "Comment=Connexion automatique au portail Wi-Fi CESI\n"
        f"Exec={exec_line}\n"
        "X-GNOME-Autostart-enabled=true\n"
        "X-GNOME-Autostart-Delay=5\n"
        "Terminal=false\n",
        encoding="utf-8",
    )


# -------------------------------------------------------------- Windows ---- #
def _win_enable() -> None:
    import winreg

    cmd = subprocess.list2cmdline(launch_command())
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WIN_RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, APP_ID, 0, winreg.REG_SZ, cmd)


def _win_disable() -> None:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WIN_RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, APP_ID)
    except FileNotFoundError:
        pass


def _win_enabled() -> bool:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WIN_RUN_KEY) as key:
            winreg.QueryValueEx(key, APP_ID)
            return True
    except FileNotFoundError:
        return False


# ---------------------------------------------------------------- macOS ---- #
def _mac_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{MAC_LABEL}.plist"


def _mac_enable() -> None:
    path = _mac_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        plistlib.dump(
            {
                "Label": MAC_LABEL,
                "ProgramArguments": launch_command(),
                "RunAtLoad": True,
                "ProcessType": "Interactive",
            },
            fh,
        )


# -------------------------------------------------------------- façade ---- #
def is_enabled() -> bool:
    if sys.platform.startswith("win"):
        return _win_enabled()
    if sys.platform == "darwin":
        return _mac_path().exists()
    return _linux_path().exists()


def set_enabled(enabled: bool) -> None:
    if sys.platform.startswith("win"):
        _win_enable() if enabled else _win_disable()
        return
    path = _mac_path() if sys.platform == "darwin" else _linux_path()
    if enabled:
        _mac_enable() if sys.platform == "darwin" else _linux_enable()
    else:
        path.unlink(missing_ok=True)
