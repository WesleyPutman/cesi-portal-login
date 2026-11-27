"""Interface PySide6 : fenêtre de réglages + icône dans la barre des tâches.

Le travail réseau tourne dans un QThreadPool pour ne jamais figer l'interface ;
les résultats reviennent au thread graphique via des signaux Qt.
"""

from __future__ import annotations

import logging
from collections.abc import Callable

from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, QTimer, Signal, Slot
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from . import autostart, config, credentials, portal, tls

log = logging.getLogger("cesi_portal")

COLORS = {"ok": "#2e9d5b", "wait": "#d9a21b", "error": "#c8423b", "idle": "#8a8f98"}


def _dot_icon(color: str) -> QIcon:
    pix = QPixmap(64, 64)
    pix.fill(Qt.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.Antialiasing)
    p.setBrush(QColor(color))
    p.setPen(Qt.NoPen)
    p.drawEllipse(6, 6, 52, 52)
    p.end()
    return QIcon(pix)


# ------------------------------------------------------------ threads ---- #
class _Signals(QObject):
    done = Signal(object)


class _Job(QRunnable):
    def __init__(self, fn: Callable[[], object], on_done: Callable[[object], None]):
        super().__init__()
        self.fn = fn
        self.signals = _Signals()
        self.signals.done.connect(on_done)

    def run(self):
        try:
            result = self.fn()
        except Exception as exc:  # remonté proprement à l'interface
            result = exc
        self.signals.done.emit(result)


class _LogEmitter(QObject):
    line = Signal(str)


class _QtLogHandler(logging.Handler):
    """Envoie les lignes de log vers l'interface (thread-safe via signal Qt)."""

    def __init__(self):
        super().__init__()
        self.emitter = _LogEmitter()
        self.setFormatter(logging.Formatter("%(asctime)s  %(message)s", "%H:%M:%S"))

    def emit(self, record):
        self.emitter.line.emit(self.format(record))


# ------------------------------------------------------------- fenêtre ---- #
class MainWindow(QWidget):
    def __init__(self, cfg: config.Config):
        super().__init__()
        self.cfg = cfg
        self.pool = QThreadPool.globalInstance()
        self.busy = False
        self.paused_reason = ""  # ex. mot de passe refusé : on arrête de réessayer
        self.quitting = False

        self.setWindowTitle("Portail Wi-Fi CESI")
        self.setMinimumWidth(460)
        self._build_ui()
        self._build_tray()

        self._log_handler = _QtLogHandler()
        self._log_handler.emitter.line.connect(self.log_view.appendPlainText)
        log.addHandler(self._log_handler)
        log.setLevel(logging.INFO)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.check_now)
        self.timer.start(max(15, cfg.check_interval_s) * 1000)
        QTimer.singleShot(1500, self.check_now)

    # -- construction ---------------------------------------------------- #
    def _build_ui(self):
        self.user_edit = QLineEdit(self.cfg.username)
        self.user_edit.setPlaceholderText("prenom.nom@viacesi.fr")
        self.pass_edit = QLineEdit()
        self.pass_edit.setEchoMode(QLineEdit.Password)
        self._refresh_pass_placeholder()

        save_btn = QPushButton("Enregistrer")
        save_btn.clicked.connect(self.save_credentials)
        forget_btn = QPushButton("Oublier")
        forget_btn.clicked.connect(self.forget_credentials)

        form = QFormLayout()
        form.addRow("Identifiant", self.user_edit)
        form.addRow("Mot de passe", self.pass_edit)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(forget_btn)
        row.addWidget(save_btn)
        form.addRow(row)
        creds_box = QGroupBox("Identifiants (stockés dans le coffre de l'OS)")
        creds_box.setLayout(form)

        self.tls_label = QLabel()
        self.tls_label.setWordWrap(True)
        self.tls_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        verify_btn = QPushButton("Vérifier le certificat du portail")
        verify_btn.clicked.connect(self.verify_certificate)
        tls_layout = QVBoxLayout()
        tls_layout.addWidget(self.tls_label)
        tls_layout.addWidget(verify_btn)
        tls_box = QGroupBox("Sécurité de la connexion au portail")
        tls_box.setLayout(tls_layout)
        self._refresh_tls_label()

        self.autostart_box = QCheckBox("Lancer automatiquement à l'ouverture de session")
        self.autostart_box.setChecked(autostart.is_enabled())
        self.autostart_box.toggled.connect(self.toggle_autostart)

        self.status_label = QLabel("…")
        connect_btn = QPushButton("Se connecter maintenant")
        connect_btn.clicked.connect(self.force_connect)
        status_row = QHBoxLayout()
        status_row.addWidget(self.status_label, 1)
        status_row.addWidget(connect_btn)

        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(300)
        self.log_view.setFixedHeight(130)

        root = QVBoxLayout(self)
        root.addWidget(creds_box)
        root.addWidget(tls_box)
        root.addWidget(self.autostart_box)
        root.addLayout(status_row)
        root.addWidget(self.log_view)

    def _build_tray(self):
        self.tray = QSystemTrayIcon(_dot_icon(COLORS["idle"]), self)
        menu = QMenu()
        open_act = QAction("Ouvrir", menu)
        open_act.triggered.connect(self.show_window)
        conn_act = QAction("Se connecter maintenant", menu)
        conn_act.triggered.connect(self.force_connect)
        quit_act = QAction("Quitter", menu)
        quit_act.triggered.connect(self.quit_app)
        for a in (open_act, conn_act, quit_act):
            menu.addAction(a)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(
            lambda reason: self.show_window() if reason == QSystemTrayIcon.Trigger else None
        )
        self.tray.setToolTip("Portail CESI")
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray.show()

    # -- affichage ------------------------------------------------------- #
    def _set_status(self, text: str, level: str):
        self.status_label.setText(f"<b style='color:{COLORS[level]}'>●</b> {text}")
        self.tray.setIcon(_dot_icon(COLORS[level]))
        self.tray.setToolTip(f"Portail CESI — {text}")

    def _refresh_pass_placeholder(self):
        has = False
        try:
            has = bool(credentials.get_password(self.user_edit.text().strip()))
        except credentials.CredentialStoreError:
            pass
        self.pass_edit.setPlaceholderText("•••••••• (enregistré)" if has else "")

    def _refresh_tls_label(self):
        if self.cfg.pinned_sha256:
            self.tls_label.setText(
                "Certificat épinglé (seul ce certificat est accepté) :<br>"
                f"<code>{tls.pretty_fingerprint(self.cfg.pinned_sha256)}</code>"
            )
        else:
            self.tls_label.setText(
                "Vérification TLS standard (autorité de certification + nom d'hôte). "
                "Si le portail utilise un certificat auto-signé, clique sur le bouton "
                "ci-dessous une fois connecté au Wi-Fi CESI."
            )

    def _notify(self, title: str, text: str, icon=QSystemTrayIcon.Information):
        if self.tray.isVisible():
            self.tray.showMessage(title, text, icon, 8000)

    def show_window(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    # -- actions utilisateur -------------------------------------------- #
    @Slot()
    def save_credentials(self):
        user = self.user_edit.text().strip()
        pwd = self.pass_edit.text()
        if not user:
            QMessageBox.warning(self, "Identifiant manquant", "Renseigne ton identifiant.")
            return
        try:
            if pwd:
                credentials.save_password(user, pwd)
            elif not credentials.get_password(user):
                QMessageBox.warning(self, "Mot de passe manquant", "Renseigne ton mot de passe.")
                return
        except credentials.CredentialStoreError as exc:
            QMessageBox.critical(self, "Coffre à secrets", str(exc))
            return
        if self.cfg.username and self.cfg.username != user:
            credentials.delete_password(self.cfg.username)
        self.cfg.username = user
        config.save(self.cfg)
        self.pass_edit.clear()
        self._refresh_pass_placeholder()
        self.paused_reason = ""
        log.info("Identifiants enregistrés pour %s", user)
        self.check_now()

    @Slot()
    def forget_credentials(self):
        try:
            credentials.delete_password(self.cfg.username)
        except credentials.CredentialStoreError as exc:
            QMessageBox.critical(self, "Coffre à secrets", str(exc))
            return
        log.info("Mot de passe supprimé du coffre")
        self.pass_edit.clear()
        self._refresh_pass_placeholder()

    @Slot(bool)
    def toggle_autostart(self, enabled: bool):
        try:
            autostart.set_enabled(enabled)
        except OSError as exc:
            QMessageBox.critical(self, "Démarrage automatique", str(exc))
            return
        self.cfg.autostart = enabled
        config.save(self.cfg)
        log.info("Démarrage automatique %s", "activé" if enabled else "désactivé")

    @Slot()
    def force_connect(self):
        self.paused_reason = ""
        self.check_now()

    @Slot()
    def verify_certificate(self):
        url = self.cfg.portal_url

        def work():
            if tls.is_publicly_trusted(url):
                return ("trusted", "")
            return ("self_signed", tls.fetch_fingerprint(url))

        log.info("Analyse du certificat de %s…", url)
        self.pool.start(_Job(work, self._on_certificate))

    def _on_certificate(self, result):
        if isinstance(result, Exception):
            QMessageBox.warning(
                self,
                "Portail injoignable",
                "Impossible de joindre le portail. Es-tu bien connecté au Wi-Fi CESI ?\n\n"
                f"Détail : {type(result).__name__}",
            )
            return
        kind, fp = result
        if kind == "trusted":
            self.cfg.pinned_sha256 = ""
            config.save(self.cfg)
            self._refresh_tls_label()
            QMessageBox.information(
                self,
                "Certificat valide",
                "Le certificat du portail est signé par une autorité reconnue : "
                "la vérification TLS standard suffit, rien à épingler.",
            )
            return
        pretty = tls.pretty_fingerprint(fp)
        if self.cfg.pinned_sha256 == fp:
            QMessageBox.information(self, "Certificat inchangé", f"Empreinte déjà épinglée :\n{pretty}")
            return
        warning = ""
        if self.cfg.pinned_sha256:
            warning = (
                "⚠ ATTENTION : cette empreinte est DIFFÉRENTE de celle déjà épinglée. "
                "Soit le CESI a changé son certificat, soit quelqu'un intercepte le trafic.\n\n"
            )
        answer = QMessageBox.question(
            self,
            "Faire confiance à ce certificat ?",
            f"{warning}Le portail présente un certificat auto-signé d'empreinte SHA-256 :\n\n"
            f"{pretty}\n\n"
            "Compare-la avec celle obtenue par un camarade ou le service informatique "
            "(sur un autre appareil). Si elle est identique, accepte : seul ce "
            "certificat sera accepté ensuite.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer == QMessageBox.Yes:
            self.cfg.pinned_sha256 = fp
            config.save(self.cfg)
            self._refresh_tls_label()
            log.info("Certificat épinglé : %s", pretty)
            self.force_connect()

    # -- boucle de vérification ----------------------------------------- #
    @Slot()
    def check_now(self):
        if self.busy:
            return
        if self.paused_reason:
            self._set_status(self.paused_reason, "error")
            return
        user = self.cfg.username
        try:
            pwd = credentials.get_password(user)
        except credentials.CredentialStoreError as exc:
            self._set_status("Coffre à secrets indisponible", "error")
            log.info("%s", exc)
            return
        if not user or not pwd:
            self._set_status("Identifiants à renseigner", "idle")
            return

        cfg = self.cfg
        self.busy = True

        def work():
            session = tls.make_session(cfg.portal_url, cfg.pinned_sha256)
            try:
                return portal.login(session, cfg.portal_url, cfg.probe_url, user, pwd)
            finally:
                session.close()

        self.pool.start(_Job(work, self._on_login))

    def _on_login(self, result):
        self.busy = False
        if isinstance(result, Exception):
            self._set_status("Erreur inattendue", "error")
            log.info("Erreur : %s", type(result).__name__)
            return
        o = portal.Outcome
        if result.outcome is o.ALREADY_ONLINE:
            self._set_status("En ligne", "ok")
        elif result.outcome is o.CONNECTED:
            self._set_status("Connecté au portail CESI", "ok")
            log.info(result.message)
            self._notify("Portail CESI", "Connexion réussie.")
        elif result.outcome is o.NO_PORTAL:
            self._set_status(result.message, "idle")
        elif result.outcome is o.AUTH_FAILED:
            # On s'arrête pour ne pas faire verrouiller le compte par des essais répétés.
            self.paused_reason = "Mot de passe refusé — corrige-le puis Enregistrer"
            self._set_status(self.paused_reason, "error")
            log.info(result.message)
            self._notify("Portail CESI", result.message, QSystemTrayIcon.Warning)
            self.show_window()
        elif result.outcome is o.TLS_ERROR:
            self.paused_reason = "Certificat du portail non vérifié"
            self._set_status(self.paused_reason, "error")
            log.info(result.message)
            if not self.cfg.pinned_sha256:
                log.info("Première utilisation ? Clique sur « Vérifier le certificat du portail ».")
            self._notify("Portail CESI", result.message, QSystemTrayIcon.Critical)
            self.show_window()
        else:
            self._set_status("Échec, nouvel essai bientôt", "wait")
            log.info(result.message)

    # -- fermeture ------------------------------------------------------- #
    def closeEvent(self, event):
        if not self.quitting and self.tray.isVisible():
            event.ignore()
            self.hide()
            self._notify("Portail CESI", "L'appli continue en arrière-plan.")
        else:
            event.accept()

    def quit_app(self):
        self.quitting = True
        self.tray.hide()
        QApplication.quit()
