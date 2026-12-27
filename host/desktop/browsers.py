"""Connecting the browser extension from the window (host/browser/install.py)."""

import os

from PySide6.QtCore import Property, QObject, QUrl, Signal, Slot
from PySide6.QtGui import QDesktopServices

from browser import install

from . import words


class Browsers(QObject):
    changed = Signal()

    def __init__(self, parent: QObject, home: str, store: str):
        super().__init__(parent)
        self._home, self._store, self._error = home, store, ''
        self._names = install.installed(home, store, home)

    text = Property(str, lambda self: words.BROWSER, constant=True)
    folderText = Property(str, lambda self: words.BROWSER_FOLDER, constant=True)
    folder = Property(str, lambda self: install.EXTENSION, constant=True)
    passkeysText = Property(str, lambda self: words.BROWSER_PASSKEYS, constant=True)
    passkeysFolder = Property(str, lambda self: install.PASSKEYS, constant=True)
    # the browsers that let an extension do that
    passkeysFor = Property('QStringList', lambda self: [n for n in self._names if n != 'Firefox'], notify=changed)
    passkeysSteps = Property(str, lambda self: words.BROWSER_STEPS['chromium'], constant=True)
    names = Property('QStringList', lambda self: self._names, notify=changed)
    steps = Property('QVariantList', lambda self: self._steps(), notify=changed)
    error = Property(str, lambda self: self._error, notify=changed)

    def _steps(self) -> list:
        """[{of: the browsers it is for, says: what to do there}]"""
        firefox = [n for n in self._names if n == 'Firefox']
        others = [n for n in self._names if n != 'Firefox']
        return [{'of': ', '.join(names), 'says': words.BROWSER_STEPS[kind]}
                for kind, names in (('chromium', others), ('firefox', firefox)) if names]

    def _do(self, work):
        self._error = ''
        try:
            work()
        except (install.InstallError, OSError) as e:
            self._error = str(e)
        self._names = install.installed(self._home, self._store, self._home)
        self.changed.emit()

    @Slot()
    def connect_(self):
        # Tor Browser is left out: an extension can make one stand out from the others (docs/PASSWORDS.md)
        self._do(lambda: install.install(self._home, self._store, self._home, tor=None))

    @Slot()
    def disconnect_(self):
        self._do(lambda: install.uninstall(self._home))

    @Slot(str)
    def showFolder(self, folder: str):
        QDesktopServices.openUrl(QUrl.fromLocalFile(os.path.abspath(folder)))
