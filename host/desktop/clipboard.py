"""Something copied for a short while.  Emptying a clipboard is not enough: under Wayland a program may only change it
right after a click or a key in it, and GNOME keeps a copy of its own that it puts back when the program closes.  So:

  - what is offered gives its text only from half a second after it was copied: whoever reads sooner is a program that
    keeps a history (GNOME's own copy is made this way), not a person pasting;
  - it stops giving it when the time is up, whatever window is in front;
  - then it is written over with nothing, where that is allowed."""

import sys
import time

from PySide6.QtCore import QByteArray, QMimeData, QObject, QTimer
from PySide6.QtGui import QGuiApplication

SECONDS = 30
TOO_SOON = 0.5
TEXT = ('text/plain', 'text/plain;charset=utf-8')
HINT = 'x-kde-passwordManagerHint'       # asks a clipboard history to leave it out
# the same for Windows' own history, which can also copy to the person's other computers
NO_HISTORY = 'application/x-qt-windows-mime;value="ExcludeClipboardContentFromMonitorProcessing"'
HINTS = [HINT] + [NO_HISTORY] * (sys.platform == 'win32')


class Offer(QMimeData):
    def __init__(self, text: str):
        super().__init__()
        self.text, self.since = text, time.monotonic() + TOO_SOON

    def formats(self):
        return [*TEXT, *HINTS]

    def hasFormat(self, name):
        return name in self.formats()

    def retrieveData(self, name, kind):
        if name in TEXT:
            return QByteArray(self.text.encode() if time.monotonic() >= self.since else b'')
        return QByteArray(b'secret' if name in HINTS else b'')


class Clipboard(QObject):
    """copy() offers a text for SECONDS, then `gone` is called.  forget() ends it now."""

    def __init__(self, parent=None, gone=lambda: None, seconds: float = SECONDS):
        super().__init__(parent)
        self._offer, self._gone = None, gone
        self._timer = QTimer(self, singleShot=True, interval=int(seconds * 1000), timeout=self.forget)
        QGuiApplication.instance().aboutToQuit.connect(self.forget)

    def copy(self, text: str):
        if self._offer:
            self._offer.text = ''
        self._offer = Offer(text)
        QGuiApplication.clipboard().setMimeData(self._offer)
        self._timer.start()

    def forget(self):
        self._timer.stop()
        if self._offer:
            offer, self._offer = self._offer, None
            offer.text = ''
            clipboard = QGuiApplication.clipboard()
            if clipboard.ownsClipboard() or clipboard.mimeData() is offer:      # not if something else was copied since
                clipboard.setText('')       # Qt's own object: an Offer left there would crash at the end, after Python
            self._gone()
