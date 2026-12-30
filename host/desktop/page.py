"""What every page of the window shares."""

import errno
import os
import re
import threading

from PySide6.QtCore import Qt

from authority.cli import FileDamaged
from authority.device import USER_CANCELLED, DeviceBusy, DeviceError, SignatureWrong
from authority.hashsig import Faulty
from authority.holder_store import HolderFileError, NotOurDevice
from authority.secret_store import SecretStoreError
from authority.sites import SitesError

from . import setup, words
from .bundle import BundleError
from .release import ReleaseError

HW_LOCKED = -32002      # the device's code for a request that needs it unlocked


def shown(text: str) -> list:
    return [[{'text': t, 'meaning': m or ''} for t, m in word] for word in words.tokens(text)]


def local_path(file) -> str:
    """The path of a file picked in a dialog, as this system writes it, or ''."""
    path = file.toLocalFile()
    return path and os.path.normpath(path)


def filled(words: list, **what) -> list:
    """Words with {name} in them, given their values.  Those come from others: put in now, no mark in them means anything."""
    def put(text):
        return re.sub(r'\{([a-z]+)\}', lambda m: what.get(m[1], m[0]), text)
    return [[dict(part, text=put(part['text'])) for part in word] for word in words]


def of_a_file(e: BaseException) -> bool:
    """Whether this went wrong with a file on this computer, and not with the cable."""
    return isinstance(e, OSError) and (isinstance(e.filename, str) and not e.filename.startswith(('/dev/', '\\\\.\\', 'COM'))
                                       or e.errno in (errno.ENOSPC, errno.EROFS, getattr(errno, 'EDQUOT', errno.ENOSPC)))


class Worker:
    """Does one thing at a time on a thread of its own, and says how it ended in words for the person.  Each page has
    the signals and properties itself: Qt crashes on a page that inherits them from Python.  `heard` tells of a phase
    and its share, `finished` of the end: '' or 'error' or 'key' or 'strange', with what to say."""

    def _start(self):
        self._busy, self._phase, self._share, self._error = False, '', 0.0, ''
        self.heard.connect(self._on_heard, Qt.QueuedConnection)
        self.finished.connect(self._on_finished, Qt.QueuedConnection)

    def _work(self, work, phase: str = '') -> bool:
        if self._busy:
            return False
        self._busy, self._error, self._phase, self._share = True, '', phase, 0.0
        self.changed.emit()

        def run():
            self.finished.emit(*self._outcome(work))
        threading.Thread(target=run, daemon=True).start()
        return True

    @staticmethod
    def _outcome(work):
        try:
            work()
        except setup.HasKey as e:
            return 'key', str(e)
        except NotOurDevice:
            return 'strange', 'This is not a device this computer knows. Do not enter a PIN on it.'
        except HolderFileError:
            return 'strange', 'This computer has no unlock secret for the device. No PIN try was used up.'
        except (setup.SetupError, SecretStoreError, SitesError, ReleaseError, FileDamaged) as e:
            return 'error', str(e)
        except BundleError as e:
            return 'error', f'The software for this board cannot be used: {e}.'
        except DeviceBusy:
            return 'error', 'Another program is using the device. Finish there and try again.'
        except SignatureWrong as e:
            return 'error', e.message
        except Faulty as e:
            return 'error', str(e)
        except DeviceError as e:
            if e.code == USER_CANCELLED:
                return 'error', 'Stopped on the device. Nothing was changed.'
            if e.code == HW_LOCKED:
                return 'error', 'The device has locked itself. Unlock it and try again.'
            return 'error', f'The device refused: {str(e.message).splitlines()[0][:200] if e.message else "no reason given"}.'
        except OSError as e:
            if of_a_file(e):
                return 'error', f'A file on this computer could not be used: {e.strerror}.' + (f' It is {e.filename}.' if e.filename else '')
            if isinstance(e, PermissionError):
                return 'error', words.DEVICE['denied'][1]
            return 'error', 'The device was unplugged. Plug it in and try again.'
        except Exception as e:      # never a page that waits for ever
            return 'error', f'Something went wrong in the app: {type(e).__name__}: {e}'
        return '', ''

    def _on_heard(self, phase: str, share: float):
        if phase != self._phase or share - self._share >= 0.005 or share >= 1:
            self._phase, self._share = phase, share
            self.changed.emit()
