"""The question for a passkey, in a window of its own, when a browser asks and the seed is on this computer (docs/PASSKEYS.md).

The browser's helper starts this program, tells it what is asked in one line of JSON, and gets one line back.  The password
is typed here, the seed is opened here, and both are gone when the window closes.  It is asked for each time.

  {do: make, site, login, ids, client}    {id, key}, and key is '' if one of the ids is of this seed already
  {do: use, site, login, ids, client}     {id, data, signature}
                                          {no: why}

If the helper goes, because the browser's window was closed, so does this."""

import json
import os
import subprocess
import sys
import threading

from authority.message import context_valid

HOST = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
START = 'import sys; sys.path.insert(0, sys.argv[1]); from desktop.asking import main; main(*sys.argv[2:4])'
STOPPED = 'Stopped. Nothing was signed.'
ANSWER_MAX, REQUEST_MAX = 4000, 40000


def ask(home: str, store: str, request: dict) -> dict:
    """For the helper: open the window, and wait for what the person does there."""
    try:
        p = subprocess.Popen([sys.executable, '-I', '-c', START, HOST, os.path.abspath(home), store], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return {'no': 'The window of the app could not be opened.'}
    with p:
        try:
            p.stdin.write(json.dumps(request).encode() + b'\n')
            p.stdin.flush()         # and it stays open, so that the window knows that somebody waits
            out = json.loads(p.stdout.readline(ANSWER_MAX))
        except (OSError, ValueError):
            return {'no': 'The window of the app has stopped. Try again.'}
        finally:
            try:
                p.stdin.close()
            except OSError:
                pass
    return out if isinstance(out, dict) else {'no': STOPPED}


def read(line: bytes) -> dict:
    """The question, or ValueError."""
    d = json.loads(line)
    if not isinstance(d, dict) or set(d) != {'do', 'site', 'login', 'ids', 'client'} or d['do'] not in ('make', 'use') \
            or not all(isinstance(d[k], str) for k in ('site', 'login', 'client')) or not context_valid(d['site']) \
            or not isinstance(d['ids'], list) or len(bytes.fromhex(d['client'])) != 32 * (d['do'] == 'use'):
        raise ValueError('not a question')
    for i in d['ids']:
        bytes.fromhex(i)
    return d


def do(seed, request: dict) -> dict:
    """What was asked, with the opened seed."""
    from authority.device import DeviceError

    from .setup import SetupError
    ids = [bytes.fromhex(i) for i in request['ids']]
    if request['do'] == 'make':
        passkey_id, key = seed.new_passkey(request['site'], ids)
        return {'id': passkey_id.hex(), 'key': key.hex() if key else ''}
    try:
        used = seed.use_passkey(request['site'], ids, bytes.fromhex(request['client']))
    except DeviceError:
        raise SetupError('None of the passkeys this site knows was made with the seed on this computer.') from None
    return dict(zip(('id', 'data', 'signature'), (b.hex() for b in used)))


def make_page(home: str, store: str, request: dict, answer):
    """`answer` is called once, with what goes back."""
    from PySide6.QtCore import Property, QObject, Signal, Slot

    from authority.secret_store import make_store

    from . import hot
    from .page import Worker

    class Page(QObject, Worker):
        changed = Signal()
        heard = Signal(str, float)
        finished = Signal(str, str)
        busy = Property(bool, lambda self: self._busy, notify=changed)
        error = Property(str, lambda self: self._error, notify=changed)
        asking = Property(bool, lambda self: True, constant=True)
        shows = Property('QVariantList', lambda self: [{'head': h, 'value': v} for h, v in hot.shows_passkey(
            request['do'] == 'make', request['site'], request['login'])], constant=True)

        def __init__(self):
            super().__init__()
            self._start()
            self._out = None

        @Slot(str)
        def approve(self, password: str):
            def work():
                self._out = do(hot.open_it(make_store(store, home), password), request)
            self._work(work, 'open')

        @Slot()
        def refuse(self):
            answer({'no': STOPPED})

        @Slot(str, str)
        def _on_finished(self, kind: str, text: str):
            self._busy, self._error = False, text
            self.changed.emit()
            if not kind:
                answer(self._out)
    return Page()


def main(home: str, store: str):
    out = os.fdopen(os.dup(1), 'w')
    os.dup2(os.open(os.devnull, os.O_WRONLY), 1)        # only the answer goes there
    said = threading.Lock()

    def answer(d: dict):
        if said.acquire(blocking=False):
            try:
                out.write(json.dumps(d) + '\n')
                out.flush()
            finally:
                os._exit(0)
    try:
        request = read(sys.stdin.buffer.readline(REQUEST_MAX))
        from PySide6.QtCore import QUrl
        from PySide6.QtQml import QQmlApplicationEngine

        from . import window
        app = window.make_app()
        page = make_page(home, store, request, answer)
        engine = QQmlApplicationEngine()
        engine.setInitialProperties({'hot': page})
        engine.load(QUrl.fromLocalFile(os.path.join(window.UI, 'Ask.qml')))
        if not engine.rootObjects():
            raise RuntimeError('no window')
    except Exception:       # whatever it was, the helper hears of it
        return answer({'no': 'The window of the app could not be opened.'})

    def gone():
        sys.stdin.buffer.read()
        os._exit(0)
    threading.Thread(target=gone, daemon=True).start()
    app.exec()
    answer({'no': STOPPED})
