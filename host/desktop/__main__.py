"""python3 -m desktop [--firmware FILE.zip] [--home DIR] [--store keyring|files]"""

import argparse
import os
import sys

from authority import secp


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    data = os.environ.get('XDG_DATA_HOME') or os.path.expanduser('~/.local/share')
    p = argparse.ArgumentParser(prog='python3 -m desktop', description='Set up and look after an Allodial Key.')
    p.add_argument('--firmware', default=os.path.join(here, 'firmware', 'tdisplay.zip'),
                   help='the software for the board (desktop/bundle.py makes one)')
    p.add_argument('--home', default=os.path.join(data, 'allodial-key'), help='for --store files')
    p.add_argument('--store', choices=('keyring', 'files'), default='keyring',
                   help="where this computer's half of the unlock is kept")
    a = p.parse_args()
    try:
        from . import window
    except ImportError as e:
        sys.exit(f'The window needs PySide6-Essentials (pip install PySide6-Essentials): {e}')
    if not secp.native():
        sys.exit('The signing library is missing. Build it with host/curve/build.sh.')
    app = window.make_app(sys.argv[:1])
    model = window.Setup(a.firmware, a.home, a.store)
    key = window.Key(a.home, a.store, bundle=a.firmware)
    if key.connected_before():
        key.show()
    passwords = window.Passwords(a.home, a.store, key)
    approvals = window.Approvals(a.home, a.store, key)
    inbox = window.Inbox(a.home, a.store, key)
    engine = window.open_window(model, key, passwords, approvals, inbox)
    inbox.start()
    code = app.exec()
    approvals.close()
    inbox.close()
    del engine      # before the models it shows
    sys.exit(code)


if __name__ == '__main__':
    main()
