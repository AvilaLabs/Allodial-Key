"""python3 -m desktop [--firmware FILE.zip] [--home DIR] [--store keyring|files] [--port N] [--no-device]"""

import argparse
import os
import sys

from authority import aead, secp
from authority.app import PORT
from authority.system import data_folder


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    p = argparse.ArgumentParser(prog='python3 -m desktop', description='Set up and use an online identity that you own.')
    p.add_argument('--firmware', default=os.path.join(here, 'firmware', 'tdisplay.zip'),
                   help='the software for the board (desktop/bundle.py makes one)')
    p.add_argument('--home', help=f'where the app keeps its files (default: {data_folder()})')
    p.add_argument('--store', choices=('keyring', 'files'), default='keyring',
                   help="where this computer's half of the unlock is kept")
    p.add_argument('--port', type=int, help=f'answer the browser at this port of 127.0.0.1 and not at {PORT}, where every site looks for the '
                                            'app: for tests and a second copy.  0 takes any that is free.  The address is printed.  It '
                                            'takes a --home of its own and --store files, so that it never opens the list and the keyring you use')
    p.add_argument('--no-device', action='store_true', help='never look at the USB ports: for tests, whatever is plugged in')
    a = p.parse_args()
    if a.port is not None:
        if not 0 <= a.port < 65536:
            p.error('a port is a number from 0 to 65535')
        if not a.home or a.store != 'files' or os.path.realpath(a.home) == os.path.realpath(data_folder()):
            p.error('--port is for a second copy, which needs a --home of its own and --store files.  Otherwise it would open the list '
                    'and the keys you use')
    a.home = a.home or data_folder()
    try:
        from . import setup, window
    except ImportError as e:
        sys.exit(f'The window needs PySide6-Essentials (pip install PySide6-Essentials): {e}')
    if not secp.native():
        sys.exit('The signing library is missing. Build it with host/curve/build.sh.')
    if not aead._ssl:
        sys.exit('OpenSSL is missing: this Python was built without it.')
    app = window.make_app(sys.argv[:1])
    ports = setup.no_ports if a.no_device else setup.ports
    model = window.Setup(a.firmware, a.home, a.store, ports=ports)
    key = window.Key(a.home, a.store, ports=ports, bundle=a.firmware)
    if key.connected_before():
        key.show()
    passwords = window.Passwords(a.home, a.store, key)
    approvals = window.Approvals(a.home, a.store, key, PORT if a.port is None else a.port)
    if a.port is not None:          # asked for, so nothing else will do
        if not approvals.listening:
            sys.exit(f'Port {a.port} is taken.')
        print(f'http://127.0.0.1:{approvals.port}/', flush=True)
    inbox = window.Inbox(a.home, a.store, key)
    accounts = window.Accounts(a.home, a.store, key)
    engine = window.open_window(model, key, passwords, approvals, inbox, accounts)
    inbox.start()
    accounts.start()
    key.begin()
    code = app.exec()
    approvals.close()
    inbox.close()
    accounts.close()
    del engine      # before the models it shows
    sys.exit(code)


if __name__ == '__main__':
    main()
