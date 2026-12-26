"""python3 -m browser install|uninstall [--home DIR] [--store keyring|files]"""

import argparse
import os
import sys

from . import install


def main():
    data = os.environ.get('XDG_DATA_HOME') or os.path.expanduser('~/.local/share')
    folder = os.path.join(data, 'allodial-key')
    p = argparse.ArgumentParser(prog='python3 -m browser',
                                description="Connect the browser extension to this computer's passwords.")
    p.add_argument('do', choices=('install', 'uninstall'))
    p.add_argument('--home', default=folder, help='where the app keeps the list of sites')
    p.add_argument('--store', choices=('keyring', 'files'), default='keyring',
                   help='where the app keeps the everyday key')
    a = p.parse_args()
    try:
        if a.do == 'uninstall':
            gone = install.uninstall(folder)
            print('\n'.join(['Removed:', *gone]) if gone else 'There was nothing to remove.')
            return
        for browser, path in install.install(a.home, a.store, folder).items():
            print(f'{browser}: {path}')
        print(f'\nThe extension is in {install.EXTENSION}\n'
              'Chrome, Chromium, Brave, Edge, Vivaldi: open the page chrome://extensions, turn on Developer mode, '
              'choose Load unpacked, and pick that folder.\n'
              'Firefox: open about:debugging, choose This Firefox, then Load Temporary Add-on, and pick manifest.json '
              'there. Firefox forgets it when it closes, until the extension is signed by Mozilla.')
    except (install.InstallError, OSError) as e:
        sys.exit(str(e))


if __name__ == '__main__':
    main()
