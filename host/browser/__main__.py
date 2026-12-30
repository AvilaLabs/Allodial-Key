"""python3 -m browser install|uninstall [--home DIR] [--store keyring|files] [--tor-browser DIR]"""

import argparse
import sys

from authority.system import data_folder

from . import install


def main():
    folder = data_folder()
    p = argparse.ArgumentParser(prog='python3 -m browser',
                                description="Connect the browser extension to this computer's passwords.")
    p.add_argument('do', choices=('install', 'uninstall'))
    p.add_argument('--home', default=folder, help='where the app keeps the list of sites')
    p.add_argument('--store', choices=('keyring', 'files'), default='keyring',
                   help='where the app keeps the everyday key')
    p.add_argument('--tor-browser', default='', metavar='DIR', help='the folder of Tor Browser, if it is not found')
    a = p.parse_args()
    try:
        if a.do == 'uninstall':
            gone = install.uninstall(folder, tor=a.tor_browser)
            print('\n'.join(['Removed:', *gone]) if gone else 'There was nothing to remove.')
            return
        done = install.install(a.home, a.store, folder, tor=a.tor_browser)
        for browser, path in done.items():
            print(f'{browser}: {path}')
        print(f'\nThe extension is in {install.EXTENSION}\n'
              'Chrome, Chromium, Brave, Edge, Vivaldi: open the page chrome://extensions, turn on Developer mode, '
              'choose Load unpacked, and pick that folder.\n'
              f'The same browsers can use passkeys made from your seed, with a second extension: {install.PASSKEYS}\n'
              'Firefox: open about:debugging, choose This Firefox, then Load Temporary Add-on, and pick manifest.json '
              'there. Firefox forgets it when it closes, until the extension is signed by Mozilla.')
        if install.TOR in done:
            print('\nTor Browser: the same way as Firefox. Then open about:addons, choose Allodial Key, and set Run in '
                  'Private Windows to Allow. The Tor Project advises against any added extension, as it can '
                  'make one Tor Browser look different from the others. To stay anonymous, leave it out and copy '
                  'passwords from the app.')
    except (install.InstallError, OSError) as e:
        sys.exit(str(e))


if __name__ == '__main__':
    main()
