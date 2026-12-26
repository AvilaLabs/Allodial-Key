import os
import sys

# No test talks to the session of the person who runs it: their keyring, their clipboard history, their notifications.
# Set, not unset, because libraries look in the usual place when it is missing.
os.environ['DBUS_SESSION_BUS_ADDRESS'] = 'unix:path=/nonexistent'

if sys.platform == 'darwin':        # and their keychain: a test has to bring one of its own
    from authority import keychain

    def own(self, application='allodial-key-test', keychain=None, start=keychain.KeychainStore.__init__):
        assert keychain, 'a test was about to use the login keychain'
        start(self, application, keychain)
    keychain.KeychainStore.__init__ = own

# How a file and a folder that only this user can read look to os.stat.  Windows does not say it there: what is in a
# person's own folders is private already.
FILE, FOLDER = (0o666, 0o777) if sys.platform == 'win32' else (0o600, 0o700)
