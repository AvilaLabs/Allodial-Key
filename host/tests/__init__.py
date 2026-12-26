import os

# No test talks to the session of the person who runs it: their keyring, their clipboard history, their notifications.
# Set, not unset, because libraries look in the usual place when it is missing.
os.environ['DBUS_SESSION_BUS_ADDRESS'] = 'unix:path=/nonexistent'
