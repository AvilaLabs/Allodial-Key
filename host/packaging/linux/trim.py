"""trim.py PYSIDE6: take out the libraries that nothing left there loads, and check that nothing it needs is gone.

What a file loads is read from the file itself (its NEEDED entries), so that this comes out the same on every machine."""

import os
import re
import subprocess
import sys

root = sys.argv[1]
# what the window imports, and what Python's part of Qt starts with
KEEP = {f'Qt{m}.abi3.so' for m in ('Core', 'Gui', 'Network', 'Qml', 'Quick', 'QuickControls2', 'DBus', 'OpenGL')}


def needs(path: str) -> set:
    out = subprocess.run(['readelf', '-d', path], capture_output=True, text=True, check=True).stdout
    return set(re.findall(r'\(NEEDED\).*\[(.+)\]', out))


for name in os.listdir(root):
    if name.endswith('.abi3.so') and name.startswith('Qt') and name not in KEEP:
        os.remove(os.path.join(root, name))

lib = os.path.join(root, 'Qt', 'lib')
libraries = {n for n in os.listdir(lib) if '.so' in n}
used, new = set(), set()
for folder, _, names in os.walk(root):
    if folder != lib:
        for name in names:
            if '.so' in name:
                new |= needs(os.path.join(folder, name))
while new := (new & libraries) - used:
    used |= new
    new = set().union(*(needs(os.path.join(lib, n)) for n in new))
for name in libraries - used:
    os.remove(os.path.join(lib, name))

gone = set()
for folder, _, names in os.walk(root):
    for name in names:
        if '.so' in name:
            gone |= {n for n in needs(os.path.join(folder, name)) if re.match(r'lib(Qt6|icu|pyside)', n)
                     and not any(os.path.exists(os.path.join(d, n)) for d in (lib, root))}
if gone:
    sys.exit(f'needed and not there: {sorted(gone)}')
print(f'kept {len(used)} of {len(libraries)} libraries')
