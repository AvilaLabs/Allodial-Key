"""Every method, field and class of Android that the code uses has to be there on the oldest version it runs on; javac
only knows the newest.  api_levels.py DEXDUMP API-VERSIONS.XML CLASSES.DEX LEVEL"""
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

# used only after asking which version it runs on, or known to come back on older ones
KNOWN = {'android/view/Window.setHideOverlayWindows'}

dexdump, versions, dex, level = sys.argv[1:5]
classes = {}
for c in ET.parse(versions).getroot().iter('class'):
    since = int(c.get('since', '1').split('.')[0])
    classes[c.get('name')] = (since, {m.get('name'): int(m.get('since', str(since)).split('.')[0]) for m in c if m.tag in ('method', 'field')},
                              [m.get('name') for m in c if m.tag in ('extends', 'implements')])


def since(name, member):
    """The level at which a class has a member, its own or one it inherits.  None if it is nowhere."""
    own, members, above = classes[name]
    found = [max(own, members[member])] if member in members else []
    return min(found + [s for a in above if a in classes and (s := since(a, member)) is not None], default=None)


# Classes that only a later Android opens, or that others ask for only there (Passkeys.state())
LATER = {'org/avilalabs/allodialkey/' + c: 34 for c in ('PasskeyOffer', 'PasskeyActivity', 'Passkeys')}
text = subprocess.run([dexdump, '-d', dex], capture_output=True, text=True, check=True).stdout
bad, uses = [], 0
for part in re.split(r"Class descriptor +: 'L", text)[1:]:
    own = part.partition(';')[0]
    level_here = max(int(level), LATER.get(own.partition('$')[0], 0))
    for name, member, kind in sorted(set(re.findall(r'L([\w/$]+);\.([\w<>$]+):(\([^ ]*|[^ ]+)', part))):
        uses += 1
        if name not in classes:
            continue
        s = since(name, member + kind if kind.startswith('(') else member)
        if s is None and kind.startswith('('):
            s = classes[name][0] if member == '<init>' else None
        if (s is None or s > level_here) and f'{name}.{member}' not in KNOWN:
            bad.append(f'{own}: {name}.{member}{kind}: {s}')
print(f'{uses} uses, {len(bad)} not on Android API {level}')
sys.exit('\n'.join(bad) if bad else 0)
