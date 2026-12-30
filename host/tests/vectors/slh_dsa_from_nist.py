#!/usr/bin/env python3
"""Takes the examples of SLH-DSA-SHA2-128f out of NIST's files, for tests/test_hashsig.py.

  slh_dsa_from_nist.py FOLDER COMMIT

FOLDER has keyGen.json, sigGen.json and sigVer.json, which are gen-val/json-files/SLH-DSA-<name>-FIPS205/internalProjection.json
in github.com/usnistgov/ACVP-Server at that commit.  All cases for keys and for checking are taken, and those for signing with
short messages.  Of a signature that is to be made only the SHA-256 is kept, and that is the only thing here that NIST didn't
write.  The kinds that sign a hash of the message are left out, because Allodial Key has no use for them.
"""

import gzip
import hashlib
import json
import os
import sys

NAME = 'SLH-DSA-SHA2-128f'
SHORT = 2000        # bytes of a message
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'slh_dsa_nist.json.gz')


def cases(folder: str, kind: str):
    """(group, case) for each one of the set, in NIST's own fields."""
    with open(os.path.join(folder, kind + '.json')) as f:
        for group in json.load(f)['testGroups']:
            if group['parameterSet'] == NAME and group.get('preHash') != 'preHash':
                for case in group['tests']:
                    yield group, case


def taken(folder: str) -> dict:
    out = {'keyGen': [{k: t[k] for k in ('tcId', 'skSeed', 'skPrf', 'pkSeed', 'pk')} for _, t in cases(folder, 'keyGen')],
           'sigGen': [], 'sigVer': []}
    for g, t in cases(folder, 'sigGen'):
        one = {k: t[k] for k in ('tcId', 'sk', 'message', 'context', 'additionalRandomness') if k in t}
        out['sigGen'].append(dict(one, internal=g['signatureInterface'] == 'internal', deterministic=g['deterministic'],
                                  signature_sha256=hashlib.sha256(bytes.fromhex(t['signature'])).hexdigest()))
    for g, t in cases(folder, 'sigVer'):
        one = {k: t[k] for k in ('tcId', 'pk', 'message', 'context', 'signature', 'testPassed', 'reason') if k in t}
        out['sigVer'].append(dict(one, internal=g['signatureInterface'] == 'internal'))
    return out


def main(folder: str, commit: str):
    out = taken(folder)
    out['sigGen'] = [t for t in out['sigGen'] if len(t['message']) <= 2 * SHORT]
    about = {'set': NAME, 'from': 'https://github.com/usnistgov/ACVP-Server', 'commit': commit, 'sha256': {}}
    for kind in ('keyGen', 'sigGen', 'sigVer'):
        with open(os.path.join(folder, kind + '.json'), 'rb') as f:
            about['sha256'][f'gen-val/json-files/SLH-DSA-{kind}-FIPS205/internalProjection.json'] = hashlib.sha256(f.read()).hexdigest()
    with open(OUT, 'wb') as f:
        f.write(gzip.compress(json.dumps({'about': about, **out}, indent=0).encode(), 9, mtime=0))


if __name__ == '__main__':
    main(*sys.argv[1:])
