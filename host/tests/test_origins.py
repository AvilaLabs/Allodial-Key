"""How the device stores where its seeds come from (main/origins.c), built for this computer by tests/c/build.sh:
only what it writes itself is read, and everything else is as if nothing was there."""
import os
import random
import subprocess
import unittest

CLI = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'build', 'origins_cli')
VALUES = (2, 3, 16, 18, 19)


def stored(entries) -> bytes:
    return bytes([1, len(entries)]) + b''.join(i + bytes([v]) for i, v in entries)


def text(entries) -> str:
    return ''.join(f'{i.hex()}:{v} ' for i, v in entries)


@unittest.skipUnless(os.path.exists(CLI), 'build the C drivers first: tests/c/build.sh')
class Origins(unittest.TestCase):
    def run_lines(self, lines):
        r = subprocess.run([CLI], input='\n'.join(lines) + '\n', capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[:500])
        return r.stdout.split('\n')[:-1]

    def read(self, blobs):
        return self.run_lines(['read ' + b.hex() for b in blobs])

    def test_reads_what_it_writes(self):
        r = random.Random(1)
        for n in range(1, 31):
            entries = [(r.randbytes(16), r.choice(VALUES)) for _ in range(n)]
            blob, = self.run_lines(['put ' + text(entries)])
            self.assertEqual(blob, stored(entries).hex())
            self.assertEqual(self.read([bytes.fromhex(blob)]), [text(entries)])

    def test_a_later_value_counts_and_the_oldest_makes_room(self):
        ids = [bytes([i]) * 16 for i in range(33)]
        put = lambda *e: self.run_lines(['put ' + text(e)])[0]
        self.assertEqual(put((ids[1], 3), (ids[2], 2), (ids[1], 19)), stored([(ids[1], 19), (ids[2], 2)]).hex())
        self.assertEqual(put(*[(i, 3) for i in ids]), stored([(i, 3) for i in ids[3:]]).hex())
        # and one that is no value changes nothing
        for bad in (0, 1, 4, 15, 17, 20, 32, 34, 128, 255):
            self.assertEqual(put((ids[1], 3), (ids[1], bad), (ids[2], bad)), stored([(ids[1], 3)]).hex())

    def test_everything_else_is_refused(self):
        a, b = bytes(range(16)), bytes(range(1, 17))
        good = stored([(a, 3), (b, 18)])
        bad = [b'', b'\1', b'\1\0', b'\0' + good[1:], b'\2' + good[1:], good[:1] + b'\1' + good[2:], good[:1] + b'\3' + good[2:],
               good + b'\0', stored([(a, 3), (a, 3)]), stored([(bytes([i]) * 16, 3) for i in range(31)])]
        bad += [good[:i] for i in range(len(good))]
        bad += [stored([(a, v)]) for v in range(256) if v not in VALUES]
        self.assertEqual(self.read(bad), ['none'] * len(bad))
        r = random.Random(2)
        blobs = []
        for _ in range(20000):
            raw = bytearray(good)
            for _ in range(r.randrange(1, 4)):
                raw[r.randrange(len(raw))] = r.randrange(256)
            blobs.append(bytes(raw))
        for raw, got in zip(blobs, self.read(blobs), strict=True):
            e = [(raw[i:i + 16], raw[i + 16]) for i in (2, 19)]
            fine = raw[:2] == b'\1\2' and all(v in VALUES for _, v in e) and e[0][0] != e[1][0]
            self.assertEqual(got, text(e) if fine else 'none')


if __name__ == '__main__':
    unittest.main()
