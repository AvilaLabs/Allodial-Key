"""Copies of the list of sites, in a folder and on paper, and coming from another password manager.

  python3 -m unittest tests.test_desktop_backup       needs PySide6-Essentials for the page and the paper, else skips them
PICTURES=dir saves the pages."""

import json
import os
import tempfile
import time
import unittest
from unittest import mock

from authority import keys as K
from authority import sites as S
from authority.secret_store import everyday_record, put_everyday
from desktop import copies, moving
from tests import test_desktop_passwords as T
from tests import test_desktop_window as V
from tests.listed import now

try:
    from authority import qr as reader
    reader._load()
except (ImportError, OSError):
    reader = None
if V.window:
    from desktop import paper

BRANCHES, NEXT = [K.everyday_branch(T.SEED, 0, 0)], [K.everyday_branch(T.SEED, 0, 1)]
KEYS = {0: [BRANCHES], 1: [NEXT]}
BOX = copies.Box(now(), lambda g: [BRANCHES])


def filled(n=3):
    s = S.Sites()
    for i in range(n):
        s.add(f'shop{i}.example', now(), f'me{i}@mail.example')
    return s


class Copies(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home, self.stick = os.path.join(tmp.name, 'home'), os.path.join(tmp.name, 'stick')
        os.mkdir(self.stick)

    def keep(self, sites):
        raw = sites.seal(BRANCHES, 0, 0)
        S.write(os.path.join(self.home, S.NAME), raw)
        return raw, copies.keep(self.home, sites, raw, BOX)

    def test_after_each_change(self):
        sites = filled()
        self.assertEqual(self.keep(sites)[1]['missing'], 3)
        self.assertEqual(os.listdir(self.stick), [])
        copies.choose(self.home, self.stick, BOX)
        raw, view = self.keep(sites)
        self.assertEqual((view['missing'], view['away']), (0, False))
        (name,) = os.listdir(self.stick)
        with open(os.path.join(self.stick, name), 'rb') as f:
            self.assertEqual(f.read(), raw)
        sites.add('new.example', now())
        raw, view = self.keep(sites)
        self.assertEqual((os.listdir(self.stick), view['missing']), ([name], 0))
        with open(view['file'], 'rb') as f:
            self.assertEqual(f.read(), raw)
        os.unlink(view['file'])     # somebody tidied up there
        copies.keep(self.home, sites, raw, BOX)
        self.assertTrue(os.path.exists(view['file']))

    def test_a_stick_that_is_not_plugged_in(self):
        sites = filled()
        copies.choose(self.home, self.stick, BOX)
        self.keep(sites)
        os.rename(self.stick, self.stick + '-away')
        sites.add('new.example', now())
        raw, view = self.keep(sites)
        self.assertEqual((view['away'], view['missing'], os.path.exists(self.stick)), (True, 1, False))
        os.rename(self.stick + '-away', self.stick)
        view = copies.keep(self.home, sites, raw, BOX)
        self.assertEqual((view['away'], view['missing']), (False, 0))

    def test_an_older_list_does_not_take_the_place_of_a_newer(self):
        sites = filled()
        copies.choose(self.home, self.stick, BOX)
        old, _ = self.keep(sites)
        sites.add('new.example', now())
        new, view = self.keep(sites)
        copies.keep(self.home, filled(), old, BOX)       # one who read the list before the change, and comes late
        with open(view['file'], 'rb') as f:
            self.assertEqual(f.read(), new)

    def test_a_list_begun_anew_leaves_the_copy_of_the_old_one(self):
        copies.choose(self.home, self.stick, BOX)
        old, view = self.keep(filled())
        os.unlink(os.path.join(self.home, S.NAME))
        _, later = self.keep(filled(1))
        self.assertNotEqual(view['file'], later['file'])
        with open(view['file'], 'rb') as f:
            self.assertEqual(f.read(), old)
        self.assertTrue(os.path.exists(later['file']))

    def test_what_is_on_paper_counts_until_it_changes(self):
        sites = filled()
        copies.note(self.home, 'paper', sites, BOX)
        _, view = self.keep(sites)
        self.assertEqual(view['missing'], 0)
        self.assertGreater(view['paper'], 0)
        sites.change(next(iter(sites.entries)), now())
        with mock.patch.object(S.time, 'time', lambda: 4e9):
            sites.done(next(iter(sites.entries)))
        self.assertEqual(self.keep(sites)[1]['missing'], 1)

    def test_another_file_in_its_place_is_left_alone(self):
        sites = filled()
        copies.choose(self.home, self.stick, BOX)
        _, view = self.keep(sites)
        with open(view['file'], 'wb') as f:         # put back from a backup of the folder, say
            f.write(b'something else')
        sites.add('new.example', now())
        raw, after = self.keep(sites)
        self.assertNotEqual(after['file'], view['file'])
        with open(view['file'], 'rb') as f, open(after['file'], 'rb') as g:
            self.assertEqual((f.read(), g.read(), after['missing']), (b'something else', raw, 0))
        self.assertEqual(self.keep(sites)[1]['file'], after['file'])

    def test_one_from_before_a_seed_was_replaced(self):
        """The words of now do not open it, so it does not count."""
        sites = filled()
        copies.note(self.home, 'paper', sites, BOX)
        self.assertEqual(self.keep(sites)[1]['missing'], 0)
        raw = sites.seal(NEXT, 0, 1)
        S.write(os.path.join(self.home, S.NAME), raw)
        box = copies.Box(S.Now(1, NEXT, ['ab' * 8]), KEYS.get)
        view = copies.keep(self.home, sites, raw, box)
        self.assertEqual((view['missing'], view['paper']), (3, 0))
        copies.note(self.home, 'paper', sites, box)
        self.assertEqual(copies.keep(self.home, sites, raw, box)['missing'], 0)

    def test_the_note_tells_nothing_by_itself(self):
        sites = filled()
        key = sites.add_passkey(bytes(range(32)), 'pass.example', b'me', 'me', now())
        copies.choose(self.home, self.stick, BOX)
        _, view = self.keep(sites)
        path = os.path.join(self.home, copies.NAME)
        with open(path) as f:
            text = f.read()
        for e in [*sites.entries.values(), *sites.passkeys.values()]:
            self.assertNotIn(e['id'], text)
            self.assertNotIn(str(e['changed']), text)
        sites.add('one.example', now())
        self.keep(sites)
        self.assertEqual(os.path.getsize(path), len(text))
        # under a new everyday key it goes on, and needs the one before no more
        after = copies.Box(now(1), KEYS.get)
        raw = sites.seal(NEXT, 0, 1)
        S.write(os.path.join(self.home, S.NAME), raw)
        self.assertEqual(copies.keep(self.home, sites, raw, after)['file'], view['file'])
        self.assertEqual(copies.keep(self.home, sites, raw, copies.Box(now(1), lambda g: [NEXT]))['file'], view['file'])
        # one that cannot be opened: the folder is known still, and the file there is left alone
        later = copies.keep(self.home, sites, raw, copies.Box(now(5), lambda g: [now(5).branches] if g == 5 else []))
        self.assertEqual((later['folder'], later['missing']), (self.stick, 0))
        self.assertNotEqual(later['file'], view['file'])

    def test_a_damaged_note(self):
        os.makedirs(self.home)
        for text in ('', '[]', '{"folder": 1}', '{"folder": "", "name": "../x", "made": {}}', '{"folder": "", "name": "x", "made": []}',
                     '{"folder": "", "name": "x", "made": {"paper": {"at": 1, "hash": "", "has": 3}}}'):
            with open(os.path.join(self.home, copies.NAME), 'w') as f:
                f.write(text)
            d = copies.load(self.home, BOX)
            self.assertEqual((d['folder'], d['made']), ('', {}), text)
            self.assertRegex(d['name'], '^allodial-key-[0-9a-f]{8}[.]sealed$')


class Exports(unittest.TestCase):
    SECRET = 'the old password'

    def read(self, text):
        out, skipped = moving.read_export(text.encode())
        self.assertNotIn(self.SECRET, json.dumps(out))
        return [(e['site'], e['login'], e['host']) for e in out], skipped

    def test_each_kind(self):
        shop = [('shop.example', 'me', 'www.shop.example')]
        for head, row in (
                ('name,url,username,password,note', 'Shop,https://www.shop.example/login,me,{},'),                                      # Chrome
                ('"url","username","password","httpRealm","formActionOrigin","guid"', '"https://www.shop.example","me","{}",,"",""'),   # Firefox
                ('Title,URL,Username,Password,Notes,OTPAuth', 'Shop,https://www.shop.example/,me,{},,'),                                # Safari
                ('folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
                 ',,login,Shop,,,0,"https://www.shop.example,https://b.example",me,{},'),                                               # Bitwarden
                ('Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes', 'Shop,https://www.shop.example,me,{},,,,,'),       # 1Password
                ('url,username,password,totp,extra,name,grouping,fav', 'https://www.shop.example,me,{},,,Shop,,0'),                     # LastPass
                ('"Group","Title","Username","Password","URL","Notes"', '"Root","Shop","me","{}","https://www.shop.example",""'),       # KeePassXC
                ('type,name,url,email,username,password,note,totp,vault', 'login,Shop,https://www.shop.example,,me,{},,,'),             # Proton Pass
                ('username;password;url', 'me;{};www.shop.example')):
            with self.subTest(head=head):
                self.assertEqual(self.read(head + '\r\n' + row.format(self.SECRET) + '\r\n'), (shop, 0))
        self.assertEqual(self.read('\ufeffurl,username,password\nhttps://www.shop.example,me,x\n'), (shop, 0))

    def test_what_is_no_site(self):
        rows = ['android://abc@com.shop/', 'https://192.168.1.1/', 'http://localhost:8080', '', 'https://router.local', 'http://[::1]/',
                'javascript:alert(1)', 'https://router/', 'file:///etc/passwd']
        out, skipped = self.read('url,username,password\n' + ''.join(f'"{r}",me,x\n' for r in rows))
        self.assertEqual((out, skipped), ([], len(rows)))

    def test_names(self):
        out, _ = self.read('url,username,password\nhttps://münchen.example/,ä@b.example,x\nhttps://a.example,"  me  too ",x\n'
                           'https://a.example/other,me too,y\nhttps://a.example,"line\nbreak",x\nhttps://b.example,' + 'l' * 200 + ',x\n')
        self.assertEqual(out, [('xn--mnchen-3ya.example', 'ä@b.example', 'xn--mnchen-3ya.example'), ('a.example', 'me too', 'a.example'),
                               ('a.example', 'line break', 'a.example'), ('b.example', '', 'b.example')])

    def test_not_an_export(self):
        for raw in (b'', b'\xff\xfe\x00', b'{"items": []}', b'name,password\na,b\n', b'\x89PNG\r\n\x1a\n\0\0', b'url\nhttps://a.example\n',
                    b'"url,username\n' * 3):
            with self.assertRaises(moving.MovingError, msg=raw):
                moving.read_export(raw)

    def test_begun_on_two_computers(self):
        """The two entries of the site become one, perhaps under the other's id, and what waits here goes with it."""
        now = S.Now(0, BRANCHES)
        a, b = S.Sites(), S.Sites()
        waiting = [{'site': 'shop.example', 'login': 'me', 'host': 'shop.example', 'id': s.add('shop.example', now, 'me')['id']} for s in (a, b)]
        a.merge(b), b.merge(a)
        (one,) = a.shown()
        for w, s in zip(waiting, (a, b)):
            self.assertEqual([e['id'] for e in moving.settled([w], s)], [one['id']])
        self.assertEqual(moving.settled([dict(waiting[0], id='')], a), [])      # never begun here, and it is done

    def test_what_waits_is_sealed(self):
        with tempfile.TemporaryDirectory() as home:
            waiting = moving.join([], [{'site': 'shop.example', 'login': 'me', 'host': 'www.shop.example'}])
            moving.keep(home, waiting, BRANCHES, 0)
            raw = moving.read(home)
            self.assertNotIn(b'shop', raw)
            self.assertEqual((moving.head(raw), moving.opened(raw, BRANCHES)), (0, waiting))
            for bad in (raw[:-9], raw.replace(b'"generation": 0', b'"generation": 1'), b'[]', b'{}'):
                with self.assertRaises(moving.MovingError):
                    moving.opened(bad, BRANCHES)
            with self.assertRaises(moving.MovingError):
                moving.opened(raw, [K.everyday_branch(T.SEED, 0, 1)])
            moving.keep(home, [], BRANCHES, 0)
            self.assertIsNone(moving.read(home))


@unittest.skipUnless(V.window and reader, 'PySide6-Essentials or build/libqrhost.so is missing (qr/build.sh)')
class Paper(unittest.TestCase):
    def setUp(self):
        self.app = V.window.make_app()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def path(self, name):
        return os.path.join(self.dir, name)

    def pages(self, packed, side=2200):
        """The pages as pictures, without a PDF reader: painted the same way onto images."""
        from PySide6.QtGui import QImage, QPainter
        out, per = [], paper.COLUMNS * paper.ROWS
        import base64
        texts = paper.qr.pieces(base64.b64encode(packed).decode(), paper.PIECE)
        for i in range(0, len(texts), per):
            image = QImage(int(side * 180 / 267) + 200, side + 200, QImage.Format.Format_RGB32)
            image.fill(0xffffffff)
            p = QPainter(image)
            p.translate(100, 100)
            paper._page(p, texts[i:i + per], side / 267, side * 180 / 267, 'foot')
            p.end()
            out.append(image)
        return out

    def test_there_and_back(self):
        packed = filled(3).carry(BRANCHES, 0)
        paper.draw(self.path('a.pdf'), packed)
        self.assertEqual(paper.read([self.path('a.pdf')]), packed)
        big = b'AKL1' + os.urandom(S.CARRIED_MAX - 4 - (S.CARRIED_MAX - 36) % 512)
        paper.draw(self.path('b.pdf'), big)
        self.assertEqual(paper.read([self.path('b.pdf')]), big)
        with self.assertRaisesRegex(paper.PaperError, 'too long'):
            paper.draw(self.path('c.pdf'), big + bytes(1024))

    def test_from_pictures(self):
        from PySide6.QtGui import QTransform
        packed = b'AKL1' + os.urandom(32 + 512 * 6)
        pages = self.pages(packed)
        self.assertEqual(len(pages), 2)
        names = []
        for i, image in enumerate(pages):
            names.append(self.path(f'{i}.png'))
            image.transformed(QTransform().rotate(3 + 90 * i)).save(names[-1])
        self.assertEqual(paper.read(names[::-1]), packed)
        with self.assertRaisesRegex(paper.PaperError, 'missing'):
            paper.read(names[:1])
        pages[0].copy(0, 0, 400, 200).save(self.path('blank.png'))
        with self.assertRaisesRegex(paper.PaperError, 'no code'):
            paper.read([self.path('blank.png')])

    def test_other_files(self):
        for name, raw, says in (('a.pdf', b'%PDF-1.4\nstream\nnothing\nendstream', 'not one from this app'), ('a.jpg', b'\xff\xd8\xff\0', 'can be read'),
                                ('a.txt', b'hello', 'can be read')):
            with open(self.path(name), 'wb') as f:
                f.write(raw)
            with self.assertRaisesRegex(paper.PaperError, says):
                paper.read([self.path(name)])

    def test_what_would_never_end(self):
        with open(self.path('a.jpg'), 'w') as f:
            f.write('<svg xmlns="http://www.w3.org/2000/svg" width="9" height="9"><rect width="9" height="9"/></svg>')
        with self.assertRaisesRegex(paper.PaperError, 'can be read'):
            paper.read([self.path('a.jpg')])
        if not hasattr(os, 'mkfifo'):       # on Windows a pipe is never in a folder
            return
        os.mkfifo(self.path('b.jpg'))
        with self.assertRaisesRegex(OSError, 'not a file'):
            paper.content(self.path('b.jpg'), 9)
        with self.assertRaises((paper.PaperError, OSError)):
            paper.read([self.path('b.jpg')])

    def test_a_pdf_made_to_take_long(self):
        with open(self.path('a.pdf'), 'wb') as f:
            f.write(b'%PDF-1.4\n' + b'stream\n' * (paper.FILE_MAX // 7 - 10))
        start = time.monotonic()
        with self.assertRaisesRegex(paper.PaperError, 'not one from this app'):
            paper.read([self.path('a.pdf')])
        self.assertLess(time.monotonic() - start, 30)

    def test_pieces_of_several_copies(self):
        p = paper.Pieces()
        a, b = (paper.qr.pieces(t, 4) for t in ('QUJDREVG', 'R0hJSktM'))
        for t in (a[0], b[1], 'AK1:3/2:00000000:QUJD', 'AK1:1/9999:00000000:QUJD', 'https://a.example', a[0]):
            p.take(t)
        self.assertEqual((p.whole(), p.missing()), (None, 1))
        p.take(b[0])
        self.assertEqual(p.whole(), b'GHIJKL')
        p = paper.Pieces()
        p.take(a[0])
        p.take(a[1][:-4] + 'AAAA')
        self.assertIsNone(p.whole())


@unittest.skipUnless(V.window, 'PySide6-Essentials is not installed')
class Page(T.Page):
    """The page's own tests are not run again here."""
    def export(self, text='url,username,password\nhttps://www.shop.example/login,me,old secret\nhttps://bank.example,,old secret\n,x,y\n'):
        path = os.path.join(self.home, 'export.csv')
        with open(path, 'w') as f:
            f.write(text)
        self.page.readExport(self.url(path))
        self.ready()
        return path

    def due(self):
        return [(e['site'], e['login'], e['due']) for e in self.page.sites]

    def test_a_backup(self):
        self.start()
        self.add('a.example')
        self.assertTrue(self.shown('text', 'One site is in no backup.'))
        self.click('Backup')
        V.wait(80)
        self.picture('passwords-backup')
        stick = os.path.join(self.home, 'stick')
        os.mkdir(stick)
        self.page.keepCopies(self.url(stick))
        self.ready()
        self.assertEqual((self.page.error, self.page.backup['missing'], len(os.listdir(stick))), ('', 0, 1))
        self.picture('passwords-backup-folder')
        self.click('Done')
        self.add('b.example')
        self.assertEqual(self.page.backup['missing'], 0)
        self.page.keepCopies(self.url(self.home))
        self.ready()
        self.assertIn('Pick another', self.page.error)
        (name,) = os.listdir(stick)
        os.unlink(os.path.join(self.home, S.NAME))
        self.page.look()
        self.ready()
        self.assertEqual(self.page.sites, [])
        self.page.openCopy([self.url(os.path.join(stick, name))])
        self.ready()
        self.assertEqual([e['site'] for e in self.page.sites], ['a.example', 'b.example'])
        self.page.saveCopy(self.url(os.path.join(stick, name, 'x.sealed')))         # in a file, as if that were a folder
        self.ready()
        self.assertIn('cannot be used', self.page.error)

    def test_a_copy_in_place_of_a_damaged_list(self):
        self.start()
        self.add('a.example')
        copy, path = os.path.join(self.home, 'copy.sealed'), os.path.join(self.home, S.NAME)
        self.page.saveCopy(self.url(copy))
        self.ready()
        os.truncate(path, 200)
        self.page.look()
        self.ready()
        self.picture('passwords-damaged')
        self.page.add('b.example', '', False)
        self.ready()
        self.assertEqual((bool(self.page.error), os.path.getsize(path)), (True, 200))       # nothing is written over it
        if hasattr(os, 'mkfifo'):           # on Windows a pipe is never in a folder, and there "pipe" is one more that is missing
            os.mkfifo(os.path.join(self.home, 'pipe'))
        for bad in 'pipe', S.NAME, 'nowhere':
            self.page.openCopy([self.url(os.path.join(self.home, bad))])
            self.ready()
            self.assertEqual((bool(self.page.error), os.path.getsize(path)), (True, 200), bad)
        self.page.openCopy([self.url(copy)])
        self.ready()
        self.assertEqual((self.page.error, [e['site'] for e in self.page.sites]), ('', ['a.example']))
        self.assertEqual(os.path.getsize(os.path.join(self.home, 'sites.damaged')), 200)
        V.wait(80)
        self.picture('passwords-aside')
        self.click('Delete that file')
        end = time.monotonic() + 20
        while self.page.aside and time.monotonic() < end:       # it takes no second click at once, and how long that is depends on the load
            V.wait(700)
            self.click('Delete it for good')
            V.wait(80)
        self.assertEqual((self.page.aside, os.path.exists(os.path.join(self.home, 'sites.damaged'))), (False, False))

    def test_paper_opens_on_another_computer(self):
        self.start()
        self.add('a.example', 'me')
        path = os.path.join(self.home, 'page.pdf')
        self.page.printCopy(self.url(path))
        self.ready()
        self.assertEqual((self.page.error, self.page.note, self.page.backup['missing']), ('', f'Print this file: {path}', 0))
        os.unlink(os.path.join(self.home, S.NAME))
        put_everyday(self.store, 0, everyday_record(0, 1, [K.everyday_branch(T.SEED, 0, 1)]))
        self.page.look()
        self.ready()
        self.page.openCopy([self.url(path)])        # made with an earlier key, which the device gives
        self.until(lambda: self.page.sites)
        self.ready()
        self.assertEqual([(e['site'], e['login']) for e in self.page.sites], [('a.example', 'me')])

    def test_moving(self):
        self.start()
        self.add('bank.example')
        self.click('Move from another app')
        V.wait(80)
        self.picture('passwords-move')
        self.click('Cancel')
        path = self.export('url,username,password\nhttps://www.shop.example/login,me,old secret\nhttps://bank.example,,old secret\n'
                           'https://z.example,z,old secret\n,x,y\n')
        self.assertEqual(self.page.note, '2 sites to move. 1 entry has no address of a site and stayed out.')
        self.assertEqual(self.due(), [('bank.example', '', ''), ('shop.example', 'me', 'move'), ('z.example', 'z', 'move')])
        self.picture('passwords-to-move')
        for name in os.listdir(self.home):
            if name != 'export.csv' and os.path.isfile(os.path.join(self.home, name)):
                with open(os.path.join(self.home, name), 'rb') as f:
                    raw = f.read()
                self.assertFalse(b'old secret' in raw or b'shop.example' in raw, name)
        self.click('Delete the file')
        self.ready()
        self.assertFalse(os.path.exists(path))
        self.assertEqual(self.page.export, '')

        self.click('Next one')
        V.wait(80)
        self.assertEqual(self.page.chosen, 'move shop.example me')
        self.click('Make its new password')
        self.ready()
        row = self.row(self.page.chosen)
        self.assertEqual((row['site'], row['due']), ('shop.example', 'moving'))
        self.picture('passwords-moving')
        with mock.patch('desktop.sites_page.QDesktopServices') as d:
            self.click('Open its change page')
            self.click('Open the site')
        self.assertEqual([c.args[0].toString() for c in d.openUrl.call_args_list],
                         ['https://www.shop.example/.well-known/change-password', 'https://www.shop.example/'])
        # an onion address is not handed to whatever browser this computer uses
        there = [dict(e, host='abc.onion') for e in self.page._list]
        with mock.patch('desktop.sites_page.QDesktopServices') as d, mock.patch.object(self.page, '_list', there):
            for change in True, False:
                self.page._error = ''
                self.page.openSite(row['id'], change)
                self.assertIn('Open it in Tor Browser yourself', self.page.error)
        d.openUrl.assert_not_called()
        self.page.copy(row['id'], 'now')
        self.ready()
        self.assertEqual(self.text_copied(), T.everyday('shop.example'))
        self.page.setStyle(row['id'], 'plain')
        self.ready()
        self.assertEqual((self.row(row['id'])['due'], self.row(row['id'])['style']), ('moving', 'plain'))
        self.click('Not now')
        self.ready()
        self.assertEqual(self.due()[1:], [('shop.example', 'me', 'move'), ('z.example', 'z', 'move')])
        self.page.move('move shop.example me')
        self.ready()
        self.click('The site has the new one')
        self.ready()
        self.assertEqual(self.due()[1:], [('shop.example', 'me', ''), ('z.example', 'z', 'move')])
        self.page.moved('move z.example z')      # left out
        self.ready()
        self.assertEqual(len(self.page.sites), 2)
        self.assertIsNone(moving.read(self.home))

    def test_a_key_replaced_while_sites_wait(self):
        self.start()
        self.export()
        self.page.move('move shop.example me')
        self.ready()
        T.replace.move(self.dev, self.home, self.store, 1)
        self.page.look()
        self.ready()
        self.assertEqual(moving.head(moving.read(self.home)), 1)
        self.assertEqual(self.due(), [('bank.example', '', 'move'), ('shop.example', 'me', 'moving')])

    def test_stopped_between_two_files(self):
        self.start()
        self.export()
        real = S.write

        def stop(path, raw):
            if path.endswith(S.NAME):
                raise OSError('full')
            real(path, raw)
        with mock.patch.object(S, 'write', stop):
            self.page.move('move shop.example me')
            self.ready()
        self.assertTrue(self.page.error)
        self.page.look()
        self.ready()
        self.assertEqual(self.due(), [('bank.example', '', 'move'), ('shop.example', 'me', 'move')])

    def test_changed_elsewhere(self):
        self.start()
        self.export()
        self.page.move('move shop.example me')
        self.ready()
        entry = self.page.chosen
        self.page.remove(entry)
        self.ready()
        self.assertEqual(self.due(), [('bank.example', '', 'move'), ('shop.example', 'me', 'move')])
        self.add('shop.example', 'me')
        self.assertEqual(self.due(), [('bank.example', '', 'move'), ('shop.example', 'me', '')])


for _name in dir(T.Page):
    if _name.startswith('test_') and _name not in vars(Page):
        setattr(Page, _name, None)

if __name__ == '__main__':
    unittest.main()
