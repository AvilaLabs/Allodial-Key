"""The inbox (docs/INBOX.md): sealing, mail coming in, and the holder's side, all on this machine.

  python3 -m unittest tests.test_inbox
  DEVICE=tcp:localhost:30121 python3 -m unittest tests.test_inbox      with the owner's actions on a device

Mail is sent by Python's own smtplib and by hand, over real sockets on 127.0.0.1.
"""

import contextlib
import http.client
import io
import json
import os
import re
import smtplib
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from email.message import EmailMessage
from unittest import mock

from authority import aead, browser
from authority import keys as K
from authority import protocol as P
from authority.holder import DeviceHolder, HolderError, SoftwareHolder
from authority.secp import N, xonly_pubkey
from authority import transport
from inbox import app, client, dkim, mail, rules, seal, watch
from inbox.server import Certificate, Inbox, http_server
from inbox.smtp import Session, SmtpServer
from inbox.store import KEEP_DELETED, Full, MailStore, clean_domain
from tests import FILE

DOMAIN = 'mail.example'
SEED = K.bip39_seed('abandon ' * 11 + 'about')
OTHER = K.bip39_seed('legal winner thank year wave sausage worth useful legal winner thank yellow')


def quiet(fn, *a, **kw):
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
        r = fn(*a, **kw)
    return r, out.getvalue()


class Cipher(unittest.TestCase):
    KEY = bytes(range(0x80, 0xa0))
    NONCE = bytes.fromhex('070000004041424344454647')
    AAD = bytes.fromhex('50515253c0c1c2c3c4c5c6c7')
    TEXT = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
            b"sunscreen would be it.")

    def test_rfc_8439_vector(self):         # section 2.8.2
        c = aead._py_encrypt(self.KEY, self.NONCE, self.AAD, self.TEXT)
        self.assertEqual(c[:16].hex(), 'd31a8d34648e60db7b86afbc53ef7ec2')
        self.assertEqual(c[-16:].hex(), '1ae10b594f09e26a7e902ecbd0600691')

    def test_both_implementations_agree(self):
        if not aead._ssl:
            self.skipTest('no OpenSSL library here')
        for n in (0, 1, 15, 16, 17, 63, 64, 65, 1000):
            data, aad, key = os.urandom(n), os.urandom(n % 40), os.urandom(32)
            c = aead.encrypt(key, self.NONCE, aad, data)
            self.assertEqual(c, aead._py_encrypt(key, self.NONCE, aad, data))
            self.assertEqual(aead.decrypt(key, self.NONCE, aad, c), data)
            self.assertEqual(aead._py_decrypt(key, self.NONCE, aad, c), data)

    def test_any_change_is_caught(self):
        for enc, dec in ((aead.encrypt, aead.decrypt), (aead._py_encrypt, aead._py_decrypt)):
            c = enc(self.KEY, self.NONCE, b'head', b'body')
            for i in range(len(c)):
                bad = bytearray(c)
                bad[i] ^= 1
                with self.assertRaises(aead.BadTag):
                    dec(self.KEY, self.NONCE, b'head', bytes(bad))
            for bad in ((self.KEY, self.NONCE, b'heab', c), (self.KEY, bytes(12), b'head', c),
                        (bytes(32), self.NONCE, b'head', c)):
                with self.assertRaises(aead.BadTag):
                    dec(*bad)
        with self.assertRaises(aead.BadTag):
            aead.decrypt(self.KEY, self.NONCE, b'', b'short')


class Seal(unittest.TestCase):
    def test_the_two_ways_to_the_mail_key_meet(self):
        odd = 0
        for i in range(1, 30):
            sk = (i * 0x1234567890abcdef1234567890abcdef).to_bytes(32, 'big')
            odd += seal.point_mul(seal.G, int.from_bytes(sk, 'big'))[1] & 1
            self.assertEqual(xonly_pubkey(seal.mail_seckey(sk)), seal.mail_pubkey(xonly_pubkey(sk)))
        self.assertTrue(0 < odd < 29)       # both parities were tried

    def test_fixed_vector(self):
        everyday = K.everyday_pubkey(SEED, 0, 0, DOMAIN)
        m = seal.mail_pubkey(everyday)
        self.assertEqual(m.hex(), VECTOR['mail_key'])
        self.assertEqual(seal.seal(m, 7, b'hello', b'\x11' * 32).hex(), VECTOR['sealed'])

    def test_only_the_key_opens_it_and_only_whole(self):
        sk, other = os.urandom(32), os.urandom(32)
        m, sealed = seal.mail_seckey(sk), seal.seal(seal.mail_pubkey(xonly_pubkey(sk)), 3, b'secret')
        self.assertEqual((seal.unseal(m, sealed), seal.generation_of(sealed)), (b'secret', 3))
        for bad_key in (seal.mail_seckey(other), sk):       # the everyday key itself does not open it either
            with self.assertRaises(seal.SealError):
                seal.unseal(bad_key, sealed)
        for i in (0, 5, 20, 45, len(sealed) - 1):           # the generation is covered too
            bad = bytearray(sealed)
            bad[i] ^= 1
            with self.assertRaises(seal.SealError):
                seal.unseal(m, bytes(bad))
        with self.assertRaises(seal.SealError):
            seal.unseal(m, sealed[:-1])
        with self.assertRaises(seal.SealError):
            seal.unseal(m, b'')

    def test_every_message_has_its_own_key(self):
        m = seal.mail_pubkey(xonly_pubkey(b'\x01' * 32))
        self.assertNotEqual(seal.seal(m, 0, b'same')[8:], seal.seal(m, 0, b'same')[8:])

    def test_bad_keys(self):
        for bad in (b'', b'\xff' * 32, bytes(31)):
            with self.assertRaises(seal.SealError):
                seal.mail_pubkey(bad)
        for bad in (bytes(32), N.to_bytes(32, 'big')):
            with self.assertRaises(seal.SealError):
                seal.mail_seckey(bad)


VECTOR = {
    'mail_key': '509b70b7763ee3914e0e2e073f4d599713c6dda101dde606debe353ed2c277b7',
    'sealed': '414b4d30000000074f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa'
              'e212a94c2e81b0a5bbe59eba9d7785fb6f0c685748'}


class Store(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.t = 1_800_000_000.0
        self.store = self.again()

    def again(self, quota=1000):
        return MailStore(self.tmp.name, quota, lambda: self.t)

    def test_states_survive_a_restart(self):
        a, b, c = self.store.add(b'a'), self.store.add(b'bb', 'github.com'), self.store.add(b'c')
        self.store.move(c, 'deleted')
        s = self.again()
        self.assertEqual(s.list(), self.store.list())
        self.assertEqual([s.state(i) for i in (a, b, c)], ['open', 'held', 'deleted'])
        self.assertEqual((s.sender(b), s.read(b), s.used()), ('github.com (not proven)', b'bb', 3))
        s.move(b, 'open')
        self.assertEqual((self.again().state(b), s.read(b)), ('open', b'bb'))

    def test_deleted_is_erased_after_a_week(self):
        a = self.store.add(b'a')
        self.t += 30 * 86400            # old mail deleted today still has its week
        self.store.move(a, 'deleted')
        self.t += KEEP_DELETED - 1
        self.store.purge()
        self.assertEqual(self.store.state(a), 'deleted')
        self.t += 2
        self.store.purge()
        self.assertIsNone(self.store.state(a))
        self.assertEqual(os.listdir(os.path.join(self.tmp.name, 'deleted')), [])

    def test_quota(self):
        s = self.again(10)
        s.add(bytes(6))
        with self.assertRaises(Full):
            s.add(bytes(5))
        s.add(bytes(4))

    def test_held_mail_leaves_room_for_the_rest(self):
        s = self.again(10)
        held = s.add(bytes(5), 'a.example')
        with self.assertRaises(Full):
            s.add(b'1', 'a.example')
        s.add(bytes(5))
        s.erase(held)
        self.assertEqual((s.state(held), s.used(), len(self.again(10).list())), (None, 5, 1))
        s.add(bytes(5), 'a.example')

    def test_half_written_is_not_mail(self):
        with open(os.path.join(self.tmp.name, 'tmp', '0' * 16), 'wb') as f:
            f.write(b'half')
        self.assertEqual(self.again().list(), [])
        self.assertEqual(os.listdir(os.path.join(self.tmp.name, 'tmp')), [])

    def test_sender_names_are_made_safe(self):
        for bad in ('../../etc', 'a/b', '', None, 'a..b', '.a', 'a b', 'x' * 61, 'é.com', 'a\n.com', '-a'):
            self.assertEqual(clean_domain(bad), 'unknown')
        self.assertEqual(clean_domain('GitHub.com.'), 'github.com')


class Rules(unittest.TestCase):
    def test_statements_are_never_the_protocols(self):
        for s in (rules.address_statement('keys', 'held', 1), rules.release_statement([('0' * 16, 'a.example')]),
                  rules.discard_statement([('0' * 16, 'a.example')]), rules.discard_all_statement(3, '0' * 16)):
            self.assertFalse(P.statement_start(s))

    def test_the_longest_release_fits(self):
        rules.release_statement([(f'{i:016x}', 'x' * 60 + ' (not proven)') for i in range(rules.RELEASE_MAX)])

    def test_bad_statements(self):
        for name, policy, seq in (('', 'open', 1), ('a b', 'open', 1), ('a+b', 'open', 1), ('A', 'open', 1),
                                  ('a', 'shut', 1), ('a', 'open', 0), ('a', 'open', True), (None, 'open', 1)):
            with self.assertRaises(P.ProtocolError):
                rules.address_statement(name, policy, seq)
        for msgs in ([], [('0' * 16, 'a')] * 2, [(f'{i:016x}', 'a') for i in range(5)]):
            with self.assertRaises(P.ProtocolError):
                rules.release_statement(msgs)


class Running(unittest.TestCase):
    """A server on this machine, and a holder."""

    tls = None

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = os.path.join(self.tmp.name, 'server')
        self.code = Inbox.init(self.dir, DOMAIN)
        self.start()
        self.holder = SoftwareHolder(SEED)
        self.conn = client.Connection(self.holder, DOMAIN, self.url)
        self.local = client.LocalMail(os.path.join(self.tmp.name, 'laptop'), self.holder, DOMAIN)

    def start(self):
        self.t = 0
        self.inbox = Inbox(self.dir, now=lambda: time.time() + self.t)
        self.smtp = SmtpServer(DOMAIN, self.inbox.accepts, self.inbox.deliver, tls=self.tls, size_max=1 << 20,
                               memory=4 << 20)
        self.http = http_server(self.inbox)
        self.url = f'http://127.0.0.1:{self.http.server_address[1]}'
        self.opened()
        for s in (self.smtp, self.http):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        self.addCleanup(self.smtp.close)

    def opened(self):
        """Before the first connection"""

    def claimed(self, **addresses):
        self.conn.claim(self.code)
        for name, policy in addresses.items():
            self.conn.set_address(name, policy)

    def send(self, to='me', text='hello', sender='bob@friend.example', subject='hi'):
        m = EmailMessage()
        m['From'], m['To'], m['Subject'] = sender, f'{to}@{DOMAIN}', subject
        m.set_content(text)
        with smtplib.SMTP('127.0.0.1', self.smtp.address[1], 'friend.example', timeout=10) as s:
            s.send_message(m)

    def on_disk(self) -> bytes:
        out = b''
        for d, _, files in os.walk(self.dir):
            for f in files:
                with open(os.path.join(d, f), 'rb') as h:
                    out += f.encode() + h.read()
        return out


class Holding(Running):
    def test_a_message_from_the_door_to_the_screen(self):
        self.claimed(me='open')
        self.send(text='the words')
        new, held = client.fetch(self.conn, self.local)
        self.assertEqual((len(new), held), (1, []))
        shown = mail.text(self.local.read(new[0]))
        for part in ('the words', 'From: bob@friend.example', f'Delivered-To: <me@{DOMAIN}>', 'Subject: hi'):
            self.assertIn(part, shown)
        self.assertIn(b'Received: from', self.local.read(new[0]))
        self.assertEqual(self.local.index()[new[0]]['subject'], 'hi')
        self.assertEqual(client.fetch(self.conn, self.local)[0], [])        # once

    def test_nothing_readable_is_kept(self):
        self.claimed(me='open', keys='held')
        for to in ('me', 'keys'):
            self.send(to, text='PLAINWORDS', subject='PLAINSUBJECT', sender='bob@friend.example')
        disk = self.on_disk()
        for secret in (b'PLAINWORDS', b'PLAINSUBJECT', b'bob', b'127.0.0.1'):
            self.assertNotIn(secret, disk)
        self.assertEqual(disk.count(b'friend.example'), 1)      # the held one's domain, for the device to show
        client.fetch(self.conn, self.local)
        self.local.index()
        for f in os.listdir(self.local.path):
            with open(os.path.join(self.local.path, f), 'rb') as h:
                self.assertNotIn(b'PLAIN', h.read())

    def test_the_claim(self):
        for code in ('', '0' * 32, None):
            with self.assertRaises(client.InboxError):
                self.conn.claim(code)
        self.assertEqual((self.inbox.accounts, self.holder.known), ({}, {}))
        with self.assertRaises(smtplib.SMTPRecipientsRefused) as e:     # nobody to seal to: come back later
            self.send('postmaster')
        self.assertEqual(next(iter(e.exception.recipients.values()))[0], 450)
        self.conn.claim(self.code)
        thief = client.Connection(SoftwareHolder(OTHER), DOMAIN, self.url)
        with self.assertRaisesRegex(client.InboxError, 'has its holder'):
            thief.claim(self.code)

    def test_addresses(self):
        self.claimed(me='open')
        self.send('me')
        self.send('Me+shop')
        self.send('postmaster')
        for to in ('you', 'keys', 'me.not'):
            with self.assertRaises(smtplib.SMTPRecipientsRefused):
                self.send(to)
        self.conn.set_address('me', 'off')
        with self.assertRaises(smtplib.SMTPRecipientsRefused):
            self.send('me')
        self.assertEqual(self.conn.call('list')['addresses'], {})

    def test_held_mail_waits_for_the_owner(self):
        self.claimed(keys='held')
        self.send('keys', 'reset here', 'noreply@github.com')
        new, held = client.fetch(self.conn, self.local)
        self.assertEqual((new, [m['from'] for m in held]), ([], ['github.com (not proven)']))
        with self.assertRaisesRegex(client.InboxError, 'the message is held'):
            self.conn.call('get', id=held[0]['id'])
        for name in ('delete', 'restore'):          # nor may it be moved out of the way, or around the wait
            with self.assertRaises(client.InboxError):
                self.conn.call(name, id=held[0]['id'])
        self.conn.release([held[0]['id']])
        new, held = client.fetch(self.conn, self.local)
        self.assertEqual((len(new), held), (1, []))
        self.assertIn('reset here', mail.text(self.local.read(new[0])))

    def test_held_mail_is_discarded_unread(self):
        self.claimed(keys='held', me='open')
        for i in range(4):
            self.send('keys', sender=f'a@s{i}.example')
        self.send('me')
        held = [m['id'] for m in self.conn.look()['messages'] if m['state'] == 'held']
        self.conn.discard(held[1:2])
        with self.assertRaisesRegex(client.InboxError, 'no such message'):
            self.conn.call('restore', id=held[1])       # nor may the everyday key bring it back, to read it
        with self.assertRaisesRegex(client.InboxError, 'not held'):
            self.conn.discard([held[1]])
        approve = self.conn.holder.approve
        with mock.patch.object(self.conn.holder, 'approve', side_effect=lambda *a: self.send('keys') or approve(*a)):
            self.conn.discard()                         # one more comes while the device asks: it is not among them
        left = self.conn.look()['messages']
        self.assertEqual([m['state'] for m in left], ['open', 'held'])
        self.assertNotIn(left[1]['id'], held)
        self.send('keys')
        self.conn.discard(last=left[1]['id'])           # nor is one that came since the page was drawn
        self.assertEqual(len([m for m in self.conn.look()['messages'] if m['state'] == 'held']), 1)
        with self.assertRaisesRegex(client.InboxError, 'nothing is held'):
            self.conn.discard(last=left[1]['id'])

    def test_a_new_server_turns_nothing_away(self):
        self.conn.claim(self.code)
        with self.assertRaises(smtplib.SMTPRecipientsRefused) as e:
            self.send('me')
        self.assertEqual(e.exception.recipients[f'me@{DOMAIN}'][0], 450)
        self.conn.set_address('keys', 'held')
        with self.assertRaises(smtplib.SMTPRecipientsRefused) as e:
            self.send('me')
        self.assertEqual(e.exception.recipients[f'me@{DOMAIN}'][0], 550)

    def test_a_damaged_message_does_not_stop_the_others(self):
        self.claimed(me='open')
        for i in range(3):
            self.send(text=f'number {i}')
        first = self.conn.look()['messages'][0]['id']
        with open(os.path.join(self.dir, 'mail', 'open', first + '.sealed'), 'r+b') as f:
            f.seek(60)
            f.write(b'xxxx')
        with self.assertRaises(seal.SealError):
            client.fetch(self.conn, self.local)
        self.assertEqual(len(self.local.ids()), 2)

    def test_a_file_that_was_damaged_here_is_fetched_again(self):
        self.claimed(me='open')
        for i in range(3):
            self.send(text=f'number {i}')
        client.fetch(self.conn, self.local)
        self.assertNotIn('(damaged)', [s['from'] for s in self.local.index().values()])
        first, second, _ = self.local.ids()
        for mid, data in ((first, b''), (second, b'xxxx' * 50)):
            with open(self.local._file(mid), 'wb') as f:
                f.write(data)
        os.unlink(os.path.join(self.local.path, 'index'))
        self.local.renew()
        self.assertEqual([s['from'] for s in self.local.index().values()], ['(damaged)', '(damaged)', 'bob@friend.example'])
        again = client.LocalMail(self.local.path, self.local.holder, self.local.domain)     # the app was started again
        again.index()
        self.assertEqual(client.fetch(self.conn, again)[0], [first, second])
        self.assertEqual([s['from'] for s in again.index().values()], ['bob@friend.example'] * 3)
        self.assertEqual(client.fetch(self.conn, again)[0], [])

    def test_a_message_that_ends_the_program_does_so_twice(self):
        self.claimed(me='open')
        for text in ('words 1', 'words 2', 'small'):
            self.send(text=text)
        client.fetch(self.conn, self.local)

        def summary(raw, whole=mail.summary):
            if b'words' in raw:
                raise MemoryError
            return whole(raw)
        with mock.patch.object(mail, 'summary', summary):
            for _ in range(4):          # each twice, as it may have been closed by its user
                with self.assertRaises(MemoryError):
                    self.local.index()
            for _ in range(2):
                self.assertEqual([s['from'] for s in self.local.index().values()], ['(damaged)', '(damaged)', 'bob@friend.example'])

    def test_mail_to_a_held_and_an_open_address_is_held(self):
        self.claimed(me='open', keys='held')
        with smtplib.SMTP('127.0.0.1', self.smtp.address[1], 'friend.example') as s:
            s.sendmail('a@github.com', [f'me@{DOMAIN}', f'keys@{DOMAIN}'], b'Subject: x\r\n\r\ny\r\n')
        self.assertEqual([m['state'] for m in self.conn.call('list')['messages']], ['held'])

    def test_deleting_can_be_undone(self):
        self.claimed(me='open')
        self.send()
        mid = client.fetch(self.conn, self.local, remove=True)[0][0]
        self.assertEqual(self.conn.call('list')['messages'][0]['state'], 'deleted')
        self.conn.call('restore', id=mid)
        self.assertEqual(self.conn.call('list')['messages'][0]['state'], 'open')

    def test_restart(self):
        self.claimed(me='open', keys='held')
        self.send()
        self.start()
        conn = client.Connection(self.holder, DOMAIN, self.url)
        r = conn.call('list')
        self.assertEqual((r['addresses'], len(r['messages']), r['sequence']), ({'me': 'open', 'keys': 'held'}, 1, 2))


class Attacks(Running):
    """What someone with the everyday key, a laptop's, may not do."""

    def setUp(self):
        super().setUp()
        self.claimed(me='open', keys='held')
        self.send('keys', sender='noreply@github.com')
        self.mid = self.conn.call('list')['messages'][0]['id']

    def everyday_only(self, statement: str) -> dict:
        """An 'owner' signature made with the only key the thief has, and the real owner's old hash signature"""
        from authority.message import message_hash
        from authority.secp import schnorr_sign
        sig = schnorr_sign(message_hash(DOMAIN, statement), self.holder.everyday_seckey(DOMAIN), os.urandom(32))
        old = next(iter(self.inbox.accounts.values()))['signup']['sigs'][0]['hash_sig']
        return {'account': self.holder.known[DOMAIN]['account'], 'sigs': [{'slot': 1, 'sig': sig.hex(), 'hash_sig': old}]}

    def refused(self, name, why, /, **body):
        with self.assertRaisesRegex(client.InboxError, why):
            self.conn.call(name, signed_in=False, **body)

    def test_owner_actions_need_the_owner(self):
        self.refused('discard', 'bad owner signature', ids=[self.mid],
                     **self.everyday_only(rules.discard_statement([(self.mid, 'github.com (not proven)')])))
        self.refused('discard', 'bad owner signature', last=self.mid, **self.everyday_only(rules.discard_all_statement(1, self.mid)))
        for bad in ({}, {'ids': []}, {'ids': [1]}, {'ids': [self.mid] * 2}, {'last': 7}, {'last': '0' * 16}):
            self.refused('discard', '', **bad, **self.everyday_only('x'))
        self.refused('release', 'bad owner signature', ids=[self.mid],
                     **self.everyday_only(rules.release_statement([(self.mid, 'github.com (not proven)')])))
        self.refused('address', 'bad owner signature', name='keys', policy='open', sequence=3,
                     **self.everyday_only(rules.address_statement('keys', 'open', 3)))

    def test_a_signature_is_for_what_the_device_showed(self):
        def signed(s):
            return self.holder.approve(self.conn.info(), DOMAIN, s)
        self.send('keys', sender='noreply@bank.example')
        other = [m['id'] for m in self.conn.call('list')['messages'] if m['id'] != self.mid][0]
        # another message, another sender's name, both
        self.refused('release', 'bad owner', ids=[other], **signed(rules.release_statement([(self.mid, 'github.com (not proven)')])))
        self.refused('release', 'bad owner', ids=[self.mid], **signed(rules.release_statement([(self.mid, 'bank.example')])))
        self.refused('release', 'bad owner', ids=[self.mid, other],
                     **signed(rules.release_statement([(self.mid, 'github.com (not proven)')])))
        self.refused('address', 'bad owner', name='me', policy='open', sequence=3,
                     **signed(rules.address_statement('keys', 'open', 3)))
        self.assertEqual({m['state'] for m in self.conn.call('list')['messages']}, {'held'})

    def test_an_old_approval_cannot_be_used_again(self):
        ok = self.holder.approve(self.conn.info(), DOMAIN, rules.address_statement('keys', 'open', 3))
        self.conn.call('address', signed_in=False, name='keys', policy='open', sequence=3, **ok)
        self.conn.set_address('keys', 'held')
        self.refused('address', 'sequence must be above', name='keys', policy='open', sequence=3, **ok)
        self.refused('address', 'sequence must be above', name='keys', policy='open', sequence=5000, **ok)

    def test_the_owner_never_signs_the_protocols_statements_as_text(self):
        with self.assertRaises(HolderError):
            self.holder.approve(self.conn.info(), DOMAIN, 'swap slot 1')

    def test_a_replaced_key_is_out_at_once(self):
        self.send('me', 'before')
        client.fetch(self.conn, self.local)
        stolen_session, stolen_key = self.conn.session, self.holder.everyday_seckey(DOMAIN)
        self.conn.replace(1)
        thief = client.Connection(self.holder, DOMAIN, self.url)
        thief.session = stolen_session
        with self.assertRaisesRegex(client.InboxError, 'sign in first'):
            thief.call('list')
        self.send('me', 'after')
        sealed = max((m['id'], self.conn.call('get', id=m['id'])) for m in self.conn.call('list')['messages']
                     if m['state'] == 'open')[1]
        self.assertEqual(seal.generation_of(sealed), 1)
        with self.assertRaises(seal.SealError):
            seal.unseal(seal.mail_seckey(stolen_key), sealed)
        # and what was fetched before is sealed again, to the new key only
        self.local.renew()
        client.fetch(self.conn, self.local)
        for mid in self.local.ids():
            with open(self.local._file(mid), 'rb') as f:
                self.assertEqual(seal.generation_of(f.read()), 1)
        self.assertEqual([s['subject'] for s in self.local.index().values()], ['hi', 'hi'])

    def test_sessions(self):
        for name in ('list', 'get', 'delete', 'restore', 'copy'):
            for session in (None, '', 'ab' * 32, 7):
                self.refused(name, 'sign in first', session=session, id=self.mid)
        self.conn.call('list')
        self.t = 901
        with self.assertRaisesRegex(client.InboxError, 'sign in first'):
            self.conn.call('list')

    def test_a_wrong_name_is_not_signed_for(self):
        with self.assertRaises(HolderError):
            client.Connection(self.holder, 'mail.other', self.url).sign_in()

    def test_odd_requests(self):
        ids = ['../../accounts', '', None, 7, ['x'], '0' * 16, self.mid + '/..']
        self.conn.sign_in()
        for i in ids:
            self.refused('get', 'no such message', session=self.conn.session, id=i)
        self.refused('release', 'no messages named', account=self.holder.known[DOMAIN]['account'], ids='x')
        self.refused('nothing', 'unknown request')
        import http.client
        port = self.http.server_address[1]
        for body, headers in ((b'[]', {}), (b'{', {}), (b'[' * 5000, {}), (b'', {'Content-Length': '-1'}),
                              (b'', {'Content-Length': '99999999'})):
            c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            c.request('POST', '/inbox/v0/list', body, headers)
            self.assertEqual(c.getresponse().status, 400)
            c.close()


class Answers(unittest.TestCase):
    def test_an_error_that_does_not_end(self):
        with socket.create_server(('127.0.0.1', 0)) as s:
            sent = []

            def serve():
                c, _ = s.accept()
                with c, contextlib.suppress(OSError):
                    c.recv(65536)
                    c.sendall(b'HTTP/1.0 400 no\r\nContent-Type: application/json\r\n\r\n')
                    for _ in range(100):
                        c.sendall(b' ' * (1 << 20))
                        sent.append(1)
            t = threading.Thread(target=serve)
            t.start()
            with self.assertRaisesRegex(client.InboxError, '400'):
                client.Connection(None, DOMAIN, 'http://127.0.0.1:%d' % s.getsockname()[1]).call('list', signed_in=False)
            t.join(10)
        self.assertLess(len(sent), 30)          # what the system itself holds for a connection


class Callers:
    """The door's socket, which says that a connection comes from where a test wants it to.  Linux and Windows would let one call
    from any address of 127.0.0.0/8, but macOS has only the first."""

    def __init__(self, sock):
        self.sock, self.names = sock, {}

    def accept(self):
        conn, addr = self.sock.accept()
        return conn, (self.names.get(addr[1], addr[0]), addr[1])

    def __getattr__(self, name):
        return getattr(self.sock, name)


class Door(Running):
    """The SMTP side by hand."""

    def setUp(self):
        super().setUp()
        self.claimed(me='open')

    def opened(self):
        self.smtp.sock = Callers(self.smtp.sock)

    def dial(self, source='127.0.0.1'):
        s = socket.socket()
        self.addCleanup(s.close)
        s.settimeout(10)
        s.bind(('127.0.0.1', 0))
        self.smtp.sock.names[s.getsockname()[1]] = source
        s.connect(('127.0.0.1', self.smtp.address[1]))
        f = s.makefile('rb')
        self.addCleanup(f.close)
        self.assertTrue(f.readline().startswith(b'220 '))
        return s, f

    def say(self, conn, text):
        s, f = conn
        s.sendall(text if isinstance(text, bytes) else text.encode() + b'\r\n')
        while True:
            reply = f.readline()
            if reply[3:4] != b'-':
                return int(reply[:3] or 0)

    def started(self, source='127.0.0.1'):
        c = self.dial(source)
        for line in ('EHLO x', 'MAIL FROM:<a@b.example>', f'RCPT TO:<me@{DOMAIN}>'):
            self.assertEqual(self.say(c, line), 250)
        self.assertEqual(self.say(c, 'DATA'), 354)
        return c

    def in_two(self, c):
        c[0].sendall(b'words\r\n' * 100)
        time.sleep(0.3)
        return self.say(c, b'.\r\n')

    def until(self, true):
        end = time.monotonic() + 20
        while not true():
            self.assertLess(time.monotonic(), end)
            time.sleep(0.01)

    def bodies(self):
        client.fetch(self.conn, self.local)
        return [self.local.read(i).split(b'\r\n\r\n', 1)[1] for i in self.local.ids()]

    def test_dots(self):
        c = self.started()
        self.assertEqual(self.say(c, b'Subject: d\r\n\r\n..one\r\n...two\r\nend.\r\n.\r\n'), 250)
        self.assertEqual(self.bodies(), [b'.one\r\n..two\r\nend.\r\n'])

    def test_a_second_message_cannot_be_smuggled(self):
        """Only CR LF . CR LF ends a message.  A sender's server that lets odd line ends through must not make one
        message look like two, the second with a sender of the attacker's choosing."""
        for odd in (b'\n.\n', b'\n.\r\n', b'\r\n.\n', b'\r.\r', b'\r\n\x00.\r\n', b'\r\n.\r'):
            with self.subTest(odd=odd):
                before = len(self.bodies())
                c = self.started()
                inner = (b'Subject: d\r\n\r\nfirst' + odd + b'MAIL FROM:<boss@bank.example>\r\n'
                         b'RCPT TO:<me@mail.example>\r\nDATA\r\nSubject: fake\r\n\r\nsecond\r\n.\r\n')
                self.assertEqual(self.say(c, inner), 250)
                self.assertEqual(self.say(c, 'NOOP'), 250)
                self.assertEqual(len(self.bodies()), before + 1)

    def test_a_dot_split_between_packets(self):
        c = self.started()
        for part in (b'Subject: d\r\n\r\nx\r', b'\n', b'.', b'\r'):
            c[0].sendall(part)
            time.sleep(0.05)
        self.assertEqual(self.say(c, b'\n'), 250)
        self.assertEqual(self.bodies(), [b'x\r\n'])

    def test_pipelined_and_empty(self):
        c = self.dial()
        c[0].sendall(f'EHLO x\r\nMAIL FROM:<>\r\nRCPT TO:<me@{DOMAIN}>\r\nDATA\r\n'.encode())
        c[0].sendall(b'.\r\nQUIT\r\n')
        lines = c[1].read().split(b'\r\n')
        self.assertEqual([x[:3] for x in lines[-6:]], [b'250', b'250', b'354', b'250', b'221', b''])

    def test_it_relays_nothing(self):
        c = self.dial()
        self.say(c, 'EHLO x')
        self.say(c, 'MAIL FROM:<a@b.example>')
        for to in ('<x@gmail.com>', '<me%gmail.com@other.example>', '<@mail.example:me@gmail.com>', '<me>', '<>'):
            self.assertEqual(self.say(c, f'RCPT TO:{to}'), 550, to)
        self.assertEqual(self.say(c, 'DATA'), 503)
        self.assertEqual(self.say(c, 'AUTH PLAIN AAAA'), 500)

    def test_order_and_nonsense(self):
        c = self.dial()
        for line, code in (('MAIL FROM:<a@b>', 503), ('EHLO', 501), ('EHLO x', 250), ('RCPT TO:<me@mail.example>', 503),
                           ('MAIL', 501), ('MAIL FROM:a@b', 501), ('MAIL FROM:<a@b> SIZE=99999999', 552),
                           ('MAIL FROM:<a@b> FOO=1', 555), ('MAIL FROM:<a@b> SIZE=10 BODY=8BITMIME', 250),
                           ('MAIL FROM:<a@b>', 503), ('RSET', 250), ('RESET', 500), ('', 500), ('__CLASS__', 500),
                           ('VRFY me', 252), ('STARTTLS', 503)):
            self.assertEqual(self.say(c, line), code, line)
        self.assertEqual(self.say(c, b'\xff\xfe\x00\r\n'), 500)
        self.assertEqual(self.say(c, 'QUIT'), 221)
        c = self.dial()
        for _ in range(20):
            self.say(c, 'WHAT')
        c[0].sendall(b'WHAT\r\n')
        self.assertIn(b'421', c[1].read())      # enough
        c = self.dial()
        c[0].sendall(b'x' * 10000)
        self.assertIn(b'500', c[1].read())

    def test_too_big(self):
        c = self.started()
        self.assertEqual(self.say(c, b'x' * (1 << 20) + b'\r\n.\r\n'), 552)
        self.assertEqual(self.say(c, 'NOOP'), 250)       # the connection goes on, in step
        self.assertEqual((self.bodies(), self.smtp.budget.left), ([], 4 << 20))

    def test_memory_is_shared_and_given_back(self):
        busy = [self.started(f'127.0.0.{2 + i // 2}') for i in range(4)]
        for c in busy:
            c[0].sendall(b'x' * 100)
        time.sleep(0.3)
        self.assertEqual(self.say(self.started(), b'at once\r\n.\r\n'), 250)
        for source in ('127.0.0.1', '127.0.0.2'):
            self.assertEqual(self.in_two(self.started(source)), 452)
        for c in busy[:2]:
            c[0].close()
            c[1].close()
        for c in busy[2:]:
            self.assertEqual(self.say(c, b'\r\n.\r\n'), 250)
        time.sleep(0.3)
        self.assertEqual((self.smtp.budget.left, self.smtp.budget.used), (4 << 20, {}))

    def test_one_network_cannot_have_all_the_memory(self):
        busy = [self.started('127.0.0.2') for _ in range(3)]
        for c in busy:
            c[0].sendall(b'x' * 100)
        time.sleep(0.3)
        self.assertEqual(self.smtp.budget.left, 2 << 20)
        self.assertEqual(self.in_two(self.started()), 250)

    def test_the_slowest_makes_room(self):
        """One of them, however long that one takes to give its memory back."""
        def late(session, real=Session._give):
            if session.ended:
                time.sleep(0.5)
            real(session)
        with mock.patch('inbox.smtp.QUIET', 0.5), mock.patch.object(Session, '_give', late):
            busy = [self.started(f'127.0.0.{2 + i // 2}') for i in range(4)]
            for c in busy:
                c[0].sendall(b'x' * 100)
            time.sleep(1)
            self.assertEqual(self.in_two(self.started()), 250)
            time.sleep(0.3)         # it gives back its own after the answer
            self.assertEqual(sum(not s.ended for s in self.smtp.sessions if s.taken), 3)

    def test_having_been_fast_keeps_no_memory(self):
        busy = [self.started(f'127.0.0.{2 + i // 2}') for i in range(4)]
        def came(size):
            for _ in range(200):
                if all(s.came >= size for s in self.smtp.sessions if s.taken):
                    return time.sleep(0.05)
                time.sleep(0.05)
            self.fail('it did not come')

        def ago(seconds):
            with self.smtp.lock:
                going = [s for s in self.smtp.sessions if not s.ended]
                for s in going:
                    s.began, s.useful = s.began - 100, s.useful - seconds
            return going
        for c in busy:
            c[0].sendall(b'x' * 900000)
        came(900000)
        ago(6)                                  # much of it, a while ago
        self.assertEqual(self.in_two(self.started()), 250)
        busy.append(self.started('127.0.0.2'))
        self.until(lambda: all(s.began for s in list(self.smtp.sessions)))      # it is told to go on just before its time begins
        going = ago(4)                          # or a little now and then
        before, all_came = time.monotonic(), sum(s.came for s in going) + 20000 * (len(going) - 1)      # one of them is done
        for c in busy:
            with contextlib.suppress(OSError):  # one was given up
                c[0].sendall(b'x' * 20000)
        self.until(lambda: sum(s.came for s in going) == all_came and all(s.useful >= before for s in going if s.taken))
        self.assertLess(max(s.speed() for s in going if s.taken), 20000)

    def test_naming_somebody_again_and_again_keeps_no_line(self):
        lines = [self.dial(f'127.0.0.{2 + i // 10}') for i in range(self.smtp.connections - 1)] + [self.dial('127.0.0.77')]
        for c in lines:
            self.assertEqual([self.say(c, x) for x in ('EHLO x', 'MAIL FROM:<>', f'RCPT TO:<me@{DOMAIN}>')], [250] * 3)
        self.dial('127.0.0.78')
        time.sleep(0.2)
        self.assertEqual(self.say(lines[-1], 'NOOP'), 250)          # the one that is alone in its network stays
        with contextlib.suppress(ConnectionError):                  # and the first of the others had to go
            self.assertEqual(lines[0][1].read(), b'')
        with self.smtp.lock:
            before = {s: s.useful for s in self.smtp.sessions}
        for x in ('MAIL FROM:<>', f'RCPT TO:<me@{DOMAIN}>'):
            self.assertEqual(self.say(lines[1], x), 250 if 'RCPT' in x else 503)
        self.assertEqual({s: s.useful for s in before}, before)
        with self.smtp.lock:
            self.smtp.sessions = {s for s in self.smtp.sessions if s.network in ('127.0.0.77', '127.0.0.78')}
            self.assertFalse(self.smtp._make_room())

    def test_what_is_refused_costs_memory_no_more_and_counts(self):
        c = self.started()
        c[0].sendall(b'x' * (1 << 20) + b'y' * 70000)
        time.sleep(0.3)
        self.assertEqual(self.smtp.budget.left, 4 << 20)
        c[0].sendall(b'\r\n.\r\n')
        self.assertEqual(int(c[1].readline()[:3]), 552)
        until = time.monotonic() + 5
        while not self.smtp.allowance.used and time.monotonic() < until:       # counted after the answer
            time.sleep(0.02)
        size, count = next(iter(self.smtp.allowance.used.values()))
        self.assertTrue(size > 1 << 20 and count == 1)
        self.smtp.allowance.waste('127.0.0.1', 1 << 30)
        for line, code in (('MAIL FROM:<a@b.example>', 250), (f'RCPT TO:<me@{DOMAIN}>', 250), ('DATA', 452), ('NOOP', 250)):
            self.assertEqual(self.say(c, line), code)

    def test_the_senders_key_is_asked_for_before_its_turn(self):
        # big messages are finished one at a time; one whose sender's name server is slow keeps nobody waiting
        go, seen = threading.Event(), []

        def prepare(head):
            seen.append(head[:20])
            if b'slow' in head[:20]:
                go.wait(10)
            return {}
        self.smtp.prepare = prepare
        big = b'\r\n' + b'x' * 300000 + b'\r\n.\r\n'
        slow = self.started('127.0.0.2')
        slow[0].sendall(b'Subject: slow\r\n' + big)
        time.sleep(0.3)
        self.assertEqual(self.say(self.started(), b'Subject: fast\r\n' + big), 250)
        go.set()
        self.assertEqual(int(slow[1].readline()[:3]), 250)
        self.assertEqual(seen, [b'Subject: slow\r\n\r\nxxx', b'Subject: fast\r\n\r\nxxx'])

    def test_one_that_only_waits_to_be_kept_is_not_given_up(self):
        go = threading.Event()
        self.smtp.prepare = lambda head: go.wait(10) and None
        c = self.started()
        c[0].sendall(b'Subject: x\r\n\r\ny\r\n.\r\n')
        time.sleep(0.3)
        with mock.patch('inbox.smtp.QUIET', -1), self.smtp.lock:
            self.assertFalse(self.smtp._make_room())
        go.set()
        self.assertEqual(int(c[1].readline()[:3]), 250)

    def test_kept_or_not_acknowledged(self):
        def broken(*a):
            raise OSError('disk')
        self.inbox.store.add, add = broken, self.inbox.store.add
        c = self.started()
        self.assertEqual(self.say(c, b'x\r\n.\r\n'), 451)
        self.inbox.store.add = add
        self.assertEqual(self.bodies(), [])

    def test_one_caller_cannot_take_every_line(self):
        lines = [self.dial() for _ in range(self.smtp.per_peer)]
        with socket.create_connection(('127.0.0.1', self.smtp.address[1]), 5) as s:
            self.assertTrue(s.recv(100).startswith(b'421'))
        self.say(lines[0], 'QUIT')
        time.sleep(0.2)
        self.dial()


class Encrypted(Running):
    """STARTTLS, with a certificate made here."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.cert, key = os.path.join(d.name, 'c.pem'), os.path.join(d.name, 'k.pem')
        try:
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out',
                            self.cert, '-days', '2', '-subj', f'/CN={DOMAIN}', '-addext', f'subjectAltName=DNS:{DOMAIN}'],
                           check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError) as e:
            self.skipTest(f'no openssl: {e}')
        self.tls = Certificate(self.cert, key)
        super().setUp()
        self.claimed(me='open')

    def test_mail_over_tls(self):
        with smtplib.SMTP('127.0.0.1', self.smtp.address[1], 'friend.example') as s:
            s._host = DOMAIN
            s.starttls(context=ssl.create_default_context(cafile=self.cert))
            s.ehlo()
            self.assertFalse(s.has_extn('starttls'))
            s.sendmail('a@b.example', [f'me@{DOMAIN}'], b'Subject: x\r\n\r\ny\r\n')
        mid = client.fetch(self.conn, self.local)[0][0]
        self.assertIn(b'with ESMTPS;', self.local.read(mid))

    def test_a_slow_start_of_tls(self):
        """The door looks again and again meanwhile, as it does on Windows."""
        with mock.patch('authority.waits.WAKE', 0.02), socket.create_connection(('127.0.0.1', self.smtp.address[1]), 10) as s:
            s.recv(100)
            s.sendall(b'STARTTLS\r\n')
            self.assertTrue(s.recv(100).startswith(b'220'))
            time.sleep(0.2)
            context, come, go = ssl.create_default_context(cafile=self.cert), ssl.MemoryBIO(), ssl.MemoryBIO()
            tls = context.wrap_bio(come, go, server_hostname=DOMAIN)

            def until_done(do):
                while True:
                    try:
                        return do()
                    except ssl.SSLWantReadError:
                        out = go.read()
                        for i in range(0, len(out), 200):       # in pieces, slowly
                            s.sendall(out[i:i + 200])
                            time.sleep(0.05)
                        come.write(s.recv(65536))
            until_done(tls.do_handshake)
            tls.write(b'EHLO x\r\n')
            self.assertTrue(until_done(lambda: tls.read(1000)).startswith(b'250'))

    def test_nothing_sent_before_tls_counts(self):
        with socket.create_connection(('127.0.0.1', self.smtp.address[1]), 5) as s:
            s.recv(100)
            s.sendall(b'EHLO x\r\n')
            s.recv(1000)
            s.sendall(b'STARTTLS\r\nMAIL FROM:<evil@b.example>\r\n')
            time.sleep(0.2)
            self.assertTrue(s.recv(1000).startswith(b'503'))


    def test_one_that_is_slow_to_start_tls_can_be_ended(self):
        with socket.create_connection(('127.0.0.1', self.smtp.address[1]), 5) as s:
            s.recv(100)
            for say in (b'EHLO x\r\n', b'STARTTLS\r\n'):
                s.sendall(say)
                s.recv(1000)
            time.sleep(0.2)
            with self.smtp.lock:
                (session,) = self.smtp.sessions
                self.smtp._end(session)
            self.assertEqual(s.recv(100), b'')
            until = time.monotonic() + 5
            while self.smtp.peers and time.monotonic() < until:     # Windows needs a moment
                time.sleep(0.02)
            self.assertEqual((self.smtp.sessions, self.smtp.peers), (set(), {}))


class Showing(unittest.TestCase):
    def test_parts_after_any_end_of_a_line(self):
        for end in (b'\n', b'\r\n', b'\r'):
            raw = b'Content-Type: multipart/mixed; boundary=x\r\n\r\n' + (b'--x' + end + b'a' + end) * 30000
            t = time.monotonic()
            self.assertFalse(mail.parse(raw).is_multipart(), end)
            self.assertLess(time.monotonic() - t, 5)

    def test_nothing_steers_the_terminal(self):
        raw = ('From: =?utf-8?b?' + __import__('base64').b64encode('\x1b[31mBank\u202e'.encode()).decode() + '?= <a@b.example>\r\n'
               'Subject: a\tb\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\x1b]0;title\x07 hi\u200b\u202e \x9b31m\r\n')
        shown = mail.text(raw.encode())
        for bad in ('\x1b', '\x07', '\u202e', '\u200b', '\x9b'):
            self.assertNotIn(bad, shown)
            self.assertNotIn(bad, ''.join(mail.summary(raw.encode()).values()))

    def test_a_page_as_words_with_its_real_links(self):
        raw = (b'Content-Type: text/html; charset=utf-8\r\n\r\n<html><head><title>t</title><style>x{}</style></head>'
               b'<body><script>evil()</script><p>Reset &amp; go: <a href="https://evil.example/x">https://bank.example</a>'
               b'<img src="https://track.example/p.gif"></p></body></html>')
        shown = mail.text(raw)
        self.assertIn('Reset & go: https://bank.example <https://evil.example/x>', shown)
        for gone in ('evil()', 'x{}', 'track.example'):
            self.assertNotIn(gone, shown)

    def test_broken_messages_are_still_shown(self):
        for raw in (b'', b'\x00\xff', b'no headers at all', b'Subject: =?bad?q?x\r\nDate: never\r\n\r\nx',
                    b'Content-Type: text/plain; charset=nonsense\r\n\r\nwords', b'From: <<<@@@\r\nTo: "\r\n\r\n',
                    b'Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\n', b'Content-Type: ;;;\r\n\r\nx'):
            with self.subTest(raw=raw):
                self.assertIsInstance(mail.text(raw), str)
                self.assertIsInstance(json.dumps(mail.summary(raw)), str)

    def test_more_parts_and_headers_than_can_be_taken_apart(self):
        for raw in (b'Content-Type: multipart/mixed; boundary=b\r\n\r\n' + b'--b\n\n' * 100000, b'a:\n' * 300000):
            t = time.monotonic()
            self.assertEqual(len(list(mail.parse(raw).walk())), 1)
            self.assertLess(time.monotonic() - t, 5)
        long = EmailMessage()
        long.set_content('x')
        long.add_attachment(b'x', maintype='text', subtype='plain', filename='\u00e9' * 120 + '.txt')
        with tempfile.TemporaryDirectory() as d:
            files = client.save_files(long.as_bytes(), 'id', d)
            self.assertTrue(files[1].endswith('\u00e9.txt') and len(os.path.basename(files[1]).encode()) <= client.NAME_MAX)

    def test_words_beside_a_page_are_all_shown(self):
        """As a mailing list does it that puts its own words under a mail that is only a page"""
        def part(kind, text, *more):
            return b'\r\n'.join([b'--b', b'Content-Type: ' + kind, *more, b'', text, b''])
        def mixed(kind, *parts):
            return b'Content-Type: multipart/' + kind + b'; boundary=b\r\n\r\n' + b''.join(parts) + b'--b--\r\n'
        page, foot = part(b'text/html', b'<p>Your code is 7</p>'), part(b'text/plain', b'the <list>')
        raw = mixed(b'mixed', page, foot)
        self.assertEqual(mail.body(raw), 'Your code is 7\n\nthe <list>')
        self.assertEqual(re.sub(r'\s', '', mail.page(raw)), '<p>Yourcodeis7</p><hr><pre>the&lt;list&gt;</pre>')
        raw = mixed(b'alternative', foot, page)
        self.assertEqual((mail.body(raw), mail.page(raw).strip()), ('the <list>', '<p>Your code is 7</p>'))
        for a, b in ((foot, foot), (page, foot), (page, page)):     # these are no two ways to say the same, whatever it is called
            raw = mixed(b'alternative', a, b)
            self.assertEqual((mail.body(raw), mail.page(raw)), (mail.body(raw.replace(b'alternative', b'mixed')), mail.page(raw.replace(b'alternative', b'mixed'))))
        raw = mixed(b'alternative', part(b'text/plain', b' '), page)
        self.assertEqual((mail.body(raw), mail.attachments(raw)), ('Your code is 7', []))
        raw = mixed(b'mixed', foot, part(b'text/calendar', b'BEGIN:VCALENDAR'))
        self.assertEqual([(n, t) for n, t, _ in mail.attachments(raw)], [('attachment-1', 'text/calendar')])
        self.assertEqual((mail.page(raw), mail.body(b'Content-Type: text/calendar\r\n\r\nx')), ('', ''))

    def test_long_runs_take_no_time(self):
        t = time.process_time()
        for text in (b' ' * 400000 + b'x', b'\t ' * 200000 + b'x', b'boundary=' * 50000, b'boundary="' * 50000, b'boundary= ' * 50000,
                     b'content-type:' * 50000, b'content-type:\r\n ' * 19000):
            for head in (b'text/plain', b'multipart/mixed; boundary=b'):
                raw = b'Content-Type: ' + head + b'\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n' + text
                mail.summary(raw), mail.body(raw)
                dkim._laid_out(*dkim._split(raw), [])
        self.assertLess(time.process_time() - t, 20)

    def test_a_message_in_the_message_is_a_file(self):
        inner = (b'From: "J" <c@evil.example>\r\nX: ' + b'x' * 300 + b'\r\nContent-Type: multipart/mixed; boundary="q"\r\n\r\n--q\r\n'
                 b'Content-Type: text/plain; charset=utf-8\r\n\r\nFrom here \xc3\xa9: sign in at evil.example\r\n--q--\r\n')
        raw = (b'Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nA customer sent this.\r\n--b\r\n'
               b'Content-Type: message/rfc822\r\n\r\n' + inner + b'\r\n--b--\r\n')
        self.assertEqual((mail.body(raw), mail.attachments(raw)),
                         ('A customer sent this.', [('attachment-1.eml', 'message/rfc822', inner)]))
        self.assertIn('[attachment: attachment-1.eml', mail.text(raw))
        for n in (5, 900):
            deep = b'Content-Type: message/rfc822\r\n\r\n' * n + b'Subject: x\r\n\r\nhi\r\n'
            self.assertIn('[attachment: ', mail.text(deep))

    def test_a_page_whose_head_has_no_end(self):
        self.assertIn('Hello', mail.text(b'Content-Type: text/html\r\n\r\n<html><head><title>t</title><style>x{}</style><body><p>Hello</html>'))

    def test_attachments_stay_in_their_folder(self):
        m = EmailMessage()
        m.set_content('see files')
        for name in ('../../escape.sh', '/etc/passwd', '..', 'a.txt', 'a.txt', '.profile'):
            m.add_attachment(b'data', maintype='application', subtype='octet-stream', filename=name)
        with tempfile.TemporaryDirectory() as d:
            inside = os.path.join(d, 'in')
            paths = client.save_files(m.as_bytes(), '0' * 16, inside)
            self.assertEqual(len(set(paths)), 7)
            self.assertTrue(all(os.path.dirname(os.path.realpath(p)) == os.path.realpath(inside) for p in paths))
            self.assertEqual(os.listdir(d), ['in'])
            self.assertFalse([p for p in os.listdir(inside) if p.startswith('.')])

    @unittest.skipUnless(sys.platform == 'win32', "Windows' own names")
    def test_attachments_with_names_windows_cannot_write(self):
        m = EmailMessage()
        m.set_content('see files')
        for name in ('a:b.txt', 'NUL', 'com1.txt', 'what?.', 'x|y'):
            m.add_attachment(b'data', maintype='application', subtype='octet-stream', filename=name)
        with tempfile.TemporaryDirectory() as d:
            paths = client.save_files(m.as_bytes(), '0' * 16, d)
            self.assertEqual(sorted(os.path.basename(p) for p in paths[1:]), sorted(os.listdir(d))[1:])
            for p in paths[1:]:
                with open(p, 'rb') as f:
                    self.assertEqual(f.read(), b'data')


class Socks(threading.Thread):
    """A SOCKS5 proxy that sends every name to one local port and remembers what it was asked."""

    def __init__(self, port: int, login: bool):
        super().__init__(daemon=True)
        self.to, self.login, self.asked, self.users = port, login, [], []
        self.sock = socket.create_server(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]
        self.start()

    def run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        f = c.makefile('rb')
        head = f.read(2)
        if not head:
            return      # only to see whether somebody answers
        methods = f.read(head[1])
        c.sendall(b'\x05\x02' if self.login and 2 in methods else b'\x05\x00')
        if self.login and 2 in methods:
            f.read(1)
            self.users.append(f.read(f.read(1)[0]))
            f.read(f.read(1)[0])
            c.sendall(b'\x01\x00')
        self.kind = f.read(4)[3]
        name = f.read(f.read(1)[0])
        self.asked.append((name.decode(), struct.unpack('>H', f.read(2))[0]))
        up = socket.create_connection(('127.0.0.1', self.to))
        c.sendall(b'\x05\x00\x00\x01' + bytes(6))

        def pump(a, b):
            try:
                while data := a.recv(65536):
                    b.sendall(data)
                b.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        threading.Thread(target=pump, args=(up, c), daemon=True).start()
        pump(c, up)


class ThroughAProxy(Running):
    def test_an_onion_address_and_no_lookup_here(self):
        for login in (True, False):
            with self.subTest(login=login):
                proxy = Socks(self.http.server_address[1], login)
                self.addCleanup(proxy.sock.close)
                conn = client.Connection(self.holder, DOMAIN, 'http://abc.onion', f'socks5://127.0.0.1:{proxy.port}')
                real, socket.getaddrinfo = socket.getaddrinfo, self.no_lookup
                try:
                    conn.claim(self.code) if login else None
                    self.assertTrue(conn.call('list')['ok'])
                finally:
                    socket.getaddrinfo = real
                self.assertEqual(set(proxy.asked), {('abc.onion', 80)})
                self.assertEqual(proxy.kind, 3)         # by name, for the proxy to look up
                self.assertEqual(set(proxy.users), {b'abc.onion'} if login else set())

    def no_lookup(self, host, *a, **kw):
        self.assertEqual(host, '127.0.0.1', 'a name was looked up on this machine')
        return REAL_LOOKUP(host, *a, **kw)

    def test_a_dead_proxy_is_not_gone_around(self):
        with socket.create_server(('127.0.0.1', 0)) as s:
            port = s.getsockname()[1]
        conn = client.Connection(self.holder, DOMAIN, self.url, f'socks5://127.0.0.1:{port}')
        with self.assertRaises(OSError):
            conn.info()

    def test_where_plain_http_is_allowed(self):
        tor = ('127.0.0.1', 9050)
        for url, proxy in (('https://mail.example', None), ('http://127.0.0.1:1', None), ('http://localhost:1', None),
                           ('http://abc.onion', tor), ('https://mail.example', tor)):
            transport.check_url(url, proxy)
        for url, proxy in (('http://mail.example', None), ('http://mail.example', tor), ('http://abc.onion', None),
                           ('ftp://mail.example', None), ('http://127.0.0.1.evil.example', None), ('mail.example', None)):
            with self.assertRaises(ValueError):
                transport.check_url(url, proxy)


REAL_LOOKUP = socket.getaddrinfo


def dns(name, records, flags=0x8180) -> bytes:
    """A DNS answer: [(type, data)]; names in data may use a pointer to the question at 12."""
    q = b''.join(bytes([len(x)]) + x.encode() for x in name.split('.')) + b'\0'
    return struct.pack('>6H', 0, flags, 1, len(records), 0, 0) + q + b'\0\x01\0\x01' + b''.join(
        b'\xc0\x0c' + struct.pack('>2HIH', t, 1, 60, len(d)) + d for t, d in records)


class DomainWatch(unittest.TestCase):
    def test_answers(self):
        self.assertEqual(watch.answers(dns('a.example', [(15, b'\0\x0a\x02mx\xc0\x0c'), (15, b'\0\x05\x02m2\xc0\x0c')]),
                                       watch.MX), ['10 mx.a.example', '5 m2.a.example'])
        self.assertEqual(watch.answers(dns('a.example', [(1, b'\x01\x02\x03\x04'), (5, b'\xc0\x0c')]), watch.A), ['1.2.3.4'])
        self.assertEqual(watch.answers(dns('a.example', [], 0x8183), watch.A), [])      # no such name

    def test_bad_answers(self):
        good = dns('a.example', [(15, b'\0\x0a\x02mx\xc0\x0c')])
        loop = dns('a.example', [(2, b'\xc0\x27')])          # a name that points at itself
        self.assertEqual(loop[-2:], b'\xc0\x27')
        for bad in (b'', good[:20], good[:-1], dns('a.example', [], 0x8182), dns('a.example', [], 0x0100), loop):
            with self.assertRaises(watch.DnsError):
                watch.answers(bad, watch.NS if bad == loop else watch.MX)

    def test_a_change_seen_by_one_resolver_is_told(self):
        kept = {'a.example MX': ['10 mx.a.example'], 'a.example NS': ['ns.a.example']}
        real, watch.look = watch.look, lambda opener, r, d: (
            kept if r == 'one' else kept | {'a.example MX': ['10 thief.example']} if r == 'two' else self.down())
        try:
            changes, failures = watch.check(None, 'a.example', kept, ('one', 'two', 'three'))
            with self.assertRaises(watch.DnsError):
                watch.first_look(None, 'a.example', ('one', 'two'))
        finally:
            watch.look = real
        self.assertEqual(len(changes), 1)
        self.assertIn('was 10 mx.a.example, now 10 thief.example', changes[0])
        self.assertEqual(len(failures), 1)

    def down(self):
        raise OSError('down')


class CommandLine(Running):
    def cli(self, *args, ok=True):
        home = os.path.join(self.tmp.name, 'home')
        r, out = quiet(client.main, ['--home', home, '--store', 'files', '--software-seed', 'abandon ' * 11 + 'about', *args])
        self.assertEqual(r, 0 if ok else 1, out)
        return out

    def test_a_day_with_it(self):
        self.assertIn('no inbox here', self.cli('status', ok=False))
        self.assertIn('wrong claim code', self.cli('claim', DOMAIN, 'nope', '--url', self.url, ok=False))
        self.assertIn('is yours', self.cli('claim', DOMAIN, self.code, '--url', self.url))
        self.cli('address', 'me', 'open')
        self.cli('address', 'keys', 'held')
        self.send('me', 'ordinary words', subject='lunch')
        self.send('keys', 'the reset link', 'noreply@github.com', 'reset')
        out = self.cli('fetch')
        self.assertIn('lunch', out)
        self.assertIn('held, from github.com', out)
        self.assertIn('1 new, 1 held', out)
        held = self.conn_list('held')[0]
        self.assertIn('reset', self.cli('release', held))
        self.assertIn('the reset link', self.cli('show', held))
        folder = os.path.join(self.tmp.name, 'out')
        self.cli('save', held, folder)
        self.assertEqual(os.listdir(folder), [f'{held}.eml'])
        self.assertIn('0 held', self.cli('status'))
        self.cli('replace', '1')
        self.assertIn('the reset link', self.cli('show', held))         # old mail, new key
        self.assertIn('lunch', self.cli('list'))
        self.send('me', 'later', subject='dinner')
        self.assertIn('dinner', self.cli('fetch', '--remove'))
        self.assertIn('0 open', self.cli('status'))
        self.cli('restore', held)
        self.cli('delete', held)
        self.assertNotIn('reset', self.cli('list'))
        home = os.path.join(self.tmp.name, 'home')
        for d, _, files in os.walk(home):
            for f in files:
                with open(os.path.join(d, f), 'rb') as h:
                    self.assertNotIn(b'lunch', h.read())

    def conn_list(self, state):
        return [m['id'] for m in self.inbox.store.list() if m['state'] == state]

    def test_a_new_computer_reads_what_came_under_the_old_key(self):
        """The laptop is stolen: a new one, from the device alone, moves the key and still opens the mail that
        came before."""
        self.cli('claim', DOMAIN, self.code, '--url', self.url)
        self.cli('address', 'me', 'open')
        self.send('me', 'from before')
        new = SoftwareHolder(SEED)
        info = self.conn.info()
        new.adopt(info, DOMAIN, self.inbox.find({'curve': K.owner_pubkey(SEED, 0, DOMAIN).hex()})['accounts'])
        conn = client.Connection(new, DOMAIN, self.url)
        conn.replace(1)
        local = client.LocalMail(os.path.join(self.tmp.name, 'new'), new, DOMAIN)
        mid = client.fetch(conn, local)[0][0]
        self.assertIn('from before', mail.text(local.read(mid)))
        with open(local._file(mid), 'rb') as f:
            self.assertEqual(seal.generation_of(f.read()), 1)
        with self.assertRaises(client.InboxError):      # the thief
            self.conn.holder.known = {DOMAIN: dict(new.known[DOMAIN], generation=0)}
            self.conn.sign_in()


class InTheBrowser(Running):
    """inbox.app: what the page can ask for, and who else can't."""

    def setUp(self):
        super().setUp()
        home = os.path.join(self.tmp.name, 'home')
        self.args = ['--home', home, '--store', 'files', '--software-seed', 'abandon ' * 11 + 'about']
        for args in (['claim', DOMAIN, self.code, '--url', self.url], ['address', 'me', 'open'], ['address', 'keys', 'held']):
            self.assertEqual(quiet(client.main, self.args + args)[0], 0)
        a = app.parser().parse_args(self.args)
        self.app = app.App(lambda: client.Account(a, client.cli.Home(home), None), True)
        self.web, self.link = app.make_server(self.app)
        threading.Thread(target=self.web.serve_forever, daemon=True).start()
        self.addCleanup(self.web.server_close)
        self.addCleanup(self.web.shutdown)
        self.port = self.web.server_address[1]
        self.key = self.link.partition('/#key=')[2]

    def ask(self, method, path, body=None, key=None, **headers):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=30)
        self.addCleanup(c.close)
        h = {'Host': f'127.0.0.1:{self.port}', 'X-Key': self.key if key is None else key}
        h.update({k.replace('_', '-'): v for k, v in headers.items()})
        c.request(method, path, body, h)
        r = c.getresponse()
        return r.status, r.headers, r.read()

    def get(self, path, **kw):
        return self.ask('GET', path, **kw)

    def post(self, request, /, ok=True, **body):
        status, _, data = self.ask('POST', '/api/' + request, json.dumps(body), Content_Type='application/json',
                                   Origin=f'http://127.0.0.1:{self.port}')
        self.assertEqual(status, 200 if ok else 400, data)
        return json.loads(data)

    def test_a_day_with_it(self):
        self.send('me', 'the words', subject='lunch')
        self.send('keys', 'the reset link', 'noreply@github.com', 'reset')
        s = self.post('fetch')
        self.assertEqual([(m['subject'], m['unread'], m['trash']) for m in s['messages']], [('lunch', True, False)])
        self.assertEqual([m['from'] for m in s['held']], ['github.com (not proven)'])
        mid, held = s['messages'][0]['id'], s['held'][0]['id']
        self.assertIn('the words', self.post('open', id=mid)['text'])
        self.assertFalse(self.post('state')['messages'][0]['unread'])
        self.post('open', ok=False, id=held)
        s = self.post('release', ids=[held])
        self.assertEqual((s['held'], s['messages'][0]['id']), ([], held))
        self.assertIn('the reset link', self.post('open', id=held)['text'])
        self.assertEqual(self.post('address', name='bank', policy='held')['addresses']['bank'], 'held')
        self.post('address', ok=False, name='Bad Name', policy='held')
        self.post('address', ok=False, name='nobody', policy='off')

    def test_the_page_can_show_what_the_device_shows(self):
        """While the owner is being asked the page keeps working, and has the very text being signed."""
        self.send('keys', 'the reset link', 'noreply@github.com', 'reset')
        held = self.post('fetch')['held'][0]['id']
        asked, answer, make = threading.Event(), threading.Event(), self.app.make_account

        def slow():
            account = make()
            approve = account.holder.approve

            def wait(*a):
                self.signed = a[2]
                asked.set()
                answer.wait(20)
                return approve(*a)
            account.holder.approve = wait
            return account
        self.app.make_account = slow
        t = threading.Thread(target=self.post, args=('release',), kwargs={'ids': [held]})
        t.start()
        self.assertTrue(asked.wait(20))
        self.assertEqual(self.post('state')['showing'], f'inbox release {held} from github.com (not proven)')
        self.assertEqual(self.post('state')['showing'], self.signed)
        self.assertIn('busy', self.post('address', ok=False, name='bank', policy='held')['error'])
        answer.set()
        t.join(20)
        s = self.post('state')
        self.assertEqual((s['showing'], s['held']), (None, []))

    def test_delete_and_put_back(self):
        self.send('me', subject='lunch')
        mid = self.post('fetch')['messages'][0]['id']
        self.assertTrue(self.post('delete', id=mid)['messages'][0]['trash'])
        self.assertTrue(self.post('fetch')['messages'][0]['trash'])
        self.assertFalse(self.post('restore', id=mid)['messages'][0]['trash'])
        self.post('delete', id=mid)
        self.t = KEEP_DELETED + 60
        self.inbox.store.purge()
        self.assertEqual(self.post('fetch')['messages'], [])

    def test_mail_deleted_behind_the_owners_back_is_shown(self):
        self.send('me', 'the reset link', subject='password reset')
        mid = self.post('fetch')['messages'][0]['id']
        self.assertEqual(self.post('state')['gone'], [])
        self.assertEqual(quiet(client.main, self.args + ['delete', mid])[0], 0)
        s = self.post('fetch')
        self.assertEqual((s['messages'], [m['id'] for m in s['gone']]), ([], [mid]))
        self.assertIn(f'deleted, {s["gone"][0]["size"]} bytes: restore {mid}', quiet(client.main, self.args + ['list'])[1])
        s = self.post('restore', id=mid)
        self.assertEqual(([m['subject'] for m in s['messages']], s['gone']), (['password reset'], []))
        self.post('restore', ok=False, id='0' * 16)

    def test_all_held_mail_is_discarded(self):
        self.send('keys')
        self.send('keys')
        held = self.post('fetch')['held']
        self.assertEqual(len(held), 2)
        self.post('discard', ok=False)
        last = max(m['id'] for m in held)
        self.assertEqual(self.post('discard', last=last)['held'], [])
        self.post('discard', ok=False, last=last)
        self.send('keys')
        self.assertEqual(quiet(client.main, self.args + ['discard', 'all']), (0, 'discarded\n'))

    def test_the_server_away(self):
        self.send('me', subject='lunch')
        self.post('fetch')
        self.http.shutdown()
        self.http.server_close()
        s = self.post('fetch')
        self.assertTrue(s['error'])
        self.assertEqual(len(s['messages']), 1)
        self.assertIn('hello', self.post('open', id=s['messages'][0]['id'])['text'])

    def test_nobody_else_gets_in(self):
        good = {'Content_Type': 'application/json', 'Origin': f'http://127.0.0.1:{self.port}'}
        self.assertEqual(self.ask('POST', '/api/state', '{}', **good)[0], 200)
        for key in ('', '0' * 64, self.key[:-1], self.key + '0'):
            for name in ('state', 'open', 'ticket'):
                self.assertEqual(self.ask('POST', '/api/' + name, '{}', key=key, **good)[0], 403)
        self.assertEqual(self.ask('POST', '/api/state', '{}', key='', Cookie=self.key, **good)[0], 403)
        for path in app.FILES:          # what is the same for everyone, and says nothing
            self.assertIsNone(self.get(path)[1]['Set-Cookie'])
        for change in ({'Origin': 'https://evil.example'}, {'Origin': 'null'}, {'Content_Type': 'text/plain'},
                       {'Host': f'evil.example:{self.port}'}, {'Host': f'localhost:{self.port}'}):
            self.assertEqual(self.ask('POST', '/api/state', '{}', **{**good, **change})[0], 403, change)
        self.assertEqual(self.ask('POST', '/api/state', '{}', Content_Type='application/json')[0], 403)
        self.assertEqual(self.get('/', Host='evil.example')[0], 403)
        for name in ('make_account', '__init__', 'background', '_look', 'account', ''):
            self.assertEqual(self.ask('POST', '/api/' + name, '{}', **good)[0], 404, name)
        for body in ('[]', '7', 'x', '', '[' * 60000):
            self.assertEqual(self.ask('POST', '/api/state', body, **good)[0], 404, body[:5])
        for body in ('{}', '{"id": 5}', '{"id": "../../x"}', '{"id": null}', '{"id": ["a"]}'):
            for name in ('open', 'delete', 'restore'):
                self.assertEqual(self.ask('POST', '/api/' + name, body, **good)[0], 400, (name, body))
        for path in ('/../app.py', '/ui/app.js', '/%2e%2e/app.py', '/page?id=../x', '/page', '/page?', '/attachment?id=1&n=x', '/page?' + '0' * 32):
            self.assertEqual(self.get(path)[0], 404, path)

    def test_a_message_with_its_layout(self):
        """Its own HTML comes with orders to the browser to run nothing and fetch nothing."""
        m = EmailMessage()
        m['From'], m['To'], m['Subject'] = 'bob@friend.example', f'me@{DOMAIN}', 'news'
        m.set_content('<LINK rel=preconnect href="//t.example"><meta http-equiv=refresh content="0;url=//t.example">'
                      '<iframe src="//t.example"></iframe><FencedFrame><object data="//t.example"><embed src="//t.example"><portal>'
                      '<b>bold</b><script>1</script>', subtype='html')
        m.add_attachment(b'<script>1</script>', maintype='text', subtype='html', filename='a"\u00e9/../b.html')
        with smtplib.SMTP('127.0.0.1', self.smtp.address[1], 'friend.example', timeout=10) as s:
            s.send_message(m)
        mid = self.post('fetch')['messages'][0]['id']
        self.assertTrue(self.post('open', id=mid)['page'])
        page = self.post('ticket', kind='page', id=mid)['path']
        self.assertEqual(self.get(page.replace('page', 'attachment'))[0], 404)
        self.assertEqual(self.get(page)[0], 404)                    # used up by that
        page = self.post('ticket', kind='page', id=mid)['path']
        status, h, data = self.get(page, key='')
        self.assertEqual(self.get(page)[0], 404)                    # once
        self.assertEqual(status, 200)
        self.assertIn(b'<b>bold</b>', data)
        self.assertNotRegex(data.lower(), rb'<(link|meta|i?frame|object|embed|portal|fencedframe)')
        policy = [p.strip() for p in h['Content-Security-Policy'].split(';')]
        for p in ('sandbox', "default-src 'none'", 'img-src data:', "form-action 'none'", "base-uri 'none'"):
            self.assertIn(p, policy)
        self.assertEqual(h['X-DNS-Prefetch-Control'], 'off')
        status, h, data = self.get(self.post('ticket', kind='attachment', id=mid, n=0)['path'], key='')
        self.assertEqual((status, h['Content-Type'], data), (200, 'application/octet-stream', b'<script>1</script>'))
        self.assertTrue(h['Content-Disposition'].startswith('attachment;'))
        self.assertNotIn('/', h['Content-Disposition'])
        self.assertEqual(self.get(self.post('ticket', kind='attachment', id=mid, n=1)['path'])[0], 404)
        for bad in ({'kind': 'x'}, {'kind': 'page', 'id': '../x'}, {'kind': 'attachment', 'n': -1}, {'kind': 'attachment', 'n': 'a'}):
            self.post('ticket', ok=False, **{'id': mid, **bad})
        self.assertNotIn('unsafe', self.get('/')[1]['Content-Security-Policy'])
        self.app.private = True             # reached through a proxy: no page of a stranger's in the ordinary browser
        self.assertFalse(self.post('open', id=mid)['page'])
        self.post('ticket', ok=False, kind='page', id=mid)
        for path, (name, kind) in app.FILES.items():
            self.assertEqual((self.get(path)[0], self.get(path)[1]['Content-Type']), (200, kind), name)

    def test_the_link_is_not_in_the_browsers_arguments(self):
        seen = []
        old, browser.webbrowser.open = browser.webbrowser.open, seen.append
        try:
            browser.open_browser(self.link, self.tmp.name, 'open.html')
        finally:
            browser.webbrowser.open = old
        self.assertNotIn(self.link, seen[0])
        self.assertNotIn('key', seen[0].removeprefix('file://' + self.tmp.name))
        path = urllib.request.url2pathname(seen[0].removeprefix('file:'))
        self.assertEqual(os.stat(path).st_mode & 0o777, FILE)
        with open(path) as f:
            self.assertIn(self.link, f.read())


class Apart(unittest.TestCase):
    def test_the_key_never_needs_the_inbox(self):
        folder = os.path.join(os.path.dirname(__file__), '..', 'authority')
        for name in os.listdir(folder):
            if name.endswith('.py'):
                with open(os.path.join(folder, name), encoding='utf-8') as f:
                    for text in f:
                        self.assertNotRegex(text, r'^\s*(from|import)\s+(\.+)?inbox', name)


@unittest.skipUnless(os.environ.get('DEVICE'), 'no DEVICE')
class OnADevice(Running):
    """The same, the owner's actions made by the firmware."""

    def test_claim_addresses_release_replace(self):
        from tests.test_device import MNEMONIC, connect
        dev = connect()
        self.addCleanup(dev.close)
        dev.debug_set_mnemonic(MNEMONIC)
        self.holder = DeviceHolder(dev, 0, dev.get_everyday_branches(0))
        self.conn = client.Connection(self.holder, DOMAIN, self.url)
        self.local = client.LocalMail(os.path.join(self.tmp.name, 'laptop'), self.holder, DOMAIN)
        self.claimed(me='open', keys='held')
        for i in range(rules.RELEASE_MAX):
            self.send('keys', f'reset {i}', f'noreply@{"x" * 48}{i}.example')
        self.conn.release([m['id'] for m in client.fetch(self.conn, self.local)[1]])
        self.assertEqual(len(client.fetch(self.conn, self.local)[0]), rules.RELEASE_MAX)
        self.conn.replace(1)
        self.send('me', 'after')
        self.local.renew()
        client.fetch(self.conn, self.local)
        self.assertEqual(len(self.local.index()), rules.RELEASE_MAX + 1)


if __name__ == '__main__':
    unittest.main()
