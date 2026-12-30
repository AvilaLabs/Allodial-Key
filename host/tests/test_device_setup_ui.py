"""Setting up, restoring and changing the seeds of a key set, on the device's own screens.

Needs an emulator built without the unattended mode and told its screen size:
  libjade/make_libjade.sh Debug --camera --no-ci --display v1
  libjade/../build_linux/libjade/libjade_daemon --tcp 30122 &
  UI_DEVICE=localhost:30122 python3 -m unittest tests.test_device_setup_ui
(--display v1 is the T-Display's 240x135 screen; UI_SIZE=320x170 for the other.)  Every test starts from a
wiped device and drives the wheel and the button.  The words of each seed are fixed by the emulator in place of
the screens that show or take them (it cannot read words off its display or type): seed i is the entropy
17*i + 1, 17*i + 2 ... and a replacement for slot i is seed 15 + i.  A passphrase it cannot type either: the
passphrase of the seed in slot i is "pass<i>", wherever it is asked for.  SCREENSHOTS=dir saves a picture of each
screen.
Run against another device nothing is touched: the tests skip unless UI_DEVICE is set."""
import os
import tempfile
import time
import unittest

from authority import cbor
from authority import keys as K
from authority.holder_store import HolderFile
from tests.ui_driver import Screens, nvs_build, nvs_parse

CTX = 'shop.example'


def words(index: int, count: int = 12) -> str:
    return ' '.join(K._entropy_to_words(bytes((index * 17 + i + 1) & 0xff for i in range(count * 4 // 3))))


def owner_key(index: int, passphrase: str = '') -> bytes:
    return K.owner_pubkey(K.bip39_seed(words(index), passphrase), 0, CTX)


class SetupUi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        target = os.environ.get('UI_DEVICE')
        if not target:
            raise unittest.SkipTest('UI_DEVICE (host:port of an emulator built with --no-ci) is not set')
        host, _, port = target.rpartition(':')
        size = os.environ.get('UI_SIZE', '240x135').split('x')
        try:
            cls.ui = Screens(host or 'localhost', int(port), int(size[0]), int(size[1]), os.environ.get('SCREENSHOTS'))
            cls.ui.call('get_version_info', timeout=10)
        except (OSError, TimeoutError) as e:
            raise unittest.SkipTest(f'no device: {e}')
        rid = cls.ui.send('debug_clean_reset')
        time.sleep(1.5)
        try:
            cls.ui.wait(rid, timeout=0.5)
            raise unittest.SkipTest('the emulator is built in unattended mode: build it with --no-ci')
        except TimeoutError:
            pass
        cls.ui.press()
        cls.ui.wait(rid)

    @classmethod
    def tearDownClass(cls):
        cls.ui.close()

    def setUp(self):
        self.ui.reset()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.holder = HolderFile(os.path.join(self.tmp.name, 'holder', 'holder-secrets.json'))
        self.pin = None
        self.wait_pause = 0.2
        self.back_on_options = False    # the dashboard keeps its last selection, the Options entry

    def tearDown(self):
        # leave nothing pending: a wiped device again
        try:
            self.ui.call('logout', timeout=3)
        except (TimeoutError, RuntimeError):
            pass

    def test_rolling_a_die(self):
        """Advanced Setup asks about dice, and the seed comes after the fiftieth roll.  An emulator started with
        LIBJADE_NO_NOISE=1, a chip with a dead noise source, must make no seed, whatever was rolled: the pictures tell
        (dice-after says "No seed was made")."""
        self.wait_pause = 0.4
        self.begin()
        self.step()
        self.step('right')
        self.step()
        self.step()
        self.step()
        self.step(name='dice-1-question')
        self.step(name='dice-2-without')
        without = self.ui.pixels()
        self.step('left')
        self.step(name='dice-3-words')
        self.step()
        self.step('right')
        self.step(name='dice-4-roll')
        for i in range(49):
            self.step('right', times=i % 6)
            self.step()
        self.step('left', name='dice-5-back')
        self.step(name='dice-6-one-back')
        self.step(name='dice-7-last')
        self.assertTrue(self.ui.pixels() != without, 'the seed came too early')
        self.step()
        time.sleep(1)
        self.ui.shot('dice-8-after')
        self.assertTrue(self.ui.pixels() == without, 'no seed after the last roll')
        # back to the start, or the next test finds a device that asks for these words
        for i in range(4):
            self.step('left')
            self.step(name=f'dice-9-out-{i}')

    # -- helpers -----------------------------------------------------------

    def step(self, event='click', times=1, name=None):
        self.ui.press(event, times)
        time.sleep(self.wait_pause)
        if name:
            self.ui.shot(name)

    def begin(self):
        """auth_user on the wiped device, to the screen that asks how many seeds."""
        self.auth = self.ui.send('auth_user', {'network': 'mainnet', 'epoch': int(time.time())})
        time.sleep(2)
        self.ui.shot('01-welcome')
        self.step(name='02-how-many-seeds')

    def choose_two_of_three(self, restore=False):
        """2 of 3, then New seeds (or Restore seeds)."""
        self.step('right')
        self.ui.shot('03-two-of-three-selected')
        self.step(name='04-new-or-restore')
        if restore:
            self.step('right', name='04-restore-selected')
        self.step()

    def set_pin(self):
        self.ui.shot('pin-1-enter')
        self.pin = self.ui.pin()
        time.sleep(1)
        self.ui.shot('pin-2-confirm')
        self.ui.pin(self.pin)
        res = self.ui.wait(self.auth, timeout=60)
        self.assertTrue(self.ui.dev._holder_exchange(res, self.holder, 60, True))
        time.sleep(1)

    def unlock(self):
        self.back_on_options = False
        self.ui.dev.prove(self.holder)
        rid = self.ui.send('auth_user', {'network': 'mainnet', 'epoch': int(time.time())})
        time.sleep(2)
        self.ui.pin(self.pin)
        res = self.ui.wait(rid, timeout=60)
        self.assertTrue(self.ui.dev._holder_exchange(res, self.holder, 60, False))

    def logout_and_unlock(self):
        self.ui.call('logout')
        self.unlock()

    def keyset(self):
        r = self.ui.call('authority_get_keyset', timeout=10)
        return r['slots'], r['threshold'], r['device_only'], r['old']

    def slot_key(self, slot, old=False):
        rid = self.ui.send('authority_get_pubkey', dict({'wallet': 0, 'context': CTX, 'slot': slot},
                                                        **({'old': True} if old else {})))
        return self.ui.accept(rid)['pubkey']

    def passphrase(self, how='none'):
        """The "Passphrase, seed i" screen: None, Ask at unlock or Keep on device"""
        self.step('right', {'none': 0, 'ask': 1, 'keep': 2}[how], name=f'passphrase-{how}')
        self.step()

    def paper(self, back=False, wrong=0):
        """"Check Paper", after the words of a new seed: not now, or typed back (here 12 fixed words, or 24 of another seed)"""
        self.ui.shot('paper-question')
        for n in range(wrong + 1 if back else 0):
            self.step('right')                               # Yes
            self.step(name='paper-how-many-words')
            if n < wrong:
                self.step('right')
            self.step(name='paper-wrong' if n < wrong else 'paper-right')
            self.step()
        if not back:
            self.step()                                      # No

    def check_paper(self, slot=None, wrong=False, passphrase=None):
        """Options, Device, Check paper.  `slot` counts the seeds that have words, None if there is one; `passphrase` answers
        the question whether there is one."""
        if not self.back_on_options:
            self.step('right', 2)
        self.step()
        self.step('right')
        self.step(name='device-menu')
        self.step('right', 4, name='device-check-paper')     # back arrow, Settings, Factory Reset, Info, Check paper
        self.step(name='check-which')
        if slot is not None:
            self.step('right', slot - 1)
            self.step()
        self.step('right' if wrong else 'left', 1 if wrong else 0)
        self.step(name='check-answer')
        if passphrase is not None:
            self.step('right', 1 if passphrase else 0)
            self.step(name='check-answer-passphrase')
        self.step(name='check-done')
        self.step('right')                                   # the back arrow follows the last entry
        self.step()
        self.leave_options(after_action=True)

    def origins(self):
        r = self.ui.call('authority_get_keyset', timeout=10)
        return list(r['origins']), list(r['old_origins'])

    def one_seed_wallet(self):
        """A wallet of one seed, which is seed 0, with a PIN (the plain flow shows random words: the debug setter
        gives the same wallet)"""
        rid = self.ui.send('debug_set_mnemonic', {'mnemonic': words(0), 'temporary_wallet': False})
        time.sleep(1.5)
        self.step(name='debug-wallet-warning')
        self.ui.wait(rid, timeout=10)
        self.auth = self.ui.send('auth_user', {'network': 'mainnet', 'epoch': int(time.time())})
        time.sleep(2)
        self.set_pin()

    def to_options(self):
        """From the dashboard (Session, Air gap, Options) to the Options menu, on "Replace seed"."""
        if not self.back_on_options:
            self.step('right', 2)
        self.step(name='options-menu')
        self.step('right', 3, name='options-replace-seed')   # back arrow, Device, Duress PIN, Replace seed

    def leave_options(self, after_action=False):
        """The dashboard answers requests again: out of the Options menu.  Its back arrow follows its last entry,
        or, when the menu was made again (after replacing, adding or removing a seed), is the first thing selected."""
        if not after_action:
            self.step('right', 2)
        self.step(name='back-on-the-dashboard')
        self.back_on_options = True

    # -- tests -------------------------------------------------------------

    def test_messages_that_arrive_together(self):
        """On a busy computer the software device may read several at once.  Each still gets its own answer."""
        version = {'method': 'get_version_info', 'params': {'nonblocking': True}}
        screen = {'method': 'libjade_request', 'params': {'request': 'get_display_size'}}
        for asked in ([version, screen], [screen, version], [screen, screen], [version, version, screen, version]):
            with self.subTest([a['method'] for a in asked]):
                self.ui.dev.t.write(b''.join(cbor.encode({'id': f'together-{i}', **a}) for i, a in enumerate(asked)))
                for i, a in enumerate(asked):
                    self.assertIn('JADE_STATE' if a is version else 'width', self.ui.wait(f'together-{i}', 5))
                self.assertIn('width', self.ui.libjade('get_display_size'))

    def test_new_two_of_three_with_a_device_only_seed(self):
        self.begin()
        self.assertEqual(self.ui.call('get_version_info', {'nonblocking': True})['JADE_STATE'], 'UNINIT')
        self.choose_two_of_three()
        self.step(name='05-seed1-how')                      # seed 1: write the words down
        self.step('right', name='06-seed2-device-only')
        self.step()                                          # seed 2: device only
        self.step(name='07-seed3-how')                       # seed 3: write down
        for k in range(8):   # seed 1 words, paper and passphrase, seed 2 note, seed 3 words, paper and passphrase, summary
            self.ui.shot(f'08-summary-{k}')
            self.step()
        # how the desktop app knows that the words are done (desktop/setup.py)
        self.assertEqual(self.ui.call('get_version_info', {'nonblocking': True})['JADE_STATE'], 'UNSAVED')
        self.set_pin()
        self.assertEqual(self.keyset(), (3, 2, [2], []))
        self.assertEqual(self.slot_key(1), owner_key(0))
        self.assertEqual(self.slot_key(3), owner_key(2))
        self.assertEqual(self.origins(), ([3, 3, 3], []))
        # a seed made on the device and never shown: some seed, not any of the fixed ones
        self.assertNotIn(self.slot_key(2), [owner_key(i) for i in range(30)])
        # lock and unlock: the key set is read back from storage under the PIN
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (3, 2, [2], []))
        self.assertEqual(self.slot_key(3), owner_key(2))

    def test_too_few_written_down_is_refused(self):
        self.begin()
        self.choose_two_of_three()
        self.step()                                          # seed 1 written
        self.step('right')
        self.step()                                          # seed 2 device only
        self.step('right')
        self.step(name='refused')                            # seed 3 device only: one written, two needed
        self.step()                                          # the refusal's Continue: the seeds are asked again
        self.ui.shot('refused-asked-again')
        self.step()                                          # seed 1 written
        self.step()                                          # seed 2 written
        self.step()                                          # seed 3 written
        for k in range(10):                                  # words, paper and passphrase of three, the summary
            self.step()
        self.set_pin()
        self.assertEqual(self.keyset(), (3, 2, [], []))

    def test_other_picks_the_seeds_and_the_threshold(self):
        self.begin()
        self.step('right', 2)                                # Other
        self.step(name='other-how-many')
        self.step('right')                                   # 4 seeds
        self.step(name='other-how-many-4')
        self.ui.shot('other-needed')
        self.step('right')                                   # 3 of 4 (the carousel starts on 2 of 4)
        self.step(name='other-needed-3of4')
        self.step()                                          # new seeds
        for k in range(4):                                   # each of 4 seeds: written
            self.step()
        for k in range(13):                                  # words, paper and passphrase of four, the summary
            self.step()
        self.set_pin()
        self.assertEqual(self.keyset(), (4, 3, [], []))
        self.assertEqual(self.slot_key(4), owner_key(3))

    def test_restore_gives_new_seeds_to_the_slots_not_entered(self):
        self.begin()
        self.choose_two_of_three(restore=True)
        self.ui.shot('restore-pick')
        self.step(name='restore-slot1-how-many-words')
        self.step(name='restore-slot1-entered')              # slot 1, 12 words (the emulator gives its fixed words)
        self.step()                                          # its passphrase: none
        self.step('right', 2)                                # Seed 3
        self.step()
        self.step(name='restore-slot3-entered')
        self.step()                                          # its passphrase: none; two are set, two are needed:
        self.step()                                          # Done is offered, and selected: Done
        self.ui.shot('restore-slot2-how')
        self.step('right')
        self.step()                                          # the one not entered (slot 2): device only
        self.step(name='restore-new-seed-note')
        self.step(name='restore-summary')
        self.step(name='restore-new-seeds-swap')
        self.set_pin()
        self.assertEqual(self.keyset(), (3, 2, [2], []))
        self.assertEqual(self.slot_key(1), owner_key(0))
        self.assertEqual(self.slot_key(3), owner_key(2))
        self.assertNotIn(self.slot_key(2), [owner_key(i) for i in range(30)])
        self.assertEqual(self.origins(), ([2, 3, 2], []))
        self.logout_and_unlock()
        self.assertEqual(self.origins(), ([2, 3, 2], []))

    def set_up_two_of_three(self, passes=('none', 'none', 'none'), back=()):
        self.begin()
        self.choose_two_of_three()
        for k in range(3):                                   # seeds 1 to 3: written down
            self.step()
        for i, how in enumerate(passes, 1):                  # the words, the paper, then the passphrase of each seed
            self.step()
            self.paper(i in back)
            self.passphrase(how)
        self.step()                                          # the summary
        self.set_pin()

    def set_up_two_of_two(self):
        self.begin()
        self.step('right', 2)                                # Other
        self.step()
        self.step('left')                                    # 2 seeds
        self.step()
        self.step()                                          # 2 of 2
        self.step()                                          # new seeds
        for k in range(2):                                   # both written down
            self.step()
        for k in range(2):                                   # the words, the paper and the passphrase of each
            for _ in range(3):
                self.step()
        self.step()                                          # the summary
        self.set_pin()

    def replace(self, slot=None, how='words', passphrase='none', confirm=True):
        """Options, Replace seed: the slot (None for one seed: no choice), Yes, how the new seed is made, and its
        passphrase.  Ends on the 'replaced' message, or just before it if refused."""
        self.to_options()
        self.step(name='replace-which')
        if slot is not None:
            self.step('right', slot - 1)
            self.step(name='replace-confirm')
        self.ui.shot('replace-confirm-or-refused')
        if not confirm:
            return
        self.step('right')                                   # Yes
        self.step(name='replace-how')                        # new / new device only / enter words
        self.step('right', {'device': 1, 'words': 2}[how])
        self.step(name='replace-words')                      # the choice made
        if how == 'words':
            self.step()                                      # 12 words
        if how != 'device':
            self.passphrase(passphrase)
        self.ui.shot('replaced')

    def finish_replace(self):
        self.step(name='replace-done')

    def test_replace_a_seed(self):
        self.set_up_two_of_three()
        self.assertEqual(self.slot_key(2), owner_key(1))
        self.replace(2)
        self.finish_replace()
        self.leave_options(after_action=True)
        # the old seed is kept beside the new one
        self.assertEqual(self.keyset(), (3, 2, [], [2]))
        self.assertEqual(self.slot_key(2), owner_key(16))
        self.assertEqual(self.slot_key(2, old=True), owner_key(1))
        self.assertEqual(self.slot_key(1), owner_key(0))
        # and both are stored: after a lock and unlock
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (3, 2, [], [2]))
        self.assertEqual(self.slot_key(2), owner_key(16))
        self.assertEqual(self.slot_key(2, old=True), owner_key(1))
        self.assertEqual(self.slot_key(3), owner_key(2))

    def test_replace_a_second_time_is_refused_until_the_old_seed_is_removed(self):
        self.set_up_two_of_three()
        self.replace(2)
        self.finish_replace()
        self.leave_options(after_action=True)
        # slot 2 has an old seed: replacing it again would lose it
        self.to_options()
        self.step(name='replace-again-which')
        self.step('right')
        self.step(name='replace-again-refused')
        self.step()                                          # Continue
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (3, 2, [], [2]))
        self.assertEqual(self.slot_key(2), owner_key(16))
        self.assertEqual(self.slot_key(2, old=True), owner_key(1))

    def test_remove_the_old_seed(self):
        self.set_up_two_of_three()
        self.replace(1)
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (3, 2, [], [1]))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))
        # Options: back, Device, Duress PIN, Replace seed, Remove old seed
        self.to_options()
        self.step('right')                                   # Remove old seed
        self.step(name='remove-which')                       # (one old seed: Old seed 1)
        self.step(name='remove-confirm')
        self.step(name='remove-declined')                    # the default is No
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (3, 2, [], [1]))
        self.to_options()
        self.step('right')
        self.step()
        self.step()
        self.step('right')                                   # Yes
        self.step(name='remove-yes')
        self.step(name='remove-done')
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (3, 2, [], []))
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (3, 2, [], []))
        self.assertEqual(self.slot_key(1), owner_key(15))

    def test_replace_in_two_of_two_keeps_the_old_seed(self):
        """2 of 2: a replaced seed used to be refused, since it would have to sign its own swap"""
        self.set_up_two_of_two()
        self.assertEqual(self.keyset(), (2, 2, [], []))
        self.replace(1)
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (2, 2, [], [1]))
        self.assertEqual(self.slot_key(1), owner_key(15))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))
        self.assertEqual(self.slot_key(2), owner_key(1))
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (2, 2, [], [1]))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))

    def test_replace_one_seed(self):
        self.one_seed_wallet()
        self.assertEqual(self.keyset(), (1, 1, [], []))
        self.assertEqual(self.slot_key(1), owner_key(0))
        self.replace(None)
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (1, 1, [], [1]))
        self.assertEqual(self.slot_key(1), owner_key(15))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (1, 1, [], [1]))
        self.assertEqual(self.slot_key(1), owner_key(15))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))

    def test_replace_one_seed_with_a_passphrase_asked_at_unlock(self):
        self.one_seed_wallet()
        self.replace(None, passphrase='ask')
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.slot_key(1), owner_key(15, 'pass1'))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))         # the debug wallet had none
        self.logout_and_unlock()                                           # the passphrase is asked for again
        self.assertEqual(self.slot_key(1), owner_key(15, 'pass1'))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))

    def test_replace_the_first_seed_and_keep_it_device_only(self):
        self.set_up_two_of_three()
        self.replace(1, how='device')
        self.step(name='replace-first-note')
        self.step(name='replace-first-done')
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (3, 2, [1], [1]))
        self.assertNotIn(self.slot_key(1), [owner_key(i) for i in range(30)])
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))
        self.assertEqual(self.slot_key(2), owner_key(1))
        first = self.slot_key(1)
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (3, 2, [1], [1]))
        self.assertEqual(self.slot_key(1), first)
        self.assertEqual(self.slot_key(3), owner_key(2))

    def test_replacing_the_first_seed_interrupted_between_its_two_writes(self):
        """Replacing seed 1 writes the seeds blob (which now holds the old seed 1) and then the main blob.  Power
        lost between them leaves the key set as it was, with no old seed, and seed 1 can be replaced again."""
        self.set_up_two_of_three()
        before = nvs_parse(self.ui.libjade('get_nvs'))
        self.replace(1)
        self.finish_replace()
        self.leave_options(after_action=True)
        after = nvs_parse(self.ui.libjade('get_nvs'))
        old_main = next(v for _, k, v in before if k == 'blob')
        self.assertNotEqual(old_main, next(v for _, k, v in after if k == 'blob'))
        torn = nvs_build([(ns, k, old_main if k == 'blob' else v) for ns, k, v in after])
        self.ui.call('logout')
        self.ui.libjade('set_nvs', bytes=torn)
        self.unlock()
        for _ in range(2):
            self.assertEqual(self.keyset(), (3, 2, [], []))
            self.assertEqual([self.slot_key(i) for i in (1, 2, 3)], [owner_key(i) for i in (0, 1, 2)])
            self.logout_and_unlock()
        self.replace(1)
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (3, 2, [], [1]))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0))
        self.assertNotIn(self.slot_key(1), [owner_key(i) for i in (0, 1, 2)])

    # -- adding seeds ----------------------------------------------------------------------------------------

    def once(self, turns=1):
        """Unlock with a passphrase that is asked for this once, or with 2 turns always from now on."""
        self.ui.call('logout')
        self.step('right', 2, name='once-locked-options')
        self.step(name='once-menu')
        self.step('right', name='once-passphrase')
        self.step(name='once-frequency')
        self.step('right', name='once-frequency-item')
        self.step(name='once-choose')
        self.step('right', turns, name='once-chosen')
        self.step(name='once-done')
        self.step('left', name='once-back')
        self.step(name='once-left')
        self.step('left', name='once-back-2')
        self.step(name='once-left-2')
        self.unlock()

    def test_a_passphrase_for_one_unlock(self):
        """The next unlock gives other keys, so nothing that lasts is made with these: no seeds are added beside them, and no
        account is moved to them."""
        move = {'context': CTX, 'old_key_set': bytes(32), 'generation': 1, 'sequence': 1, 'slots': [1, 2], 'old_slots': [],
                'ae_host_commitments': [bytes(32)] * 2}
        self.set_up_two_of_two()
        self.once()
        self.assertEqual(self.slot_key(1), owner_key(0, 'pass1'))
        with self.assertRaisesRegex(RuntimeError, 'passphrase for one unlock'):
            self.ui.call('authority_move', move)
        self.to_options()
        self.step('right')
        self.step(name='once-add-refused')
        self.step()
        self.ui.shot('once-back-in-options')
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (2, 2, [], []))
        # and the next unlock asks for none
        self.logout_and_unlock()
        self.assertEqual(self.slot_key(1), owner_key(0))
        with self.assertRaisesRegex(RuntimeError, 'ae_host_commitments'):       # what is wrong with it otherwise
            self.ui.call('authority_move', dict(move, ae_host_commitments=[]))

    def add_seeds(self, count=0, needed=0, hows=('new', 'new'), passes=None, upto=None):
        """Options, Add seeds: turns of the wheel from the count and the threshold offered, how each seed is made and its
        passphrase, to the summary's Continue.  Stops before the screen named by 'upto'."""
        self.to_options()
        self.step('right', name='add-entry')
        self.step(name='add-1-accounts')
        if upto == 'accounts':
            return
        self.step(name='add-2-how-many')
        if upto == 'count':
            return
        self.step('right' if count >= 0 else 'left', abs(count))
        self.step(name='add-3-needed')
        if upto == 'needed':
            return
        self.step('right' if needed >= 0 else 'left', abs(needed))
        self.step(name='add-4-how')
        self.make_added(hows, passes, upto)

    def make_added(self, hows, passes=None, upto=None):
        for how in hows:
            if upto == 'how':
                return
            self.step('right', {'new': 0, 'device': 1, 'words': 2, 'words24': 2}[how])
            self.step()
        if upto == 'refused':
            return
        for i, how in enumerate(hows):
            self.ui.shot(f'add-5-seed-{i}')
            if upto == 'words':
                return
            if how == 'words24':
                self.step('right')
            self.step()                                      # its words, or the note that there are none
            if how == 'new':
                self.paper()
            if how != 'device':
                if upto == 'passphrase':
                    return
                self.passphrase((passes or ['none'] * len(hows))[i])
        self.ui.shot('add-6-summary')
        if upto != 'summary':
            self.step()
            time.sleep(1)
            self.ui.shot('add-7-done')

    def finish_add(self):
        self.step(name='add-8-options')                      # the message, and the Options menu made again
        self.leave_options(after_action=True)

    def storage(self):
        return {(ns, k): v for ns, k, v in nvs_parse(self.ui.libjade('get_nvs'))}

    def everyday(self, generation=0):
        r = self.ui.accept(self.ui.send('authority_get_everyday', {'wallet': 0, 'generation': generation}))
        return [tuple(b) for b in r['branches']] if 'branches' in r else [(r['chain_code'], r['privkey'])]

    def test_add_two_seeds_to_one_and_restore_from_the_papers(self):
        self.one_seed_wallet()
        key, before, everyday = self.slot_key(1), self.storage(), self.everyday(3)
        self.add_seeds()                                     # as offered: 2 more, 2 of 3
        after = self.storage()
        self.finish_add()
        self.assertEqual(self.keyset(), (3, 2, [], []))
        want = [owner_key(i) for i in range(3)]
        self.assertEqual([self.slot_key(i) for i in (1, 2, 3)], want)
        self.assertEqual(key, want[0])
        # three values were written, the other seeds, then a mark in the first one's that there are others, and where they
        # come from
        self.assertEqual({k for ns, k in after if before.get((ns, k)) != after[ns, k]}, {'seeds', 'blob', 'origins'})
        self.assertLessEqual(set(before), set(after))
        # the smaller set's part of the everyday key comes first
        grown = self.everyday(3)
        seeds = [K.bip39_seed(words(i)) for i in range(3)]
        self.assertEqual(grown, [K.everyday_branch(s, 0, 3) for s in seeds])
        self.assertEqual(everyday, grown[:1])
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (3, 2, [], []))
        self.assertEqual([self.slot_key(i) for i in (1, 2, 3)], want)
        # power lost between the two: the seeds were added
        self.ui.call('logout')
        now = self.storage()
        self.ui.libjade('set_nvs', bytes=nvs_build([(ns, k, before[ns, k] if k == 'blob' else v) for (ns, k), v in now.items()]))
        self.unlock()
        self.assertEqual(self.keyset(), (3, 2, [], []))
        self.assertEqual([self.slot_key(i) for i in (1, 2, 3)], want)
        # another device, from the papers
        self.ui.reset()
        self.back_on_options = False
        self.restore_two_of_three()
        self.assertEqual(self.keyset(), (3, 2, [], []))
        self.assertEqual([self.slot_key(i) for i in (1, 2, 3)], want)
        self.assertEqual(self.everyday(3), grown)

    def restore_two_of_three(self, first=12):
        """All three from their words"""
        self.begin()
        self.choose_two_of_three(restore=True)
        for slot in (1, 2, 3):
            if slot > 1:                                     # from Seed 1, and once two are set from Done
                self.step('right' if slot == 2 else 'left')
            self.step()
            if slot == 1 and first == 24:
                self.step('right')
            self.step()
            self.step()                                      # no passphrase
        self.step()                                          # Done
        self.step(name='restore-all-summary')
        self.set_pin()

    def test_a_seed_of_24_words_grows_and_restores(self):
        rid = self.ui.send('debug_set_mnemonic', {'mnemonic': words(0, 24), 'temporary_wallet': False})
        time.sleep(1.5)
        self.step()
        self.ui.wait(rid, timeout=10)
        self.auth = self.ui.send('auth_user', {'network': 'mainnet', 'epoch': int(time.time())})
        time.sleep(2)
        self.set_pin()
        self.add_seeds()
        self.finish_add()
        want = [K.owner_pubkey(K.bip39_seed(words(0, 24)), 0, CTX), owner_key(1), owner_key(2)]
        self.assertEqual([self.slot_key(i) for i in (1, 2, 3)], want)
        self.ui.reset()
        self.back_on_options = False
        self.restore_two_of_three(first=24)
        self.assertEqual([self.slot_key(i) for i in (1, 2, 3)], want)

    def test_add_to_a_set_in_every_way(self):
        """2 of 3 with passphrases, to 4 of 6: one device only, one entered with a passphrase, one of 24 words"""
        self.set_up_two_of_three(('ask', 'keep', 'none'))
        self.add_seeds(count=2, hows=('device', 'words', 'words24'), passes=(None, 'ask', 'keep'))
        self.finish_add()

        def check():
            self.assertEqual(self.keyset(), (6, 4, [4], []))
            self.assertEqual([self.slot_key(i) for i in (1, 2, 3, 5, 6)],
                             [owner_key(0, 'pass1'), owner_key(1, 'pass2'), owner_key(2), owner_key(4, 'pass5'),
                              K.owner_pubkey(K.bip39_seed(words(5, 24), 'pass6'), 0, CTX)])
        check()
        fourth = self.slot_key(4)
        self.assertNotIn(fourth, [owner_key(i) for i in range(30)])
        self.logout_and_unlock()
        check()
        self.assertEqual(self.slot_key(4), fourth)
        # and again, by one, with the threshold turned down
        self.add_seeds(needed=-2, hows=('new',))
        self.finish_add()
        self.assertEqual(self.keyset(), (7, 2, [4], []))
        self.assertEqual(self.slot_key(7), owner_key(6))
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (7, 2, [4], []))

    def test_backing_out_of_adding_changes_nothing(self):
        self.one_seed_wallet()
        before = self.storage()

        def same(what):
            self.leave_options(after_action=True)
            self.assertEqual(self.keyset(), (1, 1, [], []), what)
            self.assertEqual(self.slot_key(1), owner_key(0), what)
            self.assertEqual(self.storage(), before, what)
        for upto, event, times in (('accounts', 'left', 1), ('count', 'left', 2), ('needed', 'left', 2),
                                   ('how', 'left', 1), ('words', 'left', 1), ('passphrase', 'left', 1), ('summary', 'left', 1)):
            self.add_seeds(upto=upto)
            self.step(event, times)                          # to Back
            self.step(name=f'add-back-{upto}')
            same(upto)
        self.logout_and_unlock()
        self.assertEqual(self.keyset(), (1, 1, [], []))

    def test_too_few_written_down_is_refused_when_adding(self):
        """1 seed with words, 2 added on the device only, 2 needed: the papers would not reach the threshold"""
        self.one_seed_wallet()
        self.add_seeds(hows=('device', 'device'), upto='refused')
        self.ui.shot('add-refused')
        self.step()                                          # Continue: asked again
        self.make_added(('device', 'new'))
        self.finish_add()
        self.assertEqual(self.keyset(), (3, 2, [2], []))
        self.assertEqual(self.slot_key(3), owner_key(2))
        # those there are count too: 2 of the 4 are on the device only then, 3 would be needed
        self.add_seeds(hows=('device',), upto='refused')
        self.step()
        self.make_added(('new',))
        self.finish_add()
        self.assertEqual(self.keyset(), (4, 3, [2], []))

    def test_adding_a_seed_that_is_there_is_refused(self):
        # the wallet's one seed is the emulator's second: the first added is another copy of it
        rid = self.ui.send('debug_set_mnemonic', {'mnemonic': words(1), 'temporary_wallet': False})
        time.sleep(1.5)
        self.step()
        self.ui.wait(rid, timeout=10)
        self.auth = self.ui.send('auth_user', {'network': 'mainnet', 'epoch': int(time.time())})
        time.sleep(2)
        self.set_pin()
        before = self.storage()
        self.add_seeds(hows=('words', 'new'))
        self.ui.shot('add-refused-same')
        self.finish_add()
        self.assertEqual(self.keyset(), (1, 1, [], []))
        self.assertEqual(self.slot_key(1), owner_key(1))
        self.assertEqual(self.storage(), before)

    def test_no_adding_while_an_old_seed_is_kept(self):
        """The place of "Add seeds" in the menu is "Remove old seed" then; after that, seeds can be added"""
        self.set_up_two_of_three()
        self.replace(1, passphrase='ask')
        self.finish_replace()
        self.leave_options(after_action=True)
        self.to_options()
        self.step('right', name='options-with-old-seed')
        self.step()                                          # Old seed 1
        self.step()
        self.step('right')                                   # Yes, remove
        self.step()
        self.step()
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (3, 2, [], []))
        self.add_seeds(hows=('new',))
        self.finish_add()
        self.assertEqual(self.keyset(), (4, 3, [], []))
        want = [owner_key(15, 'pass1'), owner_key(1), owner_key(2), owner_key(3)]
        self.assertEqual([self.slot_key(i) for i in (1, 2, 3, 4)], want)
        self.logout_and_unlock()
        self.assertEqual([self.slot_key(i) for i in (1, 2, 3, 4)], want)
        # replacing goes on as before
        self.replace(4)
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.keyset(), (4, 3, [], [4]))
        self.assertEqual(self.slot_key(4), owner_key(18))

    # -- a passphrase for each seed ----------------------------------------------------------------------------

    def test_passphrases_none_ask_keep_in_setup(self):
        # seed 1 asks, seed 2 is kept on the device, seed 3 has none
        self.set_up_two_of_three(('ask', 'keep', 'none'))
        self.assertEqual(self.slot_key(1), owner_key(0, 'pass1'))
        self.assertEqual(self.slot_key(2), owner_key(1, 'pass2'))
        self.assertEqual(self.slot_key(3), owner_key(2))
        self.logout_and_unlock()
        self.assertEqual(self.slot_key(1), owner_key(0, 'pass1'))
        self.assertEqual(self.slot_key(2), owner_key(1, 'pass2'))
        self.assertEqual(self.slot_key(3), owner_key(2))

    def test_restore_with_passphrases(self):
        self.begin()
        self.choose_two_of_three(restore=True)
        self.step()
        self.step()                                          # seed 1, 12 words (the emulator gives its fixed words)
        self.passphrase('ask')
        self.step('right', 2)                                # seed 3
        self.step()
        self.step()
        self.passphrase('keep')
        self.step()                                          # Done (two are set, two are needed)
        self.step('right')
        self.step()                                          # seed 2 was not entered: device only
        for k in range(3):                                   # its note, the summary, the new seeds' notice
            self.step()
        self.set_pin()
        self.assertEqual(self.keyset(), (3, 2, [2], []))
        self.assertEqual(self.slot_key(1), owner_key(0, 'pass1'))
        self.assertEqual(self.slot_key(3), owner_key(2, 'pass3'))
        self.logout_and_unlock()
        self.assertEqual(self.slot_key(1), owner_key(0, 'pass1'))
        self.assertEqual(self.slot_key(3), owner_key(2, 'pass3'))

    def test_passphrases_ask_on_the_other_seeds(self):
        self.set_up_two_of_three(('none', 'ask', 'ask'))
        self.assertEqual(self.slot_key(2), owner_key(1, 'pass2'))
        self.assertEqual(self.slot_key(3), owner_key(2, 'pass3'))
        self.logout_and_unlock()
        self.assertEqual(self.slot_key(1), owner_key(0))
        self.assertEqual(self.slot_key(2), owner_key(1, 'pass2'))
        self.assertEqual(self.slot_key(3), owner_key(2, 'pass3'))

    def test_passphrase_of_a_replacement_and_the_old_seed_keeps_its_arrangement(self):
        self.set_up_two_of_three(('none', 'ask', 'none'))
        self.replace(2, passphrase='ask')                    # the new seed asks too; the old seed 2 asked
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.slot_key(2), owner_key(16, 'pass2'))
        self.assertEqual(self.slot_key(2, old=True), owner_key(1, 'pass2'))
        self.logout_and_unlock()
        self.assertEqual(self.slot_key(2), owner_key(16, 'pass2'))
        self.assertEqual(self.slot_key(2, old=True), owner_key(1, 'pass2'))

    def test_the_first_seed_with_a_passphrase_is_retired_with_it(self):
        self.set_up_two_of_three(('ask', 'none', 'none'))
        self.replace(1, passphrase='keep')                   # the new first seed is kept (its key is stored)
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.slot_key(1), owner_key(15, 'pass1'))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0, 'pass1'))
        self.logout_and_unlock()
        self.assertEqual(self.slot_key(1), owner_key(15, 'pass1'))
        self.assertEqual(self.slot_key(1, old=True), owner_key(0, 'pass1'))

    # -- where a seed comes from -------------------------------------------------------------------------------

    def field_length(self):
        length, = [len(v) for (_, k), v in self.storage().items() if k == 'origins']
        return length

    def test_where_the_seeds_come_from(self):
        self.set_up_two_of_three(back=(1,))
        self.assertEqual(self.origins(), ([19, 3, 3], []))
        self.logout_and_unlock()
        self.assertEqual(self.origins(), ([19, 3, 3], []))
        length = self.field_length()
        self.replace(2)                                      # with words that are typed in
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.origins(), ([19, 2, 3], [3]))
        self.replace(1, how='device')
        self.step()
        self.finish_replace()
        self.leave_options(after_action=True)
        self.assertEqual(self.origins(), ([3, 2, 3], [19, 3]))
        self.logout_and_unlock()
        self.assertEqual(self.origins(), ([3, 2, 3], [19, 3]))
        self.removing()()                                    # the old seed 1
        self.removing()()                                    # and the old seed 2
        self.assertEqual(self.origins(), ([3, 2, 3], []))
        self.logout_and_unlock()
        self.assertEqual(self.origins(), ([3, 2, 3], []))
        # nothing is left of those that went
        self.assertEqual(self.field_length(), length)

    def test_wrong_words_typed_back_in_setup(self):
        self.begin()
        self.choose_two_of_three()
        for k in range(3):
            self.step()
        for wrong in 2, 1, 0:
            self.step()
            self.paper(True, wrong)
            self.passphrase('none')
        self.step()
        self.set_pin()
        self.assertEqual(self.origins(), ([19, 19, 19], []))
        self.assertEqual([self.slot_key(i) for i in (1, 2, 3)], [owner_key(i) for i in range(3)])

    def tell_people(self, names, generation=1):
        """One request for new keys, in Messages, up to its first page"""
        wallet = {'wallet': 67726584, 'generation': generation}
        return self.ui.send('authority_replace_many', {'names': [[n, 1] for n in names], 'wallets': [wallet], 'signers': [1],
                                                       'ae_host_commitments': [bytes(32)]})

    def test_the_names_of_many_contacts(self):
        """They can be looked through from the last page, round and round and as often as somebody likes, and the page is the same after it"""
        self.one_seed_wallet()
        for n in 1, 128:
            names = [f'friend{i:03}/k7q2m4xa' for i in range(n)] if n < 128 else [f'n{i:03}/'.ljust(39, 'x') for i in range(n)]
            rid = self.tell_people(names)
            time.sleep(1.5)
            self.ui.settled()
            self.step(name=f'many-{n}-key')
            last = self.ui.pixels()
            self.ui.shot(f'many-{n}-last')
            for again in range(12):
                self.step('left')                           # from the X to the button at the bottom, the last one
                button = self.ui.pixels()
                self.step(name=f'many-{n}-first-name')
                first = self.ui.pixels()
                self.assertNotIn(first, (last, button))
                self.step('left', name=f'many-{n}-last-name')
                self.assertEqual(self.ui.pixels() == first, n == 1)
                self.step('right', 1)
                self.assertEqual(self.ui.pixels(), first)
                if n > 1 and not again:
                    self.step('right', 5)
                    self.assertNotEqual(self.ui.pixels(), first)
                    self.step('left', 5)
                    self.assertEqual(self.ui.pixels(), first)
                self.step()
                self.assertEqual(self.ui.pixels(), button)
                self.step('right')
                self.assertEqual(self.ui.pixels(), last)
            self.step()                                     # the X
            with self.assertRaisesRegex(RuntimeError, 'User declined|cancel'):
                self.ui.wait(rid, 10)
            self.assertNotIn(rid, self.ui.pending)

    def test_a_number_the_device_cannot_see(self):
        """The page about it comes first and has No selected, so one press ends it"""
        self.one_seed_wallet()
        for generation, careful in (8, False), (9, True), (100, True):
            rid = self.tell_people(['ben/k7q2m4xa'], generation=generation)
            time.sleep(1.5)
            self.ui.settled()
            self.ui.shot(f'many-number-{generation}')
            self.step()
            if careful:
                with self.assertRaises(RuntimeError):
                    self.ui.wait(rid, 10)
                continue
            with self.assertRaises(TimeoutError):           # it went on to the next page
                self.ui.wait(rid, 2)
            self.step()
            with self.assertRaises(RuntimeError):
                self.ui.wait(rid, 10)

    def test_checking_a_paper_later(self):
        """Whatever is stored of a seed, its words are known, and no others; and nothing but that is written"""
        self.set_up_two_of_three(('ask', 'keep', 'none'))
        keys, storage = [self.slot_key(i) for i in (1, 2, 3)], self.storage()
        self.check_paper(1, wrong=True)
        self.check_paper(3, wrong=True, passphrase=False)
        self.check_paper(2, passphrase=False)                # its words are right, but not without the passphrase
        self.assertEqual((self.origins(), self.storage()), (([3, 3, 3], []), storage))
        self.check_paper(1)
        self.assertEqual(self.origins(), ([19, 3, 3], []))
        self.check_paper(2, passphrase=True)
        self.check_paper(3)
        self.assertEqual(self.origins(), ([19, 19, 19], []))
        self.logout_and_unlock()
        self.assertEqual(self.origins(), ([19, 19, 19], []))
        self.assertEqual([self.slot_key(i) for i in (1, 2, 3)], keys)
        after = self.storage()
        self.assertEqual({k for _, k in after if after[_, k] != storage[_, k]} - {'origins'}, set())

    def test_checking_the_paper_of_a_seed_from_before(self):
        """Nothing is known of it, and nothing more is said than that its words were typed"""
        self.one_seed_wallet()
        self.assertEqual(self.origins(), ([0], []))
        self.assertNotIn('origins', [k for _, k in self.storage()])
        self.check_paper(wrong=True)
        self.assertEqual(self.origins(), ([0], []))
        self.check_paper()
        self.logout_and_unlock()
        self.assertEqual(self.origins(), ([16], []))

    def test_a_passphrase_for_one_unlock_does_not_tell(self):
        """Another passphrase is another wallet, and what is said of the words is the same in each: nobody learns from it
        which one is used"""
        self.set_up_two_of_two()
        self.once()
        self.assertEqual(self.slot_key(1), owner_key(0, 'pass1'))
        self.assertEqual(self.origins(), ([3, 3], []))

    # -- the power goes, or a write fails ----------------------------------------------------------------------

    def view(self):
        """What the device holds, as a holder sees it."""
        n, _, _, old = keyset = self.keyset()
        return keyset, [self.slot_key(i) for i in range(1, n + 1)], [self.slot_key(i, old=True) for i in old]

    def said(self):
        """Where each seed comes from, by its key."""
        _, now, old = self.view()
        return dict(zip(now + old, sum(self.origins(), []), strict=True))

    def from_storage(self, image):
        """The device after a cut that left this, unlocked."""
        try:
            self.ui.call('logout', timeout=3)
        except (TimeoutError, RuntimeError):
            pass
        self.ui.libjade('set_nvs', bytes=image)
        self.unlock()
        return self.view()

    def everywhere(self, act, allowed=()):
        """`act` with the power cut after each write it makes, and then with each of them failing.  Whatever is left has
        to be what there was before it or after it (or one of the states in `allowed`), and still unlock with the same PIN."""
        start, before, known = self.ui.libjade('get_nvs'), self.view(), self.said()
        self.ui.libjade('watch_nvs')
        act()
        after, images = self.view(), []
        for key, value in self.said().items():
            self.assertIn(known.setdefault(key, value), (0, value))
            known[key] = value

        def not_wrong():
            """Where a seed comes from can be lost by a cut, but it is never another seed's"""
            for key, value in self.said().items():
                self.assertIn(value, (0, known.get(key)))
        self.assertNotEqual(before, after)
        while True:
            try:
                images.append(self.ui.libjade('get_watched_nvs', step=len(images)))
            except RuntimeError:
                break
        self.assertGreater(len(images), 0)
        fine = [before, after, *allowed]
        for i, image in enumerate(images):
            with self.subTest(cut_after=i + 1, of=len(images)):
                self.assertIn(self.from_storage(image), fine)
                not_wrong()
        for i in range(len(images)):
            with self.subTest(failing=i + 1, of=len(images)):
                self.assertEqual(self.from_storage(start), before)
                self.ui.libjade('watch_nvs', fail=i + 1)
                act()
                self.ui.libjade('watch_nvs')
                now = self.view()
                self.assertIn(now, fine)
                self.assertEqual(self.from_storage(self.ui.libjade('get_nvs')), now)        # what it says is what it kept
                not_wrong()
        return len(images)

    def test_cut_while_adding_seeds(self):
        self.one_seed_wallet()

        def act():
            self.add_seeds()
            self.finish_add()
        self.everywhere(act)

    def test_cut_while_adding_seeds_to_a_set(self):
        self.set_up_two_of_three()

        def act():
            self.add_seeds(hows=('new',))
            self.finish_add()
        self.everywhere(act)

    def test_cut_while_replacing_a_seed(self):
        self.set_up_two_of_three()
        for slot in 2, 1:
            start = self.ui.libjade('get_nvs')
            self.everywhere(self.replacing(slot))
            self.from_storage(start)

    def replacing(self, slot, **how):
        def act():
            self.replace(slot, **how)
            self.finish_replace()
            self.leave_options(after_action=True)
        return act

    def test_cut_while_replacing_seed_1_with_a_passphrase(self):
        """Whether to ask for one is stored apart from the seed, and a seed without its passphrase is another seed."""
        self.one_seed_wallet()
        self.everywhere(self.replacing(None, passphrase='ask'))

    def test_a_passphrase_setting_chosen_after_a_cut(self):
        """The new seed's own setting may still have to be stored.  What its owner chose at the locked screen since then counts."""
        self.one_seed_wallet()
        start = self.ui.libjade('get_nvs')
        self.ui.libjade('watch_nvs')
        self.replacing(None)()
        images = []
        while True:
            try:
                images.append(self.ui.libjade('get_watched_nvs', step=len(images)))
            except RuntimeError:
                break
        seen = 0
        for turns in 1, 2:
            for i, image in enumerate(images[-5:]):
                if self.from_storage(image)[1] != [owner_key(15)]:
                    continue
                with self.subTest(turns=turns, cut=i - 5):
                    seen += 1
                    self.ui.call('logout')
                    self.ui.libjade('set_nvs', bytes=image)
                    self.once(turns)
                    self.assertEqual(self.slot_key(1), owner_key(15, 'pass1'))
                    self.logout_and_unlock()
                    self.assertEqual(self.slot_key(1), owner_key(15, 'pass1' if turns == 2 else ''))
        self.assertGreater(seen, 4)
        # and a replacement after that has its own again, in each case
        self.from_storage(start)
        self.ui.call('logout')
        self.once(2)
        self.everywhere(self.replacing(None))
        self.logout_and_unlock()
        self.assertEqual(self.slot_key(1), owner_key(15))

    def test_written_and_said_to_have_failed(self):
        self.one_seed_wallet()
        start = self.ui.libjade('get_nvs')
        self.replacing(None)()
        after = self.view()
        for i in range(1, 9):
            with self.subTest(write=i):
                self.from_storage(start)
                self.ui.libjade('watch_nvs', fail=256 + i)
                self.replacing(None)()
                self.ui.libjade('watch_nvs')
                self.assertEqual(self.view(), after)
                self.assertEqual(self.from_storage(self.ui.libjade('get_nvs')), after)

    def test_cut_while_replacing_seed_1_that_had_a_passphrase(self):
        self.set_up_two_of_three(('ask', 'none', 'none'))
        self.everywhere(self.replacing(1))

    def test_cut_while_replacing_a_seed_that_is_on_the_device_only(self):
        """Until the new one is there it does not count as written down."""
        self.begin()
        self.choose_two_of_three()
        self.step('right')
        for _ in range(11):
            self.step()
        self.set_pin()
        self.assertEqual(self.keyset(), (3, 2, [1], []))
        self.everywhere(self.replacing(1))

    def test_a_passphrase_for_one_unlock_after_a_failed_replacement(self):
        self.set_up_two_of_two()
        self.once()
        for fail in 0, 1:
            with self.assertRaisesRegex(RuntimeError, 'passphrase for one unlock'):
                self.ui.call('authority_move', {'context': CTX, 'old_key_set': bytes(32), 'generation': 1, 'sequence': 1, 'slots': [1, 2],
                                                'old_slots': [], 'ae_host_commitments': []})
            if not fail:
                self.ui.libjade('watch_nvs', fail=1)
                self.replacing(1)()
                self.ui.libjade('watch_nvs')

    def test_cut_while_removing_the_old_seed(self):
        self.one_seed_wallet()
        for _ in range(2):      # the second time the stored keys have the other side (MAIN_SIDE)
            self.replacing(None)()
            self.everywhere(self.removing())
            if self.keyset()[3]:
                self.removing()()

    def removing(self):
        def act():
            self.to_options()
            self.step('right')
            self.step()
            self.step()
            self.step('right')
            self.step()
            self.step()
            self.leave_options(after_action=True)
        return act


if __name__ == '__main__':
    unittest.main()
