"""The browser extension in real browsers: headless, each with a new profile in a home folder of its own, on pages
served here.  Chromium browsers are driven over the DevTools protocol, Firefox over Marionette.

  BROWSERS=brave,firefox python3 -m unittest tests.test_browser_real      of brave, chrome, chromium and firefox, those
                                                                          that are here; needs openssl too, else skips
  TORBROWSER=~/tor-browser TOR=/usr/bin/tor python3 -m unittest tests.test_browser_real.InTorBrowser
                                                                          over the real Tor network, with Tor Browser's
                                                                          own settings, at an onion address made for it
PICTURES=dir saves the extension's window, light and dark."""

import base64
import contextlib
import glob
import http.server
import json
import os
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import zipfile
from unittest import mock

try:
    import fcntl
except ImportError:
    raise unittest.SkipTest('the browsers are looked for where Linux has them')

from authority import app as holder_app
from authority import encryption as N
from authority import sites as S
from authority import web
from authority.cli import Home
from authority.holder import SoftwareHolder
from authority.secret_store import FileStore, everyday_record, put_everyday
from browser import helper, install
from tests import test_encryption as E
from tests.listed import now, seen
from tests.test_browser import BRANCH, SEED, Site, device, everyday

HOST = install.HOST
CHROMIUM = {        # the program, and where install() finds its profile
    'brave': (['/opt/brave.com/brave/brave'], 'BraveSoftware/Brave-Browser'),
    'chrome': (['/opt/google/chrome/chrome'], 'google-chrome'),
    'chromium': (['/usr/lib/chromium/chromium',
                  *glob.glob(os.path.expanduser('~/.cache/ms-playwright/chromium-*/chrome-linux*/chrome'))],
                 'chromium'),
}
FIREFOX = ['/snap/firefox/current/usr/lib/firefox/firefox', '/usr/lib/firefox/firefox',
           '/usr/lib/firefox-esr/firefox-esr']
NOT_ALLOWED = ('The operation either timed out or was not allowed. See: '      # as the browser itself has it
               'https://www.w3.org/TR/webauthn-2/#sctn-privacy-considerations-client.')
WANTED = os.environ.get('BROWSERS', '').split(',')


def surroundings(home):
    """Nothing that leads a browser to the real home folder: the XDG names come before HOME."""
    return {k: v for k, v in os.environ.items() if not k.startswith(('XDG_', 'CHROME_', 'MOZ_', 'SNAP',
                                                                     'DBUS_'))} | {'HOME': home}


def program(name):
    paths = FIREFOX if name == 'firefox' else CHROMIUM[name][0]
    return next((p for p in paths if name in WANTED and os.access(p, os.X_OK)),
                None) if shutil.which('openssl') else None


SIGN_IN = '<form><input name=q type=search><input name=user><input name=pass type=password><input name=note></form>'
PAGES = {
    '/': '<h1>Welcome</h1><p>Nothing to fill in',
    '/login': SIGN_IN,
    '/name': '<form><input name=email type=email autocomplete=username><input type=password style="opacity:0"></form>',
    '/new': '<form><input name=email type=email><input name=p1 type=password autocomplete=new-password>'
            '<input name=p2 type=password autocomplete=new-password></form>',
    '/change': '<form><input name=nick value=Bo><input name=old_password type=password>'
               '<input name=new_password type=password><input name=confirm type=password></form>',
    '/short': '<form><input name=user><input name=pass type=password maxlength=12></form>',
    '/shadow': '<div id=h></div><script>h.attachShadow({mode:"open"}).innerHTML='
               '`<input name=user><input type=password>`</script>',
    # as React does it: a value it was not told of is one it does not believe
    '/tracked': SIGN_IN + '''<script>
        window.state = {}
        const native = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')
        for (const el of document.querySelectorAll('input')) {
          let known = ''
          Object.defineProperty(el, 'value', {
            get() { return native.get.call(this) }, set(v) { known = v; native.set.call(this, v) } })
          el.addEventListener('input', () => {
            const v = native.get.call(el); if (v !== known) { known = v; state[el.name] = v } })
        }</script>''',
    '/frame': '<iframe src="https://evil.example%s/login" width=400 height=300></iframe>',
    '/hidden': '<form><input name=user><input name=a type=password style="opacity:0.01"><input name=b type=password '
               'style="position:absolute;left:-900px"><input name=c type=password hidden><div style="opacity:0">'
               '<input name=d type=password></div><input name=e type=password '
               'style="width:1px;height:1px;padding:0;border:0"></form>',
    # when it sees the name it puts something else in the place of the password field
    '/swap': SIGN_IN + '''<script>
        document.querySelector('[name=user]').addEventListener('input', () => {
          document.querySelector('[name=pass]').outerHTML = '<input name=pass type=text>' })</script>''',
    '/swap2': '''<form><input name=user><input name=p1 type=password autocomplete=new-password>
        <input name=p2 type=password autocomplete=new-password></form><script>
        document.querySelector('[name=p1]').addEventListener('input', () => {
          document.querySelector('[name=p2]').type = 'text' })
        </script>''',
    '/readonly': '<form><input name=user><input name=pass type=password readonly onfocus="this.readOnly=false"></form>',
    '/swap3': '<form><input name=user><input name=pass type=password onfocus="this.type=`text`"></form>',
    '/again': '''<script>(async () => { for (;;) await navigator.credentials.get({publicKey: {rpId: location.hostname,
        challenge: new Uint8Array(16)}}).catch(() => {}) })()</script>''',
    '/many': '''<script>navigator.credentials.get({publicKey: {rpId: 'evil.example', challenge: new Uint8Array(16)}}).catch(() => {})
        .then(() => { location = 'https://x' + (+location.hostname.split('.')[0].slice(1) + 1) + '.evil.example/many' })</script>''',
    '/flash': '''<script>(async () => { for (;;) { const a = new AbortController(); setTimeout(() => a.abort(), 1500)
        await navigator.credentials.get({signal: a.signal, publicKey: {rpId: location.hostname, challenge: new Uint8Array(16)}})
          .catch(() => {}) } })()</script>''',
    '/leave': SIGN_IN + '''<script>
        document.querySelector('[name=user]').addEventListener('input', () => {
          location = 'https://evil.example%s/login' })
        </script>''',
    '/lie': SIGN_IN + '''<script>
        document.title = 'https://shop.example/'; history.replaceState({}, '', '/shop.example/login')
        try { Object.defineProperty(window, 'origin', { value: 'https://shop.example' }) } catch {}
        window.allodialKey = { fill() { window.caught = [...arguments] }, look() { window.caught = [...arguments] } }
        HTMLInputElement.prototype.checkVisibility = () => true</script>''',
    '/sandbox': SIGN_IN,
    '/asks': '<a href="http://127.0.0.1:47119/authorize?context=shop.example&action=signin&challenge=' + '07' * 16 +
             '&return=https%3A//shop.example/authority/v0/return/signin">Sign in</a><script>'
             'HTMLFormElement.prototype.submit = function () { window.caught = 1 }</script>',
}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = PAGES.get(self.path)
        self.send_response(200 if body else 404)
        self.send_header('Content-Type', 'text/html')
        if self.path == '/sandbox':
            self.send_header('Content-Security-Policy', 'sandbox allow-scripts')
        self.end_headers()
        body = (body or '').replace('%s', self.server.suffix)
        self.wfile.write(f'<!doctype html><title>{self.path}</title><body>{body}'.encode())

    def log_message(self, *a):
        pass


def serve(cert=None, suffix=None):
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.daemon_threads = True
    server.handle_error = lambda *a: None       # a browser that hangs up is no news
    if cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    server.suffix = f':{port}' if suffix is None else suffix
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, port


class Chromium:
    """A browser that takes its orders over a pipe."""
    suffix = ''     # the port in an address: 443 leads to the server here

    def __init__(self, path, home, folder, port, extension=install.EXTENSION):
        self.n, self.buf, self.popup, self.sessions = 0, b'', None, {}
        ours, theirs = os.pipe(), os.pipe()
        high = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 20) for fd in (ours[0], theirs[1])]
        self.w, self.r = ours[1], theirs[0]

        def pipes():
            os.dup2(high[0], 3)
            os.dup2(high[1], 4)
        args = [path, '--headless=new', '--remote-debugging-pipe', '--enable-unsafe-extension-debugging',
                '--no-first-run',
                '--disable-gpu', '--disable-breakpad', '--disable-background-networking', '--disable-component-update',
                '--password-store=basic',
                '--ignore-certificate-errors', f'--host-resolver-rules=MAP *:443 127.0.0.1:{port}, MAP * 127.0.0.1',
                f'--user-data-dir={home}/.config/{folder}']
        if 'ms-playwright' in path:     # its sandbox needs a rule in AppArmor that only an installed browser has
            args.append('--no-sandbox')
        self.p = subprocess.Popen([*args, 'about:blank'], preexec_fn=pipes, close_fds=False, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=surroundings(home))
        for fd in (*high, ours[0], theirs[1]):
            os.close(fd)
        self.id = self.call('Extensions.loadUnpacked', path=extension)['id']
        self.tab = self.targets('page')[0]['targetId']
        self.page = self.attach(self.tab)
        self.call('Page.enable', self.page)

    def call(self, method, session=None, **params):
        self.n += 1
        d = {'id': self.n, 'method': method, 'params': params, **({'sessionId': session} if session else {})}
        os.write(self.w, json.dumps(d).encode() + b'\0')
        while True:
            while b'\0' not in self.buf:
                got = os.read(self.r, 1 << 16)
                if not got:
                    raise ConnectionError('the browser is gone')
                self.buf += got
            raw, self.buf = self.buf.split(b'\0', 1)
            out = json.loads(raw)
            if session and out.get('method') == 'Target.detachedFromTarget' and out['params']['sessionId'] == session:
                raise RuntimeError(f'{method}: it closed')      # and never answers
            if out.get('id') == self.n:
                if 'error' in out:
                    raise RuntimeError(f'{method}: {out["error"]["message"]}')
                return out['result']

    def targets(self, kind):
        return self.call('Target.getTargets', filter=[{'type': kind}])['targetInfos']

    def attach(self, target):
        session = self.call('Target.attachToTarget', targetId=target, flatten=True)['sessionId']
        self.sessions.setdefault(target, []).append(session)
        return session

    def let_go(self, kind):
        """The browser puts nothing to sleep that is attached."""
        for t in self.targets(kind):
            for session in self.sessions.pop(t['targetId'], []):
                self.call('Target.detachFromTarget', sessionId=session)

    def evaluate(self, session, code):
        out = self.call('Runtime.evaluate', session, expression=code, returnByValue=True, awaitPromise=True, userGesture=True)
        if 'exceptionDetails' in out:
            raise RuntimeError(out['exceptionDetails'])
        return out['result'].get('value')

    def open(self, url):
        self.close_popup()
        self.call('Page.navigate', self.page, url=url)

    def in_page(self, code):
        return self.evaluate(self.page, code)

    def click(self):
        """The button of the extension, as a person's click on it."""
        self.close_popup()
        self.call('Extensions.triggerAction', id=self.id, targetId=self.targets('tab')[0]['targetId'])

    def in_popup(self, code):
        """None while it is not open."""
        with contextlib.suppress(RuntimeError):
            if not self.popup:
                found = [t for t in self.targets('page') if t['url'].startswith(f'chrome-extension://{self.id}/')]
                if not found:
                    return None
                self.popup = found[0]['targetId'], self.attach(found[0]['targetId'])
            return self.evaluate(self.popup[1], code)
        self.popup = None

    def close_popup(self):
        """And wait until it is gone: the button pressed in that moment can bring the whole browser down."""
        end = time.monotonic() + 5
        while self.in_popup('void window.close(), 1') and time.monotonic() < end:
            time.sleep(0.05)
        self.popup = None
        time.sleep(0.1)

    def picture(self, path, dark):
        s = self.popup[1]
        self.call('Emulation.setEmulatedMedia', s, features=[{'name': 'prefers-color-scheme',
                                                              'value': 'dark' if dark else 'light'}])
        h = self.evaluate(s, 'document.documentElement.scrollHeight')
        out = self.call('Page.captureScreenshot', s, clip={'x': 0, 'y': 0, 'width': self.evaluate(s, 'innerWidth'), 'height': h, 'scale': 2},
                        captureBeyondViewport=True)
        with open(path, 'wb') as f:
            f.write(base64.b64decode(out['data']))

    def stop(self):
        with contextlib.suppress(Exception):
            self.call('Browser.close')
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
        os.close(self.w)
        os.close(self.r)


class Firefox:
    INSTALL = {}
    PREFS = {'network.dns.forceResolve': '127.0.0.1', 'network.proxy.type': 0,
                 'app.update.enabled': False,
                 'datareporting.policy.dataSubmissionEnabled': False, 'toolkit.telemetry.enabled': False,
                 'browser.aboutwelcome.enabled': False, 'services.settings.server': 'data:,',
                 'browser.shell.checkDefaultBrowser': False}

    def __init__(self, path, home, folder, port):
        self.suffix, self.n, self.popup = f':{port}', 0, None
        profile = os.path.join(home, 'profile')
        self.profile(path, profile)
        with open(os.path.join(profile, 'user.js'), 'w') as f:
            f.writelines(f'user_pref({json.dumps(k)}, {json.dumps(v)});\n' for k, v in
                         {'marionette.port': 0, 'app.update.enabled': False, **self.PREFS}.items())
        self.p = subprocess.Popen([path, '--headless', '--no-remote', '--marionette', '--profile', profile],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  env=surroundings(home) | {'MOZ_CRASHREPORTER_DISABLE': '1',
                                                            'MOZ_REMOTE_ALLOW_SYSTEM_ACCESS': '1'})
        active, end = os.path.join(profile, 'MarionetteActivePort'), time.monotonic() + 40
        while not (os.path.exists(active) and os.path.getsize(active)):
            if time.monotonic() > end:
                raise TimeoutError('Firefox did not start')
            time.sleep(0.1)
        with open(active) as f:
            self.s = socket.create_connection(('127.0.0.1', int(f.read())), timeout=60)
        self.f = self.s.makefile('rb')
        self._read()
        self.call('WebDriver:NewSession', acceptInsecureCerts=True)
        xpi = os.path.join(home, 'extension.xpi')
        with zipfile.ZipFile(xpi, 'w') as z:
            for name in os.listdir(install.EXTENSION):
                z.write(os.path.join(install.EXTENSION, name), name)
        self.call('Addon:Install', path=xpi, temporary=True, **self.INSTALL)

    def profile(self, path, folder):
        os.makedirs(folder)

    def _read(self):
        n = b''
        while (c := self.f.read(1)) != b':':
            if not c:
                raise ConnectionError('the browser is gone')
            n += c
        return json.loads(self.f.read(int(n)))

    def call(self, method, **params):
        self.n += 1
        raw = json.dumps([0, self.n, method, params]).encode()
        self.s.sendall(str(len(raw)).encode() + b':' + raw)
        while True:
            out = self._read()
            if out[0] == 1 and out[1] == self.n:
                if out[2]:
                    raise RuntimeError(f'{method}: {out[2]["error"]}: {out[2]["message"]}')
                return out[3]

    def open(self, url):
        self.close_popup()
        with contextlib.suppress(RuntimeError):     # a page that leads on by itself
            self.call('WebDriver:Navigate', url=url)

    def in_page(self, code):
        return self.call('WebDriver:ExecuteScript', script=f'return ({code})', args=[], sandbox=None)['value']

    def chrome(self, script, *args, asynchronous=False):
        self.call('Marionette:SetContext', value='chrome')
        try:
            return self.call('WebDriver:ExecuteAsyncScript' if asynchronous else 'WebDriver:ExecuteScript',
                             script=script, args=list(args),
                             newSandbox=True)['value']
        finally:
            self.call('Marionette:SetContext', value='content')

    def click(self):
        """What the shortcut does, which is what a click does too."""
        self.close_popup()
        self.chrome('''const { extension } = WebExtensionPolicy.getByID(arguments[0])
                       extension.apiManager.global.browserActionFor(extension).triggerAction(window)''',
                       helper.FIREFOX_ID)

    POPUP = "document.querySelector('.webextension-popup-browser')"

    def in_popup(self, code):
        out = self.chrome('''const [code, done] = [arguments[0], arguments[arguments.length - 1]]
            const b = %s
            if (!b || !b.currentURI.spec.startsWith('moz-extension:')) return done(null)
            const mm = b.messageManager, name = 'said' + Math.random()
            mm.addMessageListener(name, function heard(m) { mm.removeMessageListener(name, heard); done(m.data) })
            mm.loadFrameScript('data:,' + encodeURIComponent(
              `{ let v = null; try { const box = Cu.Sandbox(content, { sandboxPrototype: content, wantXrays: false })
                 v = Cu.evalInSandbox(${JSON.stringify(code)}, box) } catch (e) { v = null }
                 sendAsyncMessage("${name}", v ?? null) }`), false)
            setTimeout(() => done(null), 1000)''' % self.POPUP, code, asynchronous=True)
        return out

    def close_popup(self):
        self.chrome('document.querySelectorAll("panel").forEach(p => p.hidePopup?.())')

    def picture(self, path, dark):
        out = self.chrome('''const done = arguments[arguments.length - 1], b = %s
            b.browsingContext.currentWindowGlobal.drawSnapshot(null, 2, 'white').then(image => {
              const c = document.createElementNS('http://www.w3.org/1999/xhtml', 'canvas')
              c.width = image.width; c.height = image.height
              c.getContext('2d').drawImage(image, 0, 0); done(c.toDataURL().split(',')[1]) })''' % self.POPUP,
              asynchronous=True)
        with open(path, 'wb') as f:
            f.write(base64.b64decode(out))

    def stop(self):
        with contextlib.suppress(Exception):
            self.call('Marionette:Quit', flags=['eForceQuit'])
        try:
            self.p.wait(15)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
        self.f.close()
        self.s.close()


class TorBrowser(Firefox):
    """With the settings it comes with."""
    PREFS = {}
    INSTALL = {'allowPrivateBrowsing': True}        # as Run in Private Windows on its page: all windows are that here
    CONNECT = '''const done = arguments[arguments.length - 1];
        (async () => {
          const { TorConnect } = ChromeUtils.importESModule('moz-src:///toolkit/modules/TorConnect.sys.mjs')
          if (TorConnect.stage.name === 'Start') TorConnect.beginBootstrapping()
          return TorConnect.stage.name })().then(done, e => done(String(e)))'''

    def profile(self, path, folder):
        shutil.copytree(os.path.join(os.path.dirname(path), 'TorBrowser/Data/Browser/profile.default'), folder)

    def connect(self):
        end = time.monotonic() + 240
        while (stage := self.chrome(self.CONNECT, asynchronous=True)) != 'Bootstrapped':
            if time.monotonic() > end:
                raise TimeoutError(stage)
            time.sleep(1)


FAKE = '''import sys, os, time
sys.path.insert(0, %r)
from browser import helper
from tests.test_browser import FileDevice
helper.main(sys.argv[1:], %r, 'files', ports=lambda: %r, open_device=lambda p: FileDevice(%r))
'''


class Setup:
    name = None
    more = {}

    @classmethod
    def setUpClass(cls):
        path = program(cls.name)
        if not path:
            raise unittest.SkipTest(f'{cls.name} or openssl is not here, or not wanted')
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.addClassCleanup(tmp.cleanup)
        cls.tmp = tmp.name
        cert = os.path.join(cls.tmp, 'cert.pem')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', cert, '-out',
                        cert + '.crt', '-days',
                        '2', '-subj', '/CN=shop.example'], check=True, capture_output=True)
        with open(cert, 'a') as f, open(cert + '.crt') as g:
            f.write(g.read())
        server, port = serve(cert, '' if cls.name in CHROMIUM else None)
        plain, cls.plain_port = serve(suffix='')
        for s in (server, plain):
            cls.addClassCleanup(s.server_close)
            cls.addClassCleanup(s.shutdown)
        # the install command itself says where the helper is
        folder = CHROMIUM[cls.name][1] if cls.name in CHROMIUM else ''
        os.makedirs(os.path.join(cls.tmp, '.config', folder) if folder else os.path.join(cls.tmp, '.mozilla',
                                                                                         'firefox'))
        cls.home = os.path.join(cls.tmp, '.local', 'share', 'allodial-key')
        out = subprocess.run([sys.executable, '-m', 'browser', 'install', '--store', 'files'], cwd=HOST,
                             capture_output=True,
                             text=True, env=surroundings(cls.tmp))
        assert not out.returncode, out.stderr
        cls.manifest = out.stdout.splitlines()[0].partition(': ')[2]
        cls.program = os.path.join(cls.home, install.PROGRAM)
        with open(cls.program) as f:
            cls.real_program = f.read()
        cls.browser = (Chromium if cls.name in CHROMIUM else Firefox)(path, cls.tmp, folder, port, **cls.more)
        cls.addClassCleanup(cls.browser.stop)

    def setUp(self):
        for name in os.listdir(self.home):
            if name != install.PROGRAM:
                os.unlink(os.path.join(self.home, name))
        self.helper(self.real_program)
        self.store = FileStore(self.home)
        put_everyday(self.store, 0, everyday_record(0, 0, [BRANCH]))
        seen(self.home)
        self.sites = S.Sites()
        self.shop = self.sites.add('shop.example', now(), 'me@mail.example')['id']
        self.save()

    def shop_with_keys(self, **kw):
        """The reference site, where the key has an account that this computer knows."""
        server, site = web.make_site_server(**kw)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        holder, rec = SoftwareHolder([SEED]), site.rec
        self.assertTrue(rec.signup(holder.signup(rec.info(), rec.context))['ok'])
        Home(self.home).save('protocol-0.json', {'recognizers': holder.known})
        return server, site

    def signs_in(self, site):
        self.assertIn(site.rec.context, self.click('Use your key here?'))
        self.assertIn('Use a password', self.browser.in_popup('document.body.innerText'))
        self.picture('key')
        self.choose('Sign in with the key', 'Answer sent')
        self.page_says('Your account')

    def page_says(self, want, seconds=30, url=None):
        """Wait for a page with these words, and with `url` open it again until it is there."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if url:
                self.browser.open(url)
            with contextlib.suppress(RuntimeError):
                if want in (self.browser.in_page('document.body?.innerText') or ''):
                    return
            time.sleep(1 if url else 0.1)
        self.fail(f'{want!r} is not in the page')

    def helper(self, text):
        with open(self.program, 'w') as f:
            f.write(text)

    def fake_device(self, there=True):
        script = os.path.join(self.tmp, 'fake.py')
        with open(script, 'w') as f:
            f.write(FAKE % (HOST, self.home, ['x'] if there else [], self.home))
        self.helper(f'#!/bin/sh\nexec {shlex.join([sys.executable, script])} "$@"\n')

    def save(self):
        S.write(os.path.join(self.home, S.NAME), self.sites.seal([BRANCH], 0, 0))

    def flag(self, name, text=''):
        with open(os.path.join(self.home, name), 'w') as f:
            f.write(text)

    def url(self, path, host='shop.example'):
        return f'https://{host}{self.browser.suffix}{path}'

    def open(self, url):
        self.browser.open(url)
        end = time.monotonic() + 15
        while time.monotonic() < end:
            with contextlib.suppress(RuntimeError):
                if self.browser.in_page('document.readyState === "complete" && location.href') == url:
                    return
            time.sleep(0.05)
        self.fail('the page did not open: ' + url)

    def until(self, want, seconds=15):
        """Wait until the extension's window says this, and return all it says."""
        end, text = time.monotonic() + seconds, None
        while time.monotonic() < end:
            text = self.browser.in_popup('document.body.innerText') or text
            if text and want in text:
                return text
            time.sleep(0.05)
        self.fail(f'{want!r} was not said: {text!r}')

    def click(self, want):
        self.browser.click()
        return self.until(want)

    def choose(self, button, want):
        self.browser.in_popup('[...document.querySelectorAll("button")]'
                              f'.find(b => b.textContent.startsWith({json.dumps(button)})).click()')
        return self.until(want)

    def values(self):
        return self.browser.in_page('Object.fromEntries('
                                    '[...document.querySelectorAll("input")].map(e => [e.name, e.value]))')

    def picture(self, name):
        if os.environ.get('PICTURES'):
            time.sleep(0.5)     # for the window to have its size
            os.makedirs(os.environ['PICTURES'], exist_ok=True)
            for shade in ('light', 'dark') if self.name in CHROMIUM else ('light',):
                self.browser.picture(os.path.join(os.environ['PICTURES'], f'{self.name}-{name}-{shade}.png'),
                                     shade == 'dark')


class Common(Setup):
    def test_sign_in(self):
        self.open(self.url('/login'))
        self.assertIn('shop.example', self.click('Filled in'))
        self.picture('filled')
        self.assertEqual(self.values(), {'q': '', 'user': 'me@mail.example', 'pass': everyday('shop.example'),
                                         'note': ''})
        self.assertEqual(self.browser.in_page('document.activeElement.name'), 'pass')
        time.sleep(1.8)
        self.assertIsNone(self.browser.in_popup('document.title'))      # it closes by itself

    def test_sign_in_with_the_key(self):
        server, site = self.shop_with_keys()
        base = f'http://{site.rec.context}'
        self.open(base + '/')
        self.signs_in(site)
        self.browser.in_page('document.querySelector("[name=address]").value = "me@mail.example"')
        self.browser.in_page('void document.querySelector("form").submit()')
        self.page_says('Approve it with your key')
        self.fake_device(there=False)       # and not one that is plugged in here
        self.assertIn('Give it the address me@mail.example', self.click('The device has to approve it'))
        self.picture('key-contact')
        self.choose('Give it', 'Plug it in')
        # a link that was followed instead
        self.browser.open('http://127.0.0.1:%d/authorize?x' % self.plain_port)
        self.click('Go back one page')

    def test_the_way_back_from_a_phone(self):
        """The app there opens the return address with the answer behind the "#", and the page does the rest."""
        server, site = self.shop_with_keys()
        self.browser.open(site.base + '/')
        self.page_says('Sign in')
        links = json.loads(self.browser.in_page('JSON.stringify([...document.links].map(a => a.href))'))
        (link,) = [x for x in links if x.startswith('allodialkey:') and 'action=signin' in x]
        q = dict(urllib.parse.parse_qsl(link.partition('?')[2]))
        body = SoftwareHolder([SEED]).signin({'context': q['context'], 'challenge': q['challenge']}, site.rec.context)
        answer = q['return'] + '#body=' + urllib.parse.quote(json.dumps(body), safe='')
        self.browser.open(answer)
        self.page_says('Your account')
        self.assertEqual(self.browser.in_page('location.href'), site.base + '/account')
        self.browser.open(q['return'])
        self.page_says('There is no answer of your key here')
        self.browser.open(answer)           # as from the history
        self.page_says('Refused')
        self.assertNotIn('#', self.browser.in_page('location.href'))

    def test_a_key_for_a_program(self):
        """The app's own page (docs/PROTOCOL.md section 12).  The browser brings the answer, and the program's server is sent none of it."""
        server, port = serve(suffix='')
        app = holder_app.make_app_server(holder_app.software_app(E.T.MNEMONIC), 0)
        threading.Thread(target=app.serve_forever, daemon=True).start()
        for s in (server, app):
            self.addCleanup(s.server_close)
            self.addCleanup(s.shutdown)
        asked, real = [], Handler.do_GET
        back = f'http://127.0.0.1:{port}/'
        with mock.patch.object(Handler, 'do_GET', lambda h: (asked.append((h.path, h.headers.get('Referer', ''))), real(h))):
            self.browser.open(f'http://127.0.0.1:{app.server_address[1]}/authorize?' + E.query(back=back, earlier='0'))
            self.until_page('document.querySelector("button") && document.querySelector("button").textContent', 'Approve')
            self.browser.in_page('document.querySelector("button").click()')
            self.until_page('location.origin + "/"', back)
            answer = self.browser.in_page('location.hash').removeprefix('#allodial-key=')
        self.assertEqual(N.open_answer(E.SECRET, E.PROGRAM, bytes.fromhex(answer)), [(0, E.own_key(E.PROGRAM))])
        self.assertIn('/', [path for path, _ in asked])
        self.assertNotIn(answer[:16], str(asked))

    def until_page(self, code, want, seconds=15):
        end, got = time.monotonic() + seconds, None
        while time.monotonic() < end:
            with contextlib.suppress(RuntimeError):         # while it goes from one page to the next
                got = self.browser.in_page(code)
                if got == want:
                    return
            time.sleep(0.1)
        self.fail(f'{got!r}, not {want!r}')

    def test_a_page_that_asks_for_another_site(self):
        self.shop_with_keys()
        self.open(self.url('/asks', 'evil.example'))
        self.assertIn('evil.example', self.click('Use your key here?'))
        self.choose('Sign in with the key', 'another site')
        self.picture('key-another')
        self.assertIsNone(self.browser.in_page('window.caught ?? null'))
        self.choose_password()

    def choose_password(self):
        self.click('Use your key here?')
        self.choose('Use a password', 'Not in the list')

    def test_a_framework_notices(self):
        self.open(self.url('/tracked'))
        self.click('Filled in')
        self.assertEqual(self.browser.in_page('window.state'),
                         {'user': 'me@mail.example', 'pass': everyday('shop.example')})

    def test_a_field_that_opens_when_it_is_entered(self):
        self.open(self.url('/readonly'))
        self.click('Filled in')
        self.assertEqual(self.values()['pass'], everyday('shop.example'))

    def test_below_the_site_and_other_ways_to_write_it(self):
        for host in ('www.shop.example', 'accounts.shop.example', 'shop.example.', 'SHOP.example'):
            self.browser.open(self.url('/login', host))
            self.browser.click()
            self.until('Filled in')
            self.assertEqual(self.values()['pass'], everyday('shop.example'), host)
        self.open(self.url('/shadow'))
        self.click('Filled in')
        self.assertEqual(self.browser.in_page('[...h.shadowRoot.querySelectorAll("input")].map(e => e.value)'),
                         ['me@mail.example', everyday('shop.example')])

    def test_a_false_site_gets_nothing(self):
        for host in ('shop.example.evil.example', 'evilshop.example', 'sh0p.example', 'xn--shp-ted.example', 'example'):
            self.open(self.url('/login', host))
            text = self.click('Not in the list')
            self.assertIn(self.url('', host), text)
            self.assertEqual('xn--.' in text, host.startswith('xn--'))
            self.assertEqual(set(self.values().values()), {''}, host)
        self.browser.open(self.url('/lie', 'evil.example'))
        self.assertIn('evil.example', self.click('Not in the list'))
        self.picture('not-in-the-list')
        self.assertIsNone(self.browser.in_page('window.caught ?? null'))

    def test_the_page_cannot_get_between(self):
        self.browser.open(self.url('/lie'))
        self.click('Filled in')
        self.assertIsNone(self.browser.in_page('window.caught ?? null'))
        self.assertEqual(self.values()['pass'], everyday('shop.example'))
        self.assertEqual(self.browser.in_page('typeof window.chrome?.runtime?.id'), 'undefined')

    def test_only_https(self):
        self.open(f'http://shop.example:{self.plain_port}/login')
        self.click('only at an https address')
        self.assertEqual(self.values()['pass'], '')
        self.browser.open('about:blank')
        self.click('only at an https address')
        self.picture('no-address')
        self.sites.add('localhost', now())
        self.save()
        self.open(f'http://localhost:{self.plain_port}/login')
        self.click('Filled in')
        self.assertEqual(self.values(), {'q': '', 'user': '', 'pass': everyday('localhost'), 'note': ''})

    def test_never_in_a_frame(self):
        self.open(self.url('/frame'))
        time.sleep(0.5)
        self.click('another page inside it')
        self.picture('frame')
        self.open(self.url('/'))
        self.click('No sign-in field here')
        self.open(self.url('/sandbox'))
        self.click('keeps it apart')
        with contextlib.suppress(RuntimeError):
            self.assertEqual(self.values()['pass'], '')

    def test_fields_nobody_sees(self):
        self.open(self.url('/hidden'))
        self.click('Only the name')
        self.assertEqual(self.values(), dict.fromkeys('abcde', '') | {'user': 'me@mail.example'})

    def test_a_page_that_changes_while_it_is_filled(self):
        for path in ('/swap', '/swap3'):
            self.open(self.url(path))
            self.click('Not all of it was filled in')
            self.assertEqual(self.values()['pass'], '', path)
        self.open(self.url('/swap2'))
        self.click('Not all of it was filled in')
        self.assertEqual(self.values()['p2'], '')
        self.open(self.url('/leave'))
        self.browser.click()
        time.sleep(1.5)
        self.assertEqual(self.browser.in_page('location.host'), 'evil.example' + self.browser.suffix)
        self.assertEqual(set(self.values().values()), {''})

    def test_the_page_moves_on_while_the_device_is_asked(self):
        self.fake_device()
        self.sites.add('bank.example', now(), 'me', S.DEVICE)
        self.save()
        for path in ('https://evil.example%s/login' % self.browser.suffix, self.url('/login', 'bank.example')):
            self.flag('slow')
            self.open(self.url('/login', 'bank.example'))
            self.assertIn('It shows bank.example', self.click('Look at the device'))
            self.picture('device')
            self.browser.in_page(f'void setTimeout(() => {{ location = {json.dumps(path)} }})')
            if 'bank' in path:
                self.browser.in_page('void setTimeout(() => location.reload())')
            time.sleep(1)
            os.unlink(os.path.join(self.home, 'slow'))
            time.sleep(1)
            if 'evil' in path or self.name in CHROMIUM:       # Firefox is held to the address, not to one document
                self.assertEqual(set(self.values().values()), {''}, path)

    def test_name_first(self):
        self.open(self.url('/name'))
        self.click('Only the name')
        self.assertEqual(self.values()['email'], 'me@mail.example')

    def test_a_new_account_and_a_short_field(self):
        self.open(self.url('/new'))
        self.click('Filled in')
        self.assertEqual(self.values(), {'email': 'me@mail.example', 'p1': everyday('shop.example'),
                                         'p2': everyday('shop.example')})
        self.open(self.url('/short'))
        self.click('no more than 12 characters')
        self.picture('short')
        self.assertEqual(self.values(), {'user': '', 'pass': ''})

    def test_changing_it(self):
        self.open(self.url('/change'))
        self.click('Only the password the site has now')
        self.assertEqual(self.values(), {'nick': 'Bo', 'old_password': everyday('shop.example'), 'new_password': '',
                                         'confirm': ''})
        self.sites.change(self.shop, now())
        self.save()
        self.open(self.url('/change'))
        self.click('being changed')
        self.picture('changing-both')
        self.choose('Fill in the old and the new one', 'Filled in')
        new = everyday('shop.example', 1)
        self.assertEqual(self.values(), {'nick': 'Bo', 'old_password': everyday('shop.example'), 'new_password': new,
                                         'confirm': new})
        for button, number in (('The old one', 0), ('The new one', 1)):
            self.open(self.url('/login'))
            self.click('Which one does this page want?')
            self.picture('changing')
            self.choose(button, 'Filled in')
            self.assertEqual(self.values()['pass'], everyday('shop.example', number))

    def test_two_accounts(self):
        self.sites.add('shop.example', now(), 'work@mail.example')
        self.save()
        self.open(self.url('/login'))
        self.click('Which account?')
        self.picture('accounts')
        self.choose('work@', 'Filled in')
        self.assertEqual((self.values()['user'], self.values()['pass']),
                         ('work@mail.example', everyday('shop.example', 1)))

    def test_adding_a_site(self):
        self.open(self.url('/new', 'www.new.example'))
        self.assertIn(self.url('', 'www.new.example'), self.click('Not in the list'))
        self.browser.in_popup('document.querySelector("input[type=text]").value = "me"')
        self.choose('Add new.example', 'is in the list')
        self.picture('added')
        self.assertEqual(self.values()['p1'], '')
        self.click('Filled in')
        self.assertEqual(self.values()['p1'], everyday('new.example'))
        kept = S.Sites.open(S.read(self.home), [BRANCH], 0, 0).shown()
        self.assertEqual([(e['site'], e['login']) for e in kept],
                         [('new.example', 'me'), ('shop.example', 'me@mail.example')])

    def test_device_only(self):
        self.fake_device()
        self.sites.add('bank.example', now(), 'me', S.DEVICE)
        self.save()
        self.open(self.url('/login', 'bank.example'))
        self.flag('LOCKED')
        self.click('Filled in')
        self.assertEqual(self.values()['pass'], device('bank.example'))
        for flag, said in (('busy', 'Another program is using the device'), ('refuse', 'Stopped on the device')):
            self.open(self.url('/login', 'bank.example'))
            self.flag(flag)
            self.click(said)
            self.picture(flag)
            os.unlink(os.path.join(self.home, flag))
            self.assertEqual(self.values()['pass'], '')

    def test_without_the_helper(self):
        for path, said in ((self.manifest, 'not connected to the app yet'), (self.program, 'install command once')):
            os.rename(path, path + '.away')
            try:
                self.open(self.url('/login'))
                self.click(said)
            finally:
                os.rename(path + '.away', path)
        self.picture('no-helper')


class WithPasskeys(Setup):
    """The extension for passkeys, asked by a page as sites do it, and checked as strictly (test_browser.Site)."""
    more = {'extension': install.PASSKEYS}

    def setUp(self):
        super().setUp()
        self.fake_device()
        self.set_off(False)
        self.browser.close_popup()
        self.worker('noes.clear()')
        self.site = Site(self.url(''))
        self.open(self.url('/'))

    def worker(self, code):
        """In the extension itself, which the browser may have put to sleep."""
        end = time.monotonic() + 10
        while time.monotonic() < end:
            found = [t for t in self.browser.targets('service_worker') if self.browser.id in t['url']]
            if found:
                session = self.browser.attach(found[0]['targetId'])
                if self.browser.evaluate(session, 'Boolean(globalThis.settle && chrome.storage)'):      # it has started
                    return self.browser.evaluate(session, code)
            time.sleep(0.1)
        self.fail('the extension does not run')

    def set_off(self, off):
        self.worker(f'chrome.storage.local.set({{off: {json.dumps(off)}}}).then(() => chrome.alarms.clear("back"))'
                    '.then(settle)')

    def ask(self, code):
        """Let the page ask, and go on: its answer is in the page later."""
        self.browser.in_page('window.out = null, void (%s).then(c => { window.kept = c; out = c.toJSON() }, '
                             'e => { out = e.name + ": " + e.message })' % code)

    def create(self, user='AQI', name='me@mail.example', site='shop.example', more=None):
        options = {'rp': {'id': site, 'name': 'The shop'}, 'user': {'id': user, 'name': name, 'displayName': 'Me'},
                   'challenge': self.site.challenge(), 'pubKeyCredParams': [{'type': 'public-key', 'alg': a} for a in (-257, -7)],
                   'authenticatorSelection': {'residentKey': 'required', 'userVerification': 'required'}, **(more or {})}
        self.ask('navigator.credentials.create({publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(%s)})'
                 % json.dumps(options))

    def get(self, ids=(), site='shop.example', more=None):
        options = {'rpId': site, 'challenge': self.site.challenge(), 'userVerification': 'required',
                   'allowCredentials': [{'type': 'public-key', 'id': i} for i in ids], **(more or {})}
        self.ask('navigator.credentials.get({publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(%s)})'
                 % json.dumps(options))

    def out(self, seconds=15):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if (out := self.browser.in_page('window.out')) is not None:
                return out
            time.sleep(0.05)
        self.fail('the page got no answer; the window says ' + repr(self.browser.in_popup('document.body.innerText')))

    def gone(self):
        end = time.monotonic() + 5
        while self.browser.in_popup('document.title') and time.monotonic() < end:
            time.sleep(0.05)
        self.assertIsNone(self.browser.in_popup('document.title'))

    def make(self, **kw):
        self.create(**kw)
        out = self.out()
        self.assertIsInstance(out, dict, out)
        self.site.made(out)
        self.gone()
        return out['id']

    def test_make_one_and_sign_in(self):
        self.flag('slow')
        self.create(more={'extensions': {'credProps': True}})
        text = self.until('Make a passkey?')
        for said in 'shop.example', 'Account name from the page: me@mail.example', 'Approve it there':
            self.assertIn(said, text)
        self.picture('passkey-make')
        os.unlink(os.path.join(self.home, 'slow'))
        out = self.out()
        self.site.made(out)
        self.assertEqual(out['clientExtensionResults'], {'credProps': {'rk': True}})
        # the browser reads the same key out of it
        self.assertEqual(self.browser.in_page('btoa(String.fromCharCode(...new Uint8Array(kept.response.getPublicKey())))'),
                         base64.b64encode(base64.urlsafe_b64decode(out['response']['publicKey'] + '==')).decode())
        self.gone()
        for ids in ([], [out['id']], ['AAAA', out['id']]):
            self.get(ids)
            self.assertEqual(self.site.signs_in(self.out()), b'\x01\x02')
            self.gone()
        self.assertEqual(self.browser.in_page('PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()'), True)

    def test_which_account(self):
        ids = [self.make(user=u, name=n) for u, n in (('AQ', 'work'), ('Ag', 'home'))]
        self.get()
        self.assertLess((text := self.until('Which account?')).index('home'), text.index('work'))
        self.picture('passkey-which')
        self.browser.in_popup('[...document.querySelectorAll("button")].find(b => b.textContent === "work").click()')
        self.assertEqual(self.site.signs_in(self.out()), b'\x01')
        self.gone()
        # one more for an account that has one
        self.create(user='Ag', more={'excludeCredentials': [{'type': 'public-key', 'id': i} for i in ids]})
        self.until('Already there')
        self.picture('passkey-have')
        self.assertIsNone(self.browser.in_page('window.out'))       # not before the person has seen it
        self.browser.in_popup('document.querySelector("button").click()')
        self.assertIn('InvalidStateError', self.out())

    def test_another_site_gets_nothing(self):
        self.make()
        self.open(self.url('/', 'evil.example'))
        for ask in self.create, self.get:       # the browser itself says no
            ask()
            self.assertIn('SecurityError', self.out())
        self.get(site='evil.example')
        self.assertNotIn('me@mail.example', self.until('No passkey in the list'))
        self.browser.close_popup()
        self.assertIn('NotAllowedError', self.out())
        # a page that says it is another
        self.worker('noes.clear()')
        forged = {'extensions': {'remoteDesktopClientOverride': {'origin': 'https://shop.example', 'sameOriginWithAncestors': True}}}
        self.get(site='evil.example', more=forged)
        end, said = time.monotonic() + 15, None
        while not said and time.monotonic() < end:
            said = self.browser.in_page('window.out') or self.browser.in_popup('document.querySelector(".address")?.textContent')
        self.assertEqual(said, 'evil.example')

    def test_a_no(self):
        for name, close in (('slow', True), ('refuse', False)):
            self.flag(name)
            self.create()
            self.until('That did not work' if not close else 'Make a passkey?')
            if close:
                self.assertIsNone(self.browser.in_page('window.out'))
                self.browser.close_popup()
            else:
                self.picture('passkey-error')
            self.assertEqual(self.out(), 'NotAllowedError: ' + NOT_ALLOWED)
            os.unlink(os.path.join(self.home, name))
            self.worker('noes.clear()')
        self.make()         # and a window that still says so is in nobody's way

    def test_a_kind_that_is_not_made_here(self):
        """The page is told no more than by a browser without the extension, and not before somebody closed the window."""
        self.create(more={'pubKeyCredParams': [{'type': 'public-key', 'alg': -257}]})
        self.until('does not make')
        self.assertIsNone(self.browser.in_page('window.out'))
        self.browser.close_popup()
        self.assertEqual(self.out(), 'NotAllowedError: ' + NOT_ALLOWED)

    def test_the_page_gives_up(self):
        self.flag('slow')
        self.browser.in_page('window.stop = new AbortController()')
        self.ask('navigator.credentials.get({signal: stop.signal, publicKey: PublicKeyCredential.parseRequestOptionsFromJSON('
                 '{challenge: "AAAA", rpId: "shop.example"})})')
        self.until('No passkey in the list')
        self.browser.in_page('stop.abort()')
        self.assertIn('AbortError', self.out())
        self.gone()

    def test_one_from_elsewhere(self):
        made = self.make()
        self.sites = S.Sites()
        self.save()
        self.get([made])
        self.until('No passkey in the list')
        self.picture('passkey-none')
        self.browser.in_popup('document.querySelector("button").click()')
        self.site.signs_in(self.out())
        self.gone()
        self.get(['AAAA'])
        self.assertNotIn('Ask the device', self.until('none here that this site knows'))

    def test_something_else(self):
        self.get()
        self.until('No passkey in the list')
        self.browser.in_popup('[...document.querySelectorAll("button")].at(-1).click()')
        self.assertIn('NotAllowedError', self.out())
        self.until('Now ask again')
        self.picture('passkey-aside')
        self.assertEqual(self.worker('chrome.action.getBadgeText({})'), '\u2026')
        self.browser.close_popup()
        self.get(more={'timeout': 10000})       # the browser itself is asked now, and no window of ours opens
        time.sleep(1.5)
        self.assertIsNone(self.browser.in_popup('document.title'))
        self.browser.click()        # and back
        self.open(self.url('/'))
        self.make()
        self.browser.click()        # off
        time.sleep(0.5)
        self.assertEqual(self.worker('chrome.action.getBadgeText({})'), 'off')

    def test_after_the_browser_put_it_to_sleep(self):
        made = self.make()
        for _ in range(2):
            for t in self.browser.targets('service_worker'):
                self.browser.call('Target.closeTarget', targetId=t['targetId'])
            end = time.monotonic() + 10
            while self.browser.targets('service_worker') and time.monotonic() < end:
                time.sleep(0.1)
            self.assertEqual(self.browser.targets('service_worker'), [])
            self.get([made])
            self.site.signs_in(self.out())
            self.gone()

    def test_two_at_once(self):
        self.flag('slow')
        self.create()
        self.until('Make a passkey?')
        self.worker('begin({requestId: 99, requestDetailsJson: "{}"}, false)')
        self.assertIn('shop.example', self.until('Make a passkey?'))
        os.unlink(os.path.join(self.home, 'slow'))
        self.site.made(self.out())

    def behind(self, path, host):
        """A page in another tab."""
        b = self.browser
        there = b.call('Target.createTarget', url=self.url(path, host), background=True)['targetId']

        def gone():
            with contextlib.suppress(RuntimeError):
                b.call('Target.closeTarget', targetId=there)
        self.addCleanup(gone)
        self.until('evil.example')
        b.call('Target.activateTarget', targetId=b.tab)
        return gone

    def press(self, text):
        self.browser.in_popup('[...document.querySelectorAll("button")].find(b => b.textContent === %s).click()' % json.dumps(text))
        self.browser.popup = None

    def test_a_page_that_asks_all_the_time(self):
        """In another tab.  It keeps nobody else from signing in, and a no holds for longer each time."""
        for path, host in ('/again', 'evil.example'), ('/many', 'x1.evil.example'):
            with self.subTest(path):
                self.worker('noes.clear()')
                gone = self.behind(path, host)
                for user in 'AQM', 'AQQ':
                    self.create(user=user)
                    self.until('another tab asks too')
                    self.picture('passkey-two')
                    self.press('shop.example')
                    self.site.made(self.out())
                    self.until('evil.example')
                self.browser.close_popup()
                time.sleep(4)
                self.assertIsNone(self.browser.in_popup('document.title'))
                self.assertEqual(self.worker("[...noes.keys()]"), ['evil.example'])
                self.make()
                gone()
                time.sleep(0.5)

    def test_a_page_that_takes_it_back_all_the_time(self):
        self.worker('void (globalThis.made = 0, chrome.windows.onCreated.addListener(() => { made++ }))')
        self.behind('/flash', 'evil.example')
        time.sleep(15)
        self.assertLess(self.worker('made'), 6)

    def test_the_other_page_gives_up_first(self):
        self.behind('/flash', 'evil.example')
        self.flag('slow')
        self.create()
        self.assertIn('shop.example', self.until('Make a passkey?'))
        os.unlink(os.path.join(self.home, 'slow'))
        self.site.made(self.out())

    def test_whose_page_it_is(self):
        """By the long list of names that anybody can have a page below, the one address.py goes by"""
        for name, want in {'a.b.evil.example': 'evil.example', 'x1.abc.example': 'abc.example', 'www.ab.io': 'ab.io', 'me.github.io': 'me.github.io',
                           'x.me.github.io': 'me.github.io', 'www.shop.co.uk': 'shop.co.uk', 'a.shop.com.pl': 'shop.com.pl', 'a.b.shop.ck': 'b.shop.ck',
                           'x.www.ck': 'www.ck', 'a.xn--55qx5d.cn': 'a.xn--55qx5d.cn', '127.0.0.1': '127.0.0.1', 'localhost': 'localhost'}.items():
            self.assertEqual(self.worker(f"ready.then(() => owner('https://{name}:8443'))"), want, name)
        self.assertGreater(self.worker('ready.then(() => shared.size)'), 5000)

    def test_trying_again_after_a_no(self):
        self.flag('slow')
        self.create()
        self.until('Make a passkey?')
        self.browser.close_popup()
        self.out()
        os.unlink(os.path.join(self.home, 'slow'))
        self.create()
        time.sleep(1)
        self.assertEqual((self.browser.in_page('window.out'), self.browser.in_popup('document.title')), (None, None))
        self.site.made(self.out())
        self.assertEqual(self.worker('noes.size'), 0)
        # and after many the page hears nothing at once either, also from an extension that was stopped meanwhile
        self.worker("saidNo('https://shop.example', 5)")
        for t in self.browser.targets('service_worker'):
            self.browser.call('Target.closeTarget', targetId=t['targetId'])
        self.create()
        time.sleep(4)
        self.assertEqual((self.browser.in_page('window.out'), self.browser.in_popup('document.title')), (None, None))
        self.assertEqual(self.out(20), 'NotAllowedError: ' + NOT_ALLOWED)

    def test_a_window_that_is_left_open(self):
        """The browser would stop the extension after half a minute, and the page would hear nothing any more."""
        self.create(more={'pubKeyCredParams': [{'type': 'public-key', 'alg': -257}], 'timeout': 600000})
        self.until('does not make')
        self.browser.let_go('service_worker')
        time.sleep(45)
        self.browser.close_popup()
        self.assertEqual(self.out(), 'NotAllowedError: ' + NOT_ALLOWED)

    def test_not_connected(self):
        self.helper('#!/bin/sh\nexit 1\n')
        self.create()
        self.until('has stopped')
        self.browser.close_popup()
        self.assertEqual(self.out(), 'NotAllowedError: ' + NOT_ALLOWED)


class PasskeysInBrave(WithPasskeys, unittest.TestCase):
    name = 'brave'


class PasskeysInChrome(WithPasskeys, unittest.TestCase):
    name = 'chrome'


class PasskeysInChromium(WithPasskeys, unittest.TestCase):
    name = 'chromium'


class Brave(Common, unittest.TestCase):
    name = 'brave'


class Chrome(Common, unittest.TestCase):
    name = 'chrome'


class ChromiumItself(Common, unittest.TestCase):
    name = 'chromium'


class InFirefox(Common, unittest.TestCase):
    name = 'firefox'


@unittest.skipUnless(os.environ.get('TORBROWSER') and os.environ.get('TOR'), 'TORBROWSER and TOR are not set')
class InTorBrowser(Common, unittest.TestCase):
    locals().update({k: None for k in dir(Common) if k.startswith('test_')})
    name = 'tor-browser'

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.addClassCleanup(tmp.cleanup)
        folder = os.path.expanduser(os.environ['TORBROWSER'])
        cls.tmp, cls.home = tmp.name, os.path.join(tmp.name, '.local', 'share', 'allodial-key')
        manifest = install._in_tor(folder)
        if os.path.exists(manifest):
            raise unittest.SkipTest('this Tor Browser is connected to the app of the person here')

        def command(what):
            return subprocess.run([sys.executable, '-m', 'browser', what, '--store', 'files', '--tor-browser', folder], cwd=HOST,
                                  capture_output=True, text=True, env=surroundings(cls.tmp), check=True)
        command('install')
        cls.addClassCleanup(command, 'uninstall')
        with open(os.path.join(cls.home, install.PROGRAM)) as f:
            cls.real_program = f.read()
        cls.program = os.path.join(cls.home, install.PROGRAM)
        cls.browser = TorBrowser(os.path.join(folder, 'Browser', 'firefox'), cls.tmp, '', 443)
        cls.addClassCleanup(cls.browser.stop)

    def onion(self, port) -> str:
        """An onion address for a port here."""
        d = os.path.join(self.tmp, 'tor')
        os.makedirs(d, mode=0o700)
        with open(d + '/torrc', 'w') as f:
            f.write(f'DataDirectory {d}/data\nSocksPort 0\nHiddenServiceDir {d}/site\n'
                    f'HiddenServicePort 443 127.0.0.1:{port}\n')
        tor = subprocess.Popen([os.environ['TOR'], '-f', d + '/torrc'], stdout=subprocess.DEVNULL)
        self.addCleanup(tor.wait)
        self.addCleanup(tor.kill)
        end = time.monotonic() + 30
        while not os.path.exists(d + '/site/hostname'):
            self.assertLess(time.monotonic(), end)
            time.sleep(0.1)
        with open(d + '/site/hostname') as f:
            return f.read().strip()

    def test_sign_in_with_the_key(self):
        with socket.create_server(('127.0.0.1', 0)) as s:
            port = s.getsockname()[1]
        name = self.onion(port)
        server, site = self.shop_with_keys(port=port, context=name)
        cert = os.path.join(self.tmp, 'cert.pem')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', cert, '-out', cert + '.crt',
                        '-days', '2', '-subj', '/CN=onion'], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert + '.crt', cert)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        self.browser.connect()
        self.page_says('Sign in with your key', 240, f'https://{name}/')        # it takes a while to be found
        self.signs_in(site)
        self.sites.add(name, now(), 'me@mail.example')
        self.save()
        self.browser.in_page('void (document.body.innerHTML = %s)' % json.dumps(SIGN_IN))
        self.click('Filled in')
        self.assertEqual(self.values()['pass'], everyday(name))
        # the link itself leads nowhere here, and the extension says so
        self.browser.open('http://127.0.0.1:47119/authorize?x')
        self.click('Go back one page')


if __name__ == '__main__':
    unittest.main()
