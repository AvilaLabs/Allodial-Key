"""The macOS keychain as a secret store (secret_store.py), through Security.framework: generic passwords whose service
is 'allodial-key', and no others."""

import ctypes
from ctypes import c_int32, c_long, c_uint32, c_void_p

from .secret_store import APPLICATION, HINT, KINDS, SecretStoreError, check_kind_name

FRAMEWORKS = '/System/Library/Frameworks/{0}.framework/{0}'
UTF8 = 0x08000100
NOT_FOUND, DUPLICATE = -25300, -25299


class _Request:
    """One request, and the CoreFoundation values made for it, which are let go at its end."""
    cf = sec = None

    def __init__(self):
        if not _Request.sec:
            self._load()
        self._made = []

    @classmethod
    def _load(cls):
        cf, sec = (ctypes.CDLL(FRAMEWORKS.format(n)) for n in ('CoreFoundation', 'Security'))
        p = c_void_p
        for lib, name, res, *args in (
                (cf, 'CFRelease', None, p), (cf, 'CFStringCreateWithCString', p, p, ctypes.c_char_p, c_uint32),
                (cf, 'CFStringGetCString', ctypes.c_ubyte, p, p, c_long, c_uint32),
                (cf, 'CFDataCreate', p, p, ctypes.c_char_p, c_long), (cf, 'CFDataGetLength', c_long, p),
                (cf, 'CFDataGetBytePtr', p, p), (cf, 'CFDictionaryCreate', p, p, p, p, c_long, p, p),
                (cf, 'CFDictionaryGetValue', p, p, p), (cf, 'CFArrayCreate', p, p, p, c_long, p),
                (cf, 'CFArrayGetCount', c_long, p), (cf, 'CFArrayGetValueAtIndex', p, p, c_long),
                (sec, 'SecItemCopyMatching', c_int32, p, p), (sec, 'SecItemAdd', c_int32, p, p),
                (sec, 'SecItemUpdate', c_int32, p, p), (sec, 'SecItemDelete', c_int32, p),
                (sec, 'SecCopyErrorMessageString', p, c_int32, p)):
            f = getattr(lib, name)
            f.restype, f.argtypes = res, args
        cls.cf, cls.sec = cf, sec

    def __enter__(self):
        return self

    def __exit__(self, *a):
        for ref in self._made:
            self.cf.CFRelease(ref)

    def keep(self, ref) -> int:
        if not ref:
            raise SecretStoreError('the keychain could not be asked')
        self._made.append(ref)
        return ref

    def const(self, name: str) -> int:
        return c_void_p.in_dll(self.cf if name.startswith('kCF') else self.sec, name).value

    def array(self, ref) -> int:
        return self.keep(self.cf.CFArrayCreate(None, (c_void_p * 1)(ref), 1, self._calls('kCFTypeArrayCallBacks')))

    def dictionary(self, **items) -> int:
        """By the names of the constants; text and bytes are made into theirs, and anything else is one already."""
        n = len(items)
        values = [self.keep(self.cf.CFStringCreateWithCString(None, v.encode(), UTF8)) if isinstance(v, str) else
                  self.keep(self.cf.CFDataCreate(None, v, len(v))) if isinstance(v, bytes) else v
                  for v in items.values()]
        return self.keep(self.cf.CFDictionaryCreate(
            None, (c_void_p * n)(*map(self.const, items)), (c_void_p * n)(*values), n,
            self._calls('kCFTypeDictionaryKeyCallBacks'), self._calls('kCFTypeDictionaryValueCallBacks')))

    def _calls(self, name: str) -> int:
        return ctypes.addressof(ctypes.c_byte.in_dll(self.cf, name))

    def text(self, ref) -> str:
        buf = ctypes.create_string_buffer(1024)
        return buf.value.decode() if ref and self.cf.CFStringGetCString(ref, buf, len(buf), UTF8) else ''

    def must(self, status: int):
        if status:
            why = self.sec.SecCopyErrorMessageString(status, None)
            why = self.text(why and self.keep(why)) or 'error'
            raise SecretStoreError(f'the keychain refused: {why} ({status}); {HINT}')

    def find(self, query):
        """What SecItemCopyMatching gives, or None."""
        out = c_void_p()
        status = self.sec.SecItemCopyMatching(query, ctypes.byref(out))
        if status == NOT_FOUND:
            return None
        self.must(status)
        return self.keep(out.value)


class KeychainStore:
    """The person's own keychain, which is open while they are logged in, or for the tests another one."""

    def __init__(self, application: str = APPLICATION, keychain=None):
        self.application, self.keychain = application, keychain

    def describe(self) -> str:
        return 'the login keychain'

    def _which(self, r: _Request, kind: str, name: str = None) -> dict:
        d = {'kSecClass': r.const('kSecClassGenericPassword'), 'kSecAttrService': self.application}
        if name is not None:
            d['kSecAttrAccount'] = f'{kind}/{name}'
        if self.keychain:
            d['kSecMatchSearchList'] = r.array(self.keychain)
        return d

    def get(self, kind: str, name: str):
        check_kind_name(kind, name)
        with _Request() as r:
            data = r.find(r.dictionary(**self._which(r, kind, name), kSecReturnData=r.const('kCFBooleanTrue')))
            return None if data is None else ctypes.string_at(r.cf.CFDataGetBytePtr(data), r.cf.CFDataGetLength(data))

    def put(self, kind: str, name: str, data: bytes):
        """Store, then read the value back and compare: raises unless the keychain returns the same bytes."""
        check_kind_name(kind, name)
        data = bytes(data)
        with _Request() as r:
            new = {k: v for k, v in self._which(r, kind, name).items() if k != 'kSecMatchSearchList'}
            if self.keychain:
                new['kSecUseKeychain'] = self.keychain
            status = r.sec.SecItemAdd(r.dictionary(**new, kSecValueData=data, kSecAttrLabel=(
                f'Allodial Key everyday key (wallet {name})' if kind == 'everyday' else
                f'Allodial Key holder secret {name[:8]}')), None)
            if status == DUPLICATE:
                status = r.sec.SecItemUpdate(r.dictionary(**self._which(r, kind, name)),
                                             r.dictionary(kSecValueData=data))
            r.must(status)
        if self.get(kind, name) != data:
            raise SecretStoreError(f'the keychain did not keep the {kind} secret {name} exactly (read-back differs); '
                                   f'{HINT}')

    def delete(self, kind: str, name: str):
        check_kind_name(kind, name)
        with _Request() as r:
            status = r.sec.SecItemDelete(r.dictionary(**self._which(r, kind, name)))
            if status != NOT_FOUND:
                r.must(status)

    def names(self, kind: str) -> list:
        if kind not in KINDS:
            raise SecretStoreError(f'unknown kind {kind!r}')
        with _Request() as r:
            found = r.find(r.dictionary(**self._which(r, kind), kSecMatchLimit=r.const('kSecMatchLimitAll'),
                                        kSecReturnAttributes=r.const('kCFBooleanTrue')))
            if found is None:
                return []
            items = [r.cf.CFArrayGetValueAtIndex(found, i) for i in range(r.cf.CFArrayGetCount(found))]
            accounts = [r.text(r.cf.CFDictionaryGetValue(i, r.const('kSecAttrAccount'))) for i in items]
        return sorted(a.partition('/')[2] for a in accounts if a.partition('/')[0] == kind)
