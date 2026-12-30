# Locked files

Allodial Suite encrypts the files in Drive with a key it gets from the app ([PROTOCOL.md](PROTOCOL.md)
section 12). While Drive is open that key is in the computer's memory, so whoever controls the
computer can read every file. You can lock a file further. It's then encrypted with a second key that
Drive doesn't have, and you approve it on the device each time you open the file.

Drive does the encrypting. The device only makes the key, one file at a time.

The code is `authority_lock_key` in `main/authority.c`, `host/authority/locks.py` and
`host/authority/asking.py`.


## 1. The key

```
m / P' / w' / 6' / h0' / h1' / h2' / h3'        k, one for each seed

h   = TH("authority/v0/lock/file", len(name) || name || id || len(label) || label)
hi  = be32(h[4i..4i+3]) & 0x7fffffff
key = TH("authority/v0/lock/key", k) with one seed,
      TH("authority/v0/lock/key", TH("authority/v0/lock/multi", k1 || ... || kn)) with several
```

- `name` is the program that has the file, here `program:allodial-suite`. The length in front is one
  byte.
- `id` is 16 random bytes that Drive makes when you lock the file and keeps next to it.
- `label` is what the device shows you, usually the file's name when you locked it. It's 1 to 60
  printable ASCII characters, with no space at either end and no two together. Drive keeps it with the
  file, and it doesn't change if you rename the file.

The label is in the path because the computer sends it. If malware asked for the key of your tax
return and had the device show "Shopping list", it would get a key that opens nothing.

The branch is hardened and nothing on it leaves the device but these keys. One file's key says nothing
about any other file's, or about the seed.


## 2. What the device shows

    authority_get_lock {wallet, name, id, label, seeds, old} -> {key}

You see the name of the program, the label on as many pages as it needs, and "This computer can then
open the file. Give the key?" It asks every time.

If you have several seeds, all of them go into the key. `seeds` is how many there were when you locked
the file, for one you locked before you added a seed. `old` asks for the key from before a seed was
replaced. The device shows both.


## 3. How Drive asks for it

It's a link to the app like the one in [PROTOCOL.md](PROTOCOL.md) section 13, with the same `to`,
`return`, `time`, `random` and `proof`. So it counts for two minutes and once, and only if it comes
from the program that has the encryption key.

`http://127.0.0.1:47110/authorize?action=lock&context=program:allodial-suite&to=<public key>&return=<address>&id=<32 hex digits>&label=<sealed label>&time=<seconds>&random=<32 hex digits>&proof=<64 hex digits>`

`seeds=<number>` and `old=1` can go in front of the proof. When you lock a file they're left out, and
the answer says how many seeds there were. The label is sealed, because the browser keeps addresses in
its history.

    label = nonce || ChaCha20-Poly1305(TH("authority/v0/lock-label", key_g), nonce, the label)

It's in base64url without padding. The nonce is 12 random bytes, and spaces after the label fill it up
to steps of 32 bytes.

The answer comes back behind `#allodial-key=` in hex, or as `denied`.

    e       = a new secret key, E = its public key
    shared  = SHA-256(compressed point e * to)
    seal    = TH("authority/v0/lock-answer", shared || to || E || h)
    answer  = E || ChaCha20-Poly1305(seal, nonce of zeros, number of seeds (1 byte) || key)

`h` is the one from section 1, so the answer for one file can't be passed off as another's.

[examples.json](examples.json) has keys, requests and answers under `locked_files`, with one seed and
with three.


## 4. Without a device

If your seed is on the computer, the app makes the same key from it. You have to type the seed's
password every time, and the app doesn't keep the seed or the key for the next file. When you move to
a device, that has a new seed, so the files you locked before still need the old one. Unlock them in
Drive and lock them again before you erase the old seed. The app reminds you, but it doesn't know
which files there are.

If the seed is on a device and you don't have the device with you, you can't open the file. The app
won't make up another key from the everyday key, because a thief who has that could make it too.


## 5. What it doesn't stop

Once you approve, the computer has the key to that file, and malware on it can read the file and keep
the key. You can't take a key back. If you think somebody has it, unlock the file and lock it again.
Drive then takes a new id, and that gives a new key. A copy of the file from before still opens with
the old key.

The device can't see what's in a file. It shows you the label the file was locked with, so if malware
was there when you locked it, the label could be wrong from the start.

Replacing the everyday key doesn't change anything here. If you replace a seed, lock the files again
while the device still has the old one.
