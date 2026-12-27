# Threats

What each kind of attacker gets, and what they do not.

The bar for the device is that of a Bitcoin hardware wallet. The computer may be hostile, and
still it must not get an owner key, nor an owner signature on anything that its owner did not
see and approve on the device's own screen.

A seed that was started on a computer, without a device, is held to no such bar. Section 3 says
what that costs.

The everyday key on a computer or phone is a hot key and is not held to that bar. What is held to
it is that losing the everyday key never reaches the owner keys, and that the owner can always
cut a lost everyday key off.

Nobody outside the project has reviewed any of this.


## 1. A stolen computer or phone

**A computer that is off or locked.** The everyday key and the secret that helps unlock the
device are in the system's keyring, encrypted with the login password. The thief has neither,
and neither does a copy or backup of the home folder. With `--store files` they are plain files
instead, readable by anyone who can read the disk.

**A computer that is unlocked, or whose password is known.** The thief gets the everyday key and
the unlock secret. They can sign in wherever that key is registered and make every everyday
password ([PASSWORDS.md](PASSWORDS.md)), until the key is replaced and the passwords are
changed.

**Either way**, some files are plain. The watch-only key shows which accounts are the owner's.
`protocol-N.json` names every place the key was used with. With an inbox, its domain and the
time and size of each message are there too. An encrypted disk is the answer to that.

**A phone** gives nothing while it is locked. What the app keeps is sealed by a key that Android
hands out only after the lock was opened. With the lock code, or the app open, a thief gets the
everyday key, the unlock secret and the list of sites.

None of these gives an owner key, the seed, the device's PIN or a device-only password.

**A computer that holds the seed itself** gives the thief the seed sealed with a password. The
password is stretched with 1.2 million rounds of PBKDF2, and a short or common one falls to
guessing all the same. A copy of the home folder made earlier keeps the sealed seed after the
app has erased it here.

**What was in memory.** While they are in use, keys and passwords are in the app's memory, which
the system may write to the disk, to its swap space or into a crash report. Nothing here prevents
that, so the disk is best encrypted.


## 2. A stolen or false device

**The device alone** refuses to check a PIN without the unlock secret from a computer or phone.
With it, three wrong PINs wipe the device. It also carries the sealed list of
sites, which shows its size in steps of 512 bytes and nothing else.

**The device and an unlocked computer together** leave the PIN as the last line.

- It holds against guessing on the device, as long as the PIN is not also the computer's.
- It does **not** hold against someone who reads the flash chip. With the unlock secret they
  can try every six-digit PIN elsewhere in about half an hour.
- Someone who can write to the flash chip can also put an earlier copy back, and with it the
  count of wrong PINs or a seed that was replaced since.
- Flash encryption and secure boot answer both. They write one-time fuses and are not turned
  on ([DESIGN.md](DESIGN.md) section 9).

**Other firmware.** Boards are open, so someone alone with the device for a few minutes can load
firmware that records the PIN and the seed the next time it is used.

**A look-alike.** A computer or phone has the device prove that it made their unlock secret, before
anybody is told to enter a PIN and before anything it says is believed. One that cannot gets
nothing, and the app says so. The secret itself is masked on the way with something only the two
of them can make. What is left:

- **A PIN typed anyway.** A false device can show the same PIN screen. The app says not to enter
  a PIN, and the person has to look there first.
- **A false device that passes everything on** to the real one, stolen, in the thief's hands. It
  passes the proof, learns the PIN as it is typed, and the real device unlocks for the thief that
  once.
- **Someone who has read the flash chip** knows what the proof is made from.
- **The first setup,** when there is nothing yet to compare with. The secret also goes over the
  cable in the clear that one time, and again when a computer is added.
- **Over QR codes** the proof is left out, since every message is two codes held up by hand. The
  secret is masked there too, but a false device that claims to be unlocked is not found out. It
  cannot leave a secret of its own here for later, since one is taken only at a setup.


## 3. Malware on the computer

It gets everything the computer has, including the everyday key and the unlock secret, and
whatever is typed. The keyring does not stop it, because any program of the same user can ask an
open keyring for an item.

It can ask the device for anything, but every owner action, every key and the everyday branch
wait for an approval on the device's own screen. These rules keep that approval honest.

- **The device writes the statements that name keys.** It composes sign-ups, seed swaps, sign-in
  chains and contact changes from its own keys and shows them in words. Free text that begins
  like one of them is refused. Malware can therefore not put a key of its own into a sign-up.
- **Numbers have ceilings.** The device signs no generation above 1023 and no sequence above
  2^20, and recognizers accept only small steps. Nothing can be pushed so high that the owner
  could not go past it. The app and the phone treat numbers from lists and files the same way.
- **An exchange stays with the connection that began it.** A message from another connection is
  refused and the exchange goes on.
- **Adding a computer costs a PIN attempt** when the PIN is wrong, as an unlock does.
- **Signatures cannot leak the seed.** The curve signature uses anti-exfil, and both sides fix the
  randomness of the hash-based one, so even dishonest firmware cannot hide a secret in either.
  Passkeys have no such protection. Their standard leaves no room for it, so there the firmware is
  trusted.
- **Secret keys are handled by libsecp256k1,** whose running time does not depend on the key.
  The desktop app does not start without it.

Malware that the device is unlocked for can also erase the sealed list it carries, put an old
one back, or write it over and over. The next sync brings back what the other computers know.
The device takes 20 new lists at once and then one every ten minutes, so the writing cannot wear
out its flash.

**With the seed on the computer** and no device, none of the above holds. Malware waits for the
password to be typed and has the seed, and with it every account for good. No screen but the
computer's own shows what is signed. The app says so before it makes such a seed and as long as
it is there.

Moving to a device ends that, for accounts that were not taken before. It is a race against
anybody who has copied the seed, because the first move counts. So the device needs words of its own, and
the app refuses one that has the same seed. An account the app does not know of does not move,
and it stays with the old words.


## 4. A breached site

The attacker gets public keys, generations, sign-in chain values that were already used, and
contact addresses. None of it signs or signs in ([PROTOCOL.md](PROTOCOL.md) section 7).


## 5. A malicious site, or someone in between

- A statement is signed for one site's name, and the holder's app sends the answer only to
  `https://<that name>/authority/v0/return/<action>`. A phishing site can ask for another
  site's sign-in, but the answer does not come to it.
- A site ties each challenge to the browser that asked for it. An attacker who starts a sign-in
  and gets someone else to approve it gains nothing.
- A relay cannot swap keys, because the sign-up names both owner keys and the everyday key.
- A session ends when the everyday key behind it is replaced, and a site's cookies cannot be
  planted from a neighbouring name.
- The holder's app answers no program of another user on the same computer. macOS gives no way
  to check that, so there only the approval window stands in between.
- The app listens on a fixed local port. On a shared computer another user's program could take
  that port first and receive the request in its place. This is open for sign-ins by the link. The
  browser extension uses no port.
- The extension asks in the browser and not in the app. A browser that was taken over as a whole
  could sign in with the everyday key without a click, as it could already read every everyday
  password. What needs the device still needs it.
- The extension for passkeys answers every page that asks for one, and the browser tells it which
  page that is. The site has to belong to that address, and the device shows it before it signs.


## 6. The QR air gap

- The codes pass between the owner's computer and device only. Over QR the device takes the unlock
  and the authority messages and nothing else, and leaving that mode locks it again.
- An everyday key given over QR appears on the screen as a code, which a camera in the room could
  copy.
- The computer reads the codes in its browser. The page is served to that computer only, needs
  the link it was opened with, keeps no picture, and turns the camera off at the end.


## 7. Things that get lost

| Lost | What then |
|---|---|
| The PIN, or the device | The seed words restore every key on a new device |
| The seed words, with a working device | The device replaces the seed and keeps the old one for signing until every site knows the new one |
| The computer, after a seed was replaced | A site finds the account from a current key ([PROTOCOL.md](PROTOCOL.md) section 5) |
| A passphrase | The same as a lost seed. A mistyped one gives other keys and no error, as in Bitcoin |
| One seed of a set | The rest replace it, if they reach the threshold |
| The device, after seeds were added | The words of all of them restore it. A site that was not told yet still takes the first ones alone |
| The only seed, and the device | Nothing comes back, as in Bitcoin |

**Removing an old seed too soon** can lose an account at a site that has not been told of the
new one. The device cannot know which sites are behind. The computer's list does, `swap-all`
names them, and the device asks before it removes anything.


## 8. A stolen seed

- **The only one.** The thief has everything and it is a race, as in Bitcoin.
- **One of a set, below the threshold.** There is no owner action and no sign-in, since the
  everyday key is made from every seed. The thief does learn that seed's public key at every
  site, and so which accounts are the owner's.
- **A site that was not told of added seeds** still takes the first ones alone, so whoever has
  those can act there. The app lists the sites that are left.
- **A site that has not been told of the replacement** still counts the stolen seed, which stays
  short of the threshold until more are stolen.
- **The device holds the whole set behind one PIN.** Whoever breaks it open gets every seed, old
  ones included, except those whose passphrase it asks for at every unlock.


## 9. Privacy

The keys are about control and not about hiding.

- Each site gets a key of its own, and nothing in two of them shows that they belong together.
  The network address, the browser or an email address used twice still can.
- A site sees how many seeds an account has and how many must sign. An unusual arrangement
  stands out.
- Replacing a seed or a key everywhere on one evening makes the same thing happen at every site
  at the same time. The desktop app can spread it over about a week, and can go through Tor with a
  separate route for each site. Neither is on by itself. Until a site is told it takes the old key,
  so after a theft all of them should be told at once.
- Passwords are changed by hand at each site, and that shows the same pattern. Sign-ins come from
  the browser, with whatever address the browser has.
- Any program that can talk to an unlocked device can ask for a mark of 8 bytes for each seed,
  without an approval. It says nothing about the seed, but it is always the same and so
  recognises the device. It can also ask whether a passkey was made by this device.
- With Bluetooth on, anyone near can tell that an Allodial Key is there, but not which one by its
  name. It is off until it is turned on.
- While the holder's app runs, a web page may be able to tell that something listens on its port.


## 10. The inbox, the passwords and the passkeys

The inbox has its own list in [INBOX.md](INBOX.md) section 4. The domain sits above the key, the
server sees mail as it arrives, and a login to the server goes around everything else. None of
it reaches an owner key.

A password can be phished, and on Android it can go to a frame of another site
([PHONE.md](PHONE.md) section 3).

A passkey cannot be phished. Whoever can reset the account by email gets in all the same, and if P-256
is ever broken, so is every passkey ([PASSKEYS.md](PASSKEYS.md)). Neither reaches another key.


## 11. Debug builds

A debug build lets the connected computer load and replace the seed, and the test build also
approves every request by itself. It says "DEBUG BUILD" on its home screen and must never hold a
real seed. Real use needs a release build ([BUILDING.md](BUILDING.md)).
