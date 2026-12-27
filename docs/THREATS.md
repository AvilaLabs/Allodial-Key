# Who can do what: a walk-through

Checked against the code (16 Dec), then against an
independent review of the same code; the fixes are in 0dea3d7e and 3f1932a2.  The bar is a Bitcoin
hardware wallet's, measured on the signer: the computer may be hostile, and
still it must not get the owner key, nor an owner signature on anything the
holder did not see and approve on the signer's own screen.  The everyday key
on a computer or phone is hot by design and is not held to that bar; what is
held to it is that losing the everyday key never reaches the owner, and that
the owner can always cut a lost everyday key off.

Each line: what the attacker gets, and whether the signer's bar holds.


## 1. Someone steals the laptop

- Gets: the watch-only key, a plain file, which gives the public keys for
  every site.  The everyday key and the holder secret (half of what unlocks
  the signer) are in the OS login keyring (`--store keyring`, the default;
  `host/authority/secret_store.py`), which is encrypted with the login
  password.  With the laptop off or locked, the thief has neither, even on an
  unencrypted disk, and a copy or backup of the home folder carries neither.
- With the login password, or a laptop taken while logged in and unlocked:
  the everyday key and the holder secret too.  With the everyday key they
  sign in wherever it is registered, until it is replaced, and make every
  everyday password (PASSWORDS.md), until those are changed.
- Does not get: the owner key, the seed, the signer's PIN, or a device-only
  password.
- Also learns: which account is the owner's at any site, since the
  watch-only and everyday keys give the public keys for every site.  Not a
  takeover; it is a privacy loss.
- In plain files too: `protocol-N.json`, which names every place the key was used
  with, and with an inbox its domain and the time and size of each message.  An
  encrypted disk is the answer to that.
- Bar: holds while the laptop is off or locked.  With `--store files` both
  secrets are plain files again (`everyday-N.json`, `holder-secrets.json`),
  readable by anyone who can read the disk.

## 1a. Someone steals the phone

- With the phone locked: nothing.  What the app keeps is sealed by a key that
  Android gives out only after the lock is opened.
- With its lock code, or the app open: the everyday key, half of what unlocks the
  signer, and the list of sites.  So every everyday password, until the key is
  replaced and they are changed.
- With a false device in place of the real one, whether at the phone or at a
  computer: neither can tell them apart.  A look-alike that claims to be unlocked
  gets the list of sites and can hand over an everyday key that its maker knows, and
  one that claims to be locked gets that holder's half of the unlock.  The owner still
  has to plug it in.  **Not fixed.**  The answer is a device that proves it knows the
  unlock secret before anything is sent to it.
- Does not get: the owner key, the seed, the signer's PIN, or a device-only
  password.
- The device carries the list of sites too, sealed with the everyday key.  Whoever
  has the device alone learns its size, in steps of 512 bytes.  A computer that
  unlocks it can erase that copy or put an old one back, and the next sync brings
  back what the other computers know.  It can also write it over and over, and no
  limit protects the flash from wearing out.
- A password filled into a frame from another site goes to that site
  ([PHONE.md](PHONE.md) section 3).

## 2. Someone takes the laptop and the signer together

- Gets: everything in 1, and the signer.  To unlock the signer they need the
  PIN: the signer allows 3 wrong PINs, then wipes itself
  (`storage_decrement_counter`, `main/storage.c`).  A wrong holder secret is
  refused before any attempt is counted.
- Bar: holds against guessing at the signer, as long as the PIN is not also
  stored or typed on the laptop (so a laptop PIN must never be the signer's
  PIN).  It does **not** hold against someone who reads the signer's flash
  chip: with the holder secret from the laptop (which takes the keyring open:
  the login password, or a laptop taken while unlocked) they can try all
  PINs off the device, about half an hour for six digits.  Flash encryption and secure
  boot close this; they write the chip's one-time fuses, so they go on the
  real board only, not the test LilyGO.
- Whoever can write to the flash chip as well can put an earlier copy of it back,
  and with it the count of wrong PINs and a seed that was replaced since.

## 3. Malware on the laptop

- Gets: everything in 1, including the everyday key and the holder secret,
  and whatever is typed.  The keyring does not stop it: any program running
  as the logged-in user can ask the open keyring for an item.
- Can ask the signer for anything, but every owner action, every key it
  hands out and the everyday branch all wait for your approval on the
  signer's own screen (`approve()`, `main/process/authority_rpc.c`).  The
  BIP340 signature uses anti-exfil, and the hash signature's randomness is
  fixed by both sides, so a modified host cannot read a leak out of either.
- **Fixed: the signer used to sign a sign-up as raw text it could not
  check.**  The computer wrote `sign up everyday <key> hash <hash owner key>
  ...` and the signer signed any text.  Malware could name its own everyday
  and hash owner keys; the site then held the attacker's hash key, the
  attacker could sign in, and the owner's later actions failed (proven on the
  emulator).  Now the signer composes the sign-up, chain and contact
  statements itself from its own keys (`authority_signup`, `authority_chain`,
  `authority_contact`) and shows them in words; the free-text path refuses
  anything that starts like a statement.  Tests:
  `host/tests/test_device_statements.py`.
- **Fixed: numbers driven to their ceiling.**  A generation of 2^31-1 at
  sign-up or replace left no larger one, so the everyday key could never be
  replaced again; the contact sequence likewise.  Now the signer refuses
  generations above 1023 and sequences above 2^20, and the recognizer
  accepts sign-up below 1024, replace up to 16 ahead, sequence and series up
  to 1024 ahead.  The app and the phone had the same fault with numbers written on
  a list or a file (26 Dec), and now go by the same 16 and by whether the key opens
  what named it.
- **Fixed: another connection could step into an exchange.**  During an
  unlock or a signature over one connection (QR, say), a message from
  another (USB) was accepted.  Now it is refused and the exchange carries on.
- **Fixed: adding a computer checked the PIN without counting.**  Now a wrong
  PIN there costs an attempt, as at unlock.
- **Fixed: the everyday key was used in plain Python.**  Its running time says
  something about the key, to someone who can measure many signatures closely.
  Now libsecp256k1 does it, the library Bitcoin Core and the device use, whose
  time does not depend on the key (`host/curve`).  The desktop app does not start
  without it.
- Bar: holds, with the fixes above.  Tested on the emulator and on the
  LilyGO.


## 4. A site is breached

- Gets: public keys, generations, chain values already used, contact
  addresses.  None of it signs or signs in (PROTOCOL.md section 7).
- Bar: not involved; nothing reusable leaks.

## 5. A malicious site, or someone relaying between you and a site

- A statement is signed for one context (the site's name), and the holder
  app sends the answer only to a return address on that same name.  A
  phishing site can ask for bank.example's sign-in, but the answer goes to
  bank.example, not to it.
- In the browser, the site binds each challenge to the browser that asked
  (the "pre" cookie).  An attacker who starts a sign-in and gets you to
  approve it gets nothing: your browser is the one signed in, and the site
  refuses the answer if the challenge was not issued to it.
- A relay cannot swap keys: the sign-up statement names both owner keys and
  the everyday key, and replace names the new key (the hash key was added to
  the sign-up for exactly this).
- **Fixed: the answer could be posted to any page on the site.**  The return
  address is now fixed to `/authority/v0/return/<action>` on the site's own
  name.
- **Fixed: a planted cookie could defeat the login-forgery check.**  Over
  https the site's cookies carry the `__Host-` prefix and `Secure`.
- **Fixed: a session outlived a replacement.**  The session remembers the key
  generation it was made with and ends when the key is replaced; PROTOCOL.md
  now says a site must do this.
- A program of another user of the same computer cannot ask the holder app for a
  signature: the app looks up whose connection it is and refuses.  On macOS it
  cannot look that up, so there anyone logged in to the computer can ask, and the
  person has only the window that asks them to go by.
- Not fixed: whatever listens on the holder app's fixed local
  port receives the request.  On a shared computer another user's program
  could answer in its place.
- Bar: holds.

## 6. QR air gap

- The codes pass between your computer and your signer, so a scanned code
  cannot come from a site.  Over QR the signer accepts only the unlock and
  the authority messages; leaving air-gap mode locks it again.
- The everyday key, when given over QR, is shown on screen as a code: a
  camera in the room could copy it.
- The computer reads the codes in its browser.  The page is served to that
  computer only, needs the link it was opened with, keeps no picture, and
  turns the camera off when the program ends.
- Bar: same as section 3, including its gap.

## 7. Forgotten PIN, lost signer, lost seed

- Forgotten PIN or lost signer: restore the seed onto a signer; every key
  comes back the same.  Reconnect your computers.
- Lost seed words with a working signer: the signer replaces the seed and
  keeps the old one, which can still sign, until the swap is done at every
  site.  This works for one seed and for any set.
- **The old seed is removed too soon.**  A site that has not had the swap may
  then have too few seeds it knows, and the account there is lost.  The signer
  cannot tell which sites are behind; the computer's list can, and `swap-all`
  ends by naming them.  The signer asks before removing.
- The signer is lost half way through a replacement: the old papers and the new
  one rebuild it.  If the old words were the thing that was lost, sites not yet
  swapped are lost when that seed was needed there.
- The computer is lost after a swap: the site finds the account from a current
  key (PROTOCOL.md section 5).
- A forgotten passphrase is a lost seed.  A mistyped one gives other keys, and
  nothing on the signer says so, as in Bitcoin.
- Lost seed and signer: with one seed nothing comes back, as in Bitcoin.  With
  a set, the papers that are left restore it if they reach the threshold.

## 7a. A stolen seed

- One seed: the thief has everything, and it is a race, as in Bitcoin.
- A set, fewer stolen than the threshold (one of a 2-of-3): no owner action,
  and no sign-in, since the everyday key is made from every seed.  They do
  learn that seed's public key at every site, so they can tell which accounts
  are the owner's.
- A site where the swap has not been done yet still counts the stolen seed,
  which stays short of the threshold there until more are stolen.
- The signer holds the whole set behind one PIN.  Whoever breaks the signer
  open gets every seed, old ones included, except those whose passphrase it
  asks for at every unlock.

## 7b. Privacy

The keys are about control, not about hiding.  What they give away:

- Each site gets a key of its own, and nothing in two of them shows that they
  belong together.  Everything else about a visit still can: the network
  address, the browser, an email address used twice.
- A site sees how many seeds an account has and how many must sign.  An unusual
  arrangement stands out.
- Swapping a seed at every site in one evening makes the same thing happen
  everywhere at the same time, which sites that compare notes could match.
- The watch-only key gives the owner's public key at every site.  It is a plain
  file on the computer.
- Any program that can talk to an unlocked device can ask which seeds it holds
  (`get_keyset`) and gets an 8-byte mark for each, with no approval.  The mark says
  nothing about the seed and is always the same, so it recognises the device.
- Replacing keys everywhere makes the computer contact each site by itself, from its
  own address and one after the other.  Only the inbox can go through Tor.
- With Bluetooth on, anyone near can tell that an Allodial Key is there, but not
  which one by its name.  It is off unless it was turned on.
- While the holder's app runs, a web page may be able to tell that something
  listens on its port on this computer.

## 7c. The inbox

It has its own list, in [INBOX.md](INBOX.md) section 4.  In short: the domain
sits above the key, the server sees mail as it arrives, and a login to the
server goes around everything else.  None of it reaches the owner key.

## 8. Builds

- Debug builds (`CONFIG_DEBUG_MODE`) take `debug_set_mnemonic`,
  `debug_clean_reset` and, with `CONFIG_DEBUG_UNATTENDED_CI`, approve every
  request by themselves.  The LilyGO runs debug builds.  It
  is a test board and must never hold a real seed; real use needs a release build with debug mode off.  Release
  configs for both boards are tracked now, and a debug build says "DEBUG
  BUILD" on its home screen.

## 9. The accounts server (avilalabs.org branch)

- Found: a session made with the everyday key alone could add an owner key
  of its own to the account and remove yours, and a removed key's sessions
  lived on.  Fixed on the local branch (5616136): adding a key needs a
  password session and the password again; removing one needs the password,
  or a session made with that same key; removing a key ends its sessions,
  and a key session ends when its key is gone or replaced.  Not deployed.
