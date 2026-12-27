# Threats

This goes through who might attack you, what they'd get and what they wouldn't.

The signing device, which is the board that holds your seed, is meant to be as hard to rob as a
Bitcoin hardware wallet. We assume the computer it's plugged into is controlled by the attacker, and
even then they must not get an owner key, or an owner signature on anything you didn't see and
approve on the device's own screen.

The everyday key on your computer or phone isn't held to that, because it has to be there to be
useful, and malware can take it. What has to hold is that losing it doesn't lead to the owner keys,
and that you can always replace it.

If you started with a seed on the computer and no device, there's no such protection. Section 3 says
what that means.

Nobody outside the project has reviewed any of this.


## 1. A stolen computer or phone

**If the computer was off or locked,** the everyday key and the secret that helps unlock the device
are in the system's keyring, encrypted with your login password. The thief doesn't get them, and
they aren't in a copy or backup of your home folder either, except in encrypted form. If you chose
`--store files` they're in plain files, and anyone who can read the disk can read them.

**If it was unlocked, or the thief knows your password,** they have the everyday key and the unlock
secret. They can sign in wherever that key is registered and make every one of your everyday
passwords ([PASSWORDS.md](PASSWORDS.md)). That goes on until you replace the key and change the
passwords.

**In both cases** some files aren't encrypted. The watch-only key shows which accounts are yours,
and `protocol-N.json` names every place you've used the key with. If you have an inbox, its domain
is there and so are the time and size of each message. You need disk encryption to hide that.

**A phone** gives nothing away while it's locked. What the app keeps is encrypted with a key that
Android only hands out after the lock was opened. If the thief knows your lock code, or takes the
phone while the app is open, they get the everyday key, the unlock secret and the list of sites.

They don't get an owner key, the seed, the device's PIN or a device-only password in any of these
cases.

**If the computer holds the seed itself,** the thief gets it encrypted with your password. Each
guess costs them 1.2 million rounds of PBKDF2, which slows them down, but a short or common password
will still be found. If they made a copy of your home folder earlier, they still have the encrypted
seed after the app has erased it from the computer.

**Memory** is another way it can get out. While keys and passwords are in use they're in the app's
memory, and the system may write that to swap or into a crash report. The app can't prevent it, so
again it's best to encrypt the disk.


## 2. A stolen or false device

**If someone takes only the device,** it won't even check a PIN for them without the unlock secret
from your computer or phone. If they have that too, three wrong PINs wipe it. They can see the size
of the encrypted list of sites it carries, in steps of 512 bytes, and nothing else about it.

**If they take the device and an unlocked computer,** the PIN is all that's left.

- They can't guess it on the device, as long as it isn't also the PIN of your computer.
- If they know how to read the flash chip, it won't hold. With the unlock secret they can try every
  six-digit PIN on another machine in about half an hour.
- If they can write to the flash chip, they can put an earlier copy back. That resets the count of
  wrong PINs, and it could bring back a seed you've replaced since.
- Flash encryption and secure boot would stop both. They burn fuses in the chip that can never be
  changed back, so they aren't turned on ([DESIGN.md](DESIGN.md) section 9).

**Other firmware can be loaded** by anyone who has the device to themselves for a few minutes,
because the boards are open. They could give it back to you with firmware that records your PIN and
seed the next time you use it.

**They could swap it for one that looks the same.** To catch that, your computer has the device
prove that it made their shared unlock secret, and it does so before it tells you to enter a PIN and
before it believes anything the device says. A fake can't do it, so it gets nothing and the app
tells you. The secret is also masked when it's sent, with something only the two of them can work
out. There are still ways around it.

- You might type the PIN anyway. A fake can show the same PIN screen, and the app's warning is on
  the computer, so you have to look there first.
- The fake could pass every message on to your real device, which the thief is holding. The proof
  then checks out, the thief learns your PIN as you type it, and the real device unlocks for them
  that one time.
- Someone who has read the flash chip knows what the proof is made from.
- The first time you set it up there's nothing to compare with yet. The secret also goes over the
  cable unmasked that one time, and again when you add a computer.
- Over QR codes there's no proof, because each message is two codes you'd have to hold up by hand.
  The secret is still masked. A fake that says it's already unlocked won't be noticed. It can't
  leave a secret of its own on your computer to use later though, since the computer only accepts
  one during a setup.


## 3. Malware on the computer

Malware gets everything the computer has, including the everyday key, the unlock secret and whatever
you type. The keyring doesn't help here, since any program running as you can ask it for an item
once it's open.

It can ask the device for anything it likes. The owner's signatures, the owner's keys and the
everyday key all wait for you to approve them on the device's screen though, so the question is
whether it could get you to approve something you didn't mean. These rules are there to stop that.

- **The device writes any statement that has a key in it.** For a sign-up, a seed swap, a sign-in
  chain or a contact change, it makes the statement itself from its own keys and shows it in words.
  It refuses to sign ordinary text that starts like one of those. Otherwise malware could put its
  own key into your sign-up, and you'd have no way to notice, since one key looks like another.
- **Numbers have limits.** The device won't sign a generation above 1023 or a sequence above 2^20,
  and sites only accept small steps. Without that, malware could get you to sign the highest number
  there is, and you could never go past it. The app and the phone apply the same limits to numbers
  they read from lists and files.
- **An exchange belongs to the connection that started it.** If a message comes from another one,
  it's refused and the exchange goes on.
- **Adding a computer uses up a PIN attempt** if the PIN is wrong, the same as unlocking does.
- **Signatures can't be used to leak the seed.** A signature has a random part, and dishonest
  firmware could hide pieces of the seed in it. Your computer has a say in that randomness for both
  owner signatures, so it can tell. The standard for passkeys leaves no room to do this, so there
  you have to trust the firmware.
- **Secret keys are handled by libsecp256k1,** which takes the same time whatever the key is. The
  desktop app won't start without it.

If the device is unlocked for it, malware can also erase the list of sites the device carries, put
back an old one, or keep rewriting it. The next sync brings back whatever your other computers know.
The device takes 20 new lists right away and after that only one every ten minutes, so it can't be
made to wear out its flash.

**If the seed is on the computer** and there's no device, none of that helps you. Malware waits for
you to type the password, and then it has the seed and every account with it, for good. The only
screen that shows what you're signing is the one it controls. The app tells you this before it makes
such a seed and for as long as it's there.

Moving to a device fixes that for any account that hasn't been taken yet. If somebody already has a
copy of the seed, it's a race, since the first move to reach the site is the one that counts. The
device has to have new words for this to do any good, so the app refuses a device with the same
seed. It can only move the accounts it knows of. Any others stay with the old words.


## 4. A breached site

Someone who copies a site's database gets public keys, their generation numbers, sign-in chain
values that have already been used, and contact addresses. They can't sign in with any of that
([PROTOCOL.md](PROTOCOL.md) section 7).


## 5. A malicious site, or someone in between

- A signature is made for one site's name, and your app only sends it to `https://<that
  name>/authority/v0/return/<action>`. A phishing site can ask you to sign in to some other site,
  but the answer goes to the other site and the phisher never sees it.
- A site ties each challenge to the browser that asked for it. If an attacker starts a sign-in and
  gets you to approve it, their browser still isn't signed in.
- Someone relaying a sign-up can't change the keys in it, because the signatures cover both owner
  keys and the everyday key.
- When you replace the everyday key, the sessions that were started with the old one end. Cookies
  are set in a way that a neighboring name can't plant its own.
- Your app doesn't answer programs run by another user of the same computer. macOS has no way to
  check that, so there you only have the approval window.
- The app listens on a fixed local port. On a computer you share, someone else's program could take
  the port first and get the request instead. That hasn't been solved for sign-ins by the link. The
  browser extension doesn't use a port.
- The extension asks you in the browser. If the whole browser has been taken over, it could sign in
  with the everyday key without asking, but then it could also read all your everyday passwords.
  Anything that needs the device still does.
- The passkey extension answers any page that asks for one, and it learns from the browser which
  page that is. The site has to belong to that address, and the device shows you the site before it
  signs.


## 6. The QR air gap

- The codes only go between your computer and your device. The device accepts unlocking and the key
  messages this way and nothing else, and it locks again when you leave that mode.
- If you ask for an everyday key over QR, it's shown on the screen as a code, so a camera in the
  room could copy it.
- The computer reads the codes in a page in your browser. The page is only served to that computer
  and needs the link it was opened with. It keeps no pictures and turns the camera off at the end.


## 7. Things that get lost

| Lost | What then |
|---|---|
| The PIN, or the device | Your words bring back every key on a new device |
| The words, while the device still works | Replace the seed on the device. It keeps the old one to sign with until every site knows the new one |
| The computer, after you replaced a seed | A site can find your account from one of your current keys ([PROTOCOL.md](PROTOCOL.md) section 5) |
| A passphrase | The same as losing the seed. If you mistype one you get different keys and no error, as in Bitcoin |
| One seed of a set | The others replace it, if there are enough of them |
| The device, after you added seeds | The words of all the seeds bring it back. A site you haven't told yet still accepts the first ones alone |
| The only seed, and the device | It's gone, as in Bitcoin |

If you remove an old seed before every site has been told about the new one, you can lose the
account at a site that hasn't. The device has no way of knowing which ones those are. The computer
does, `swap-all` lists them, and the device asks you before it removes anything.


## 8. A stolen seed

- **If it's your only one,** the thief can do everything you can, and it's a race, as it is in
  Bitcoin.
- **If it's one of a set** and they don't have enough of them, they can't sign as the owner. They
  can't sign in either, because the everyday key is made from all of the seeds. They do learn that
  seed's public key at every site, so they can tell which accounts are yours.
- **If you added seeds and a site hasn't been told,** it still accepts the first ones alone, so
  someone who has those can act there. The app lists the sites that are left.
- **If you replaced the stolen seed and a site hasn't been told,** it still counts the stolen one.
  That isn't enough by itself unless more are stolen.
- **If the seeds are all on one device,** they're behind one PIN. Whoever breaks into it gets every
  one of them, old ones included. The exception is a seed with a passphrase that the device asks for
  each time you unlock it.


## 9. Privacy

This is about controlling your accounts. It doesn't hide you.

- Each site gets a different key, and there's nothing in two of them to show they belong together.
  Your IP address, your browser, or giving both sites the same email address still can.
- A site can see how many seeds the account has and how many have to sign. If you use an unusual
  arrangement you'll stand out.
- If you replace a key everywhere in one evening, the same thing happens at all of your sites at
  about the same time, and sites that compare notes can link the accounts. The app can spread it
  over about a week and send each one over its own Tor route. You have to turn those on. Until a
  site is told, it accepts the old key, so if the key was stolen you should tell them all at once.
- Passwords have to be changed by hand at each site, which leaves the same pattern. When you sign
  in, the site sees whatever address your browser has.
- Any program that can talk to an unlocked device can get an 8-byte mark for each seed without your
  approval. It doesn't tell them anything about the seed, but it's always the same, so it can be
  used to recognize the device. They can also ask whether a passkey was made by this device.
- With Bluetooth on, anyone nearby can tell that there's a device with this software around. They
  can't tell from the name which one. It's off unless you turn it on.
- While your app is running, a web page may be able to tell that something is listening on its port.


## 10. The inbox, the passwords and the passkeys

The inbox has its own list in [INBOX.md](INBOX.md) section 4. The short of it is that whoever has
the domain can get your next message, the server sees mail as it arrives, and someone who can log in
to the server gets around the rest. They still don't get an owner key.

You can be tricked into giving a password to the wrong site, and on Android one can end up in a
frame that belongs to another site ([PHONE.md](PHONE.md) section 3).

That doesn't work with a passkey. If the site resets accounts by email, someone who has your mailbox
gets in anyway. If P-256 is ever broken then so are all of your passkeys
([PASSKEYS.md](PASSKEYS.md)). The other keys aren't affected by either.


## 11. Debug builds

A debug build lets the computer load and replace the seed, and the test build also approves every
request by itself. The home screen says "DEBUG BUILD". Never put a real seed on one. For real use
you need a release build ([BUILDING.md](BUILDING.md)).
