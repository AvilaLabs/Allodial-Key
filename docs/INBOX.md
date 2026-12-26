# The inbox

**Experimental.**  An email inbox with no password, that only an Allodial Key
opens.  It lives in `host/inbox/`, apart from the key: the key never depends on
it, and leaving it out changes nothing else.

Decided with Connor on 25 and 26 December 2026.  Section 9 says what is built
and what is not.


## 1. Why

Sites that don't know about this key still want an email address, and whoever
opens that mailbox can reset the account.  Any mailbox rented from a provider
has a way in besides the key: a password, a recovery phone, a support desk.  So
the mailbox itself has to answer to the key.

The repository then has three parts, each usable without the ones after it:

1. **The key**, firmware for a cheap board.
2. **The computer's part**, which holds the everyday key.
3. **The inbox**, a small server program that takes mail for one domain and one
   holder.

Everyone runs their own.  Nobody runs an inbox for anyone else, so the rule in
[PROJECT.md](PROJECT.md) section 3 stands.


## 2. How it works

- **Mail comes in** from anyone, the ordinary way (SMTP).  The server seals each
  message to the holder's key as it arrives and stores only that.
- **The computer signs in** with the everyday key, fetches the sealed messages
  and opens them there.  They stay sealed on its disk too.
- **The device** is needed for what must not happen without the owner: taking
  the inbox over at the start, adding or closing an address, letting out mail
  that is held, and replacing a lost computer's key.

It has no password to reset, no web mail, and no support desk.  Lost
everything?  The seed words bring back the key, and the key opens the inbox.

It only receives.  Replies, when they are needed, go out through a sending
service, which has nothing to do with who can open the inbox.

### Held addresses

An address is `open` or `held`.  Mail to an open address is there to read at the
next fetch.  Mail to a held one waits on the server until the device approves,
showing the message's number and the sender's domain:

```
inbox release 019b5c1f2a3b77e1 from github.com
```

So the accounts that matter are signed up with a held address, `keys@...` say.
Someone at an unlocked laptop can then ask GitHub for a password reset and see
that it came, but not read it.

This was first planned as spotting messages that look like password resets.
Choosing by address is better: it is exact, and there is nothing to fool.

Three limits.  The server enforces the wait; the mail is sealed to the everyday
key like the rest, so someone with both that key and the server's disk can read
it.  The domain on the screen is the one the sender gave, which nobody has
checked.  And it stays readable on the server's disk until the message is
released, because the device has to show it.


## 3. The sealing

Only pieces Bitcoin uses: secp256k1, SHA-256, and ChaCha20-Poly1305, which
Bitcoin nodes use to encrypt their connections (BIP324).

The server needs a public key to seal to, and that key must be one nobody can
swap.  The recognizer already keeps such a key: the everyday public key `P`, set
at sign-up and changed only by an owner signature.  The mail key is made from
it in public, as Taproot (BIP341) tweaks a key:

```
M = P + TH("authority/inbox/v0/mailkey", P) * G
```

The holder makes the matching secret the same way from the everyday secret.  So
there is no message that says "seal my mail to this key", hence none to forge,
the device needed no new firmware, and a replacement moves the mail to the new
key by itself.  `TH` is BIP340's tagged hash.

Each message:

```
e random, E = e*G
key    = TH("authority/inbox/v0/seal", x(e*M) || x(E) || x(M))
sealed = "AKM0" || generation (4 bytes) || x(E) || ChaCha20-Poly1305(key, message)
```

The nonce is zero, since each key is used once, and the first 40 bytes are
authenticated with the message.  Who sent it, from which machine and when goes
inside, in the trace lines.  Outside are the size, the arrival time, the key's
generation and, for a held message, the sender's domain.

After a replacement, messages sealed to the old key open with the old everyday
branch, which the device can always give again.  The computer seals them again
to the new key as it fetches them.

Unlike owner signatures, this rests on the curve alone.  Someone who records
sealed mail today and breaks the curve one day can read it.  Mail crosses the
sender's servers in the open anyway.


## 4. What it does not protect

- **The domain sits above the key.**  Whoever controls its records gets the
  next message.  This is the weakest point and the key can't fix it.  The
  computer keeps the records it saw at the start and checks them against two
  public resolvers, so a change is noticed, not prevented.  The account at the
  registrar needs a security key, the transfer lock on, and years paid ahead.
- **The server sees each message as it arrives.**  The hosting company, or
  anyone who gets into the server, can read new mail from then on.  They can't
  read what is already stored.
- **A login to the server goes around all of this.**  An SSH key on the everyday
  laptop undoes what the held addresses are for.  It belongs somewhere else.
- **The sender has a copy**, and so does its provider.
- **An unlocked laptop reads open mail**, and can delete it.  Deleted messages
  can be brought back for seven days, so a thief can't hide a reset quietly.
- **Sites have their own recovery.**  A site that also takes a phone number is
  only as strong as the phone number.
- **It is not anonymous by itself.**  A domain with one user ties together every
  account signed up with it, whatever the address before the @.
- **It is a server on the internet** and has to be kept up to date.
- **A server can withhold mail**, or a false one can pretend to be it: whoever
  takes the domain can get a certificate for it and pass the sign-in along.  They
  then see sealed messages and can delete them, and can't open one.
- There is no spam filter, and nothing checks that a sender is who it says.


## 5. The requests

The server is a recognizer with one account.  Everything in
[PROTOCOL.md](PROTOCOL.md) section 8 is there, with two additions: `signup`
carries the claim code printed when the inbox was made, and `signin` returns a
`session`, good for 15 minutes or until the everyday key is replaced.  The
context is the mail domain.

Under `/inbox/v0/`, all POST with a JSON body:

| Request | Body | Needs |
|---|---|---|
| `list` | `session` | everyday key |
| `get` | `session`, `id`; the reply is the sealed message | everyday key; not for held messages |
| `delete`, `restore` | `session`, `id` | everyday key; not for held messages |
| `address` | `account`, `name`, `policy`, `sequence`, `sigs` | owner |
| `release` | `account`, `ids` (up to 4), `sigs` | owner |

The owner signs text, which the device shows as it is:

```
inbox address NAME open|held|off sequence N
inbox release ID from DOMAIN, ID from DOMAIN
```

The server writes the same text from its own records and checks both owner
signatures on that.  The sequence only grows, so an old approval can't be used
again.  A release needs none, since ids are never used twice.

Mail for an address that isn't set is refused at the door.  `name+anything` goes
to `name`.  `postmaster` and `abuse` are open unless set otherwise, because a
mail domain must have the first.


## 6. Trying it on one machine

No domain, server or device: a public test seed stands in for the key.

```
cd host
python3 -m inbox.server init  --dir /tmp/inbox --domain mail.example      # prints CODE
python3 -m inbox.server serve --dir /tmp/inbox &

C="python3 -m inbox.client --home /tmp/laptop --store files"
S="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
$C --software-seed "$S" claim mail.example CODE --url http://127.0.0.1:8025
$C --software-seed "$S" address me open
$C --software-seed "$S" address keys held

python3 -c "import smtplib; smtplib.SMTP('127.0.0.1', 2525).sendmail('bob@friend.example',
    'me@mail.example', 'From: Bob <bob@friend.example>\r\nSubject: hello\r\n\r\nIt works.\r\n')"
$C --software-seed "$S" fetch
$C --software-seed "$S" show ID

python3 -m inbox.app --home /tmp/laptop --store files --software-seed "$S"      # the same in the browser
```

With a device, leave `--software-seed` out, and first give this computer its
everyday key (`python3 -m authority.cli everyday 0`).  The tests are in
`tests/test_inbox.py`.

### The window

`python3 -m inbox.app` opens the inbox in the browser: the mail, what is held and
waiting for the device, the addresses, and whether the domain still points where
it did.  Claiming an inbox and replacing a lost computer stay in the terminal.

It is a stock window, not the only one possible.  It runs on the holder's
computer and not on the server, because the server can't open the mail and a page
it sent could be changed to steal what it shows.  The page is three plain files in
`host/inbox/ui/` and one typeface (Inter, under its own licence), with no
framework, and loads nothing from anywhere else.

While the device waits for an answer, the window shows the same text, to be
compared.  The device's screen is the one to believe.

A message is shown as text.  Its own layout can be shown too, in a frame where no
script runs and nothing is fetched, so its sender doesn't learn that it was
opened.  In Chromium, a message with 17 ways to call home called home by none of
them.  Tags that can make a browser look up or connect to a name early are also
defused, but that part has not been seen to matter in a test.  Links work in the
text and not in the layout, where they could say one thing and go to another.

The program prints a link with a key in it, and answers nobody who hasn't opened
that link.  Another program running as the same user can read the mail anyway, as
it can read the everyday key.


## 7. On a server

A test server first, with throwaway accounts.  Then, before anything that
matters depends on it, a domain and a small server of its own.

- **DNS:** an `A` record for the mail host, and an `MX` record for the domain
  that names it.
- **Port 25** has to be reachable from outside.  Some hosts block it.  Blocked
  outgoing mail doesn't matter here.
- **The holder's side** (`--http`) stays on 127.0.0.1, behind a TLS front or a
  Tor onion service.  An onion service needs no certificate, and nobody can take
  its name.
- **`--cert`** lets senders encrypt the way in.  It is read again when it is
  renewed.
- `host/inbox/inbox.service` runs it under systemd as a user of its own, with
  nothing but its folder to write to.
- **Backups:** the folder holds sealed messages and public keys, so a plain copy
  kept anywhere is safe to keep.  The seed words open it.

Then, on the computer, `domain --accept` keeps the records as they are, and `run`
fetches mail and checks them from then on.


## 8. Private and anonymous use

Development isn't anonymous and doesn't try to be: the test server and its domain
carry a name.  What the design does is leave the way open.

- `--proxy tor` at `claim` sends everything through Tor from then on, name
  lookups included.  If Tor is down it fails; it never goes around.  The server
  then doesn't learn where the laptop is.
- The server writes no log of who connects, holder or sender.
- Signing in needs no browser.

An anonymous inbox is mostly how it is bought and set up, and any one slip ties
it to a name: a domain and a server paid for without one, from two companies,
reached only through Tor, with an SSH key used for nothing else.  Nobody has
tried this here.  It needs a guide of its own.

The server can also be a machine at home, with a rented one passing the
connections through, so that the hosting company sees less.  Mail is then
decrypted at home.  This is a later option.


## 9. State

Built and tested on one machine, with software keys:

- the server: receiving, sealing, addresses, holding, sessions, STARTTLS
- the client: claiming, fetching, reading as plain text, releasing, replacing a
  lost computer, SOCKS proxy, domain watch
- the window in the browser
- both encryption paths checked against each other and against RFC 8439

Not built, in the order it matters:

1. A test on a real server with a real domain, and with a real Tor.
2. Checking senders' signatures (DKIM), so the domain the device shows for a held
   message is one the sender could prove.
3. Watching the domain's registration too: expiry, transfer lock.
4. Automatic off-site copies.
5. The anonymous setup guide, and the pass-through to a home machine.
6. Sending, now and then, through a service.

Nobody outside the project has reviewed any of it.
