# The inbox

**Experimental.** This is an email inbox without a password that only your Allodial Key can open.
It's in `host/inbox/`. The key doesn't depend on it, so you can leave it out and nothing else
changes.

Section 9 says what's built and what isn't.


## 1. Why

Sites that don't know about the key still want an email address, and whoever can open that mailbox
can reset the account. If you rent a mailbox from a provider, there's always some way in besides
your key. There's a password, or a recovery phone number, or a support desk that can be talked into
things. The only way around that is for the mailbox itself to belong to the key.

That gives the repository three parts, and you can use each one without the ones after it.

1. **The key** is the firmware for a cheap board.
2. **The computer's part** holds the everyday key.
3. **The inbox** is a small server program that takes mail for one domain and one person.

You run your own. Nobody runs an inbox for anyone else, so this keeps to the rules in
[PROJECT.md](PROJECT.md) section 3.


## 2. How it works

- **Mail comes in** from anyone by ordinary SMTP. The server encrypts each message to your key as it
  arrives and only stores the encrypted one.
- **Your computer signs in** with the everyday key, fetches the encrypted messages and opens them
  there. They stay encrypted on its disk too.
- **You need the device** for things that shouldn't happen without you, which are taking over the
  inbox at the start, adding or closing an address, releasing mail that's held, and replacing the
  key of a lost computer.

There's no password to reset, no web mail and no support desk. If you lose everything else, your
words bring back the key and the key opens the inbox.

It only receives mail. If you need to reply, that goes out through a sending service, which has
nothing to do with who can open the inbox.

### Held addresses

If someone sits down at your laptop while it's unlocked, they can ask a site for a password reset
and read it in your mail. To prevent that, an address can be `held` instead of `open`. You can read
mail to an open address at the next fetch. Mail to a held one waits on the server until you approve
it on the device, which shows the message's number and the sender's domain:

```
inbox release 019b5c1f2a3b77e1 from github.com
```

So for the accounts that matter, you'd sign up with a held address such as `keys@...`. Whoever is at
your laptop can see that GitHub sent something, but they can't read it.

We could have tried to recognize messages that look like password resets and hold only those, but
that would be a guess, and someone could write a message that fools it. Going by the address is
exact.

It has three limits. The server is what makes the mail wait, and the mail is encrypted to the
everyday key like the rest, so someone who has both that key and the server's disk can read it. The
domain on the screen is the one the sender gave, and when it says `(not proven)` nobody has
confirmed it. And because the device has to show the domain, it stays readable on the server's disk
until the message is released.


## 3. The sealing

It's made from parts Bitcoin uses. Those are secp256k1, SHA-256 and ChaCha20-Poly1305, which Bitcoin
nodes use to encrypt their connections (BIP324).

The server needs a public key to encrypt to, and if someone could swap that key for theirs, they'd
get your mail. The recognizer already keeps a key that nobody can swap. It's the everyday public key
`P`, which was set at sign-up and only changes with an owner signature. The mail key is made from it
in public, the way Taproot (BIP341) tweaks a key:

```
M = P + TH("authority/inbox/v0/mailkey", P) * G
```

You can make the matching secret the same way from your everyday secret. That means there's no
request for changing the mail key at all, so there's none to forge. When you replace the everyday
key, new mail goes to the new one by itself. `TH` is BIP340's tagged hash.

Each message:

```
e random, E = e*G
key    = TH("authority/inbox/v0/seal", x(e*M) || x(E) || x(M))
sealed = "AKM0" || generation (4 bytes) || x(E) || ChaCha20-Poly1305(key, message)
```

The nonce is zero, which is safe because each key is only used once, and the first 40 bytes are
authenticated with the message. Who sent it, from which machine and when is inside, in the trace
lines. What can be seen from outside is the size, the time it arrived, the generation of the key
and, for a held message, the sender's domain.

After you replace the key, older messages open with the old everyday branch, which the device can
always give again. The computer encrypts them to the new key as it fetches them.

Unlike your owner signatures, this only depends on the curve. Someone who records your encrypted
mail now could read it if they break the curve one day. The mail has already gone through the
sender's servers in the open though.


## 4. What it does not protect

- **The domain is above the key.** Whoever controls its records gets your next message. This is the
  weakest point and the key can't fix it. The computer remembers the records it saw at the start and
  compares them with what two public resolvers say, so you'd notice a change, but it can't prevent
  one. For your account at the registrar, use a security key, turn on the transfer lock, and pay for
  years ahead.
- **Someone on the way can read a message** before it's encrypted to you. Mail servers offer each
  other encryption, but a machine in between can remove the offer. There are records that forbid
  that (MTA-STS, DANE), and they aren't set up here.
- **The server sees each message as it arrives.** The hosting company, or someone who breaks into
  the server, can read new mail from then on. They can't read what's already stored.
- **Someone who can log in to the server gets around all of this.** If the SSH key is on your
  everyday laptop, held addresses don't do you any good. Keep it somewhere else.
- **The sender has a copy,** and so does their provider.
- **Someone at your unlocked laptop can read open mail** and delete it. Deleted messages can be
  brought back for seven days, so they can't hide a password reset from you that way.
- **Sites have their own recovery.** If a site also takes a phone number, the account is only as
  safe as the phone number.
- **It isn't anonymous by itself.** If you're the only one using the domain, all the accounts signed
  up with it can be connected, whatever comes before the @.
- **It's a server on the internet,** so you have to keep it up to date.
- **A server can withhold mail,** and so can one that pretends to be yours. If someone takes the
  domain, they can get a certificate for it and pass your sign-in along to the real server. They'd
  see encrypted messages and could delete them, but they couldn't open any.
- **A held message is only on the server** until you release it, so if the server is lost, the
  message is too. Copying it to the computer would defeat the purpose.
- **Anybody can find out which addresses exist** by trying them, since mail for any other is
  refused. The inbox's web address also says which domain it's for.
- **The folder on your computer** tells someone who can read the disk what the domain is, and when
  each message came and how big it was. The text is encrypted.
- There's no spam filter. One network can leave up to 250 MB or 2,000 messages a day. `postmaster`
  and `abuse` together can take 5 MB unless you've set them up yourself.


### Who a message is from

Anyone can write any sender's name on an email. Most real ones also have a signature from the
sender's domain (DKIM), so the inbox checks it and tells you `Really from github.com`, or `Not
proven` and why. The name it shows is the domain that signed. The sender can't choose it.

The public keys for this are in the DNS and change often, so the server has to look them up when the
message arrives. It encrypts what it found along with the message, and your computer checks the
signature. If the lookup fails you still get the message, it's just unproven. For a held message the
server checks as well, and the device shows `from github.com` or `from github.com (not proven)`
before you release it.

- It's strict. If a signature leaves out the sender or the subject, covers only part of the text, or
  has expired, it doesn't count. A message with two senders in it doesn't either.
- The signatures use RSA, and nothing else here does. We only check them and never make any, and
  none of our own keys depend on RSA.
- You have to believe the server about what the DNS said. Someone who has broken into it can make a
  fake sender look proven.
- If somebody forwards a real message, it's still proven.
- Some senders don't sign the headers that say how the text is laid out. Whoever passes such a
  message on could change those headers and make it show different words. So the headers only count
  if the text itself agrees with them. If it doesn't, the message is `Not proven` and it tells you
  that's why.


### What runs out

If your registration expires, someone else can register the domain and get your mail. The server
asks the domain's registry once a day when it ends, and it also reads the date on its own
certificate. You're warned 45 days ahead for the domain and 10 for the certificate, and right away
if the registry says the domain is on its way out. Some registries, such as `.io` and `.de`, don't
answer anyone, and then it tells you it couldn't check. It doesn't check the registrar's transfer
lock.


## 5. The requests

The server is a recognizer with one account. It has everything in [PROTOCOL.md](PROTOCOL.md) section
8 and adds two things. `signup` carries the claim code that was printed when the inbox was made, and
`signin` returns a `session` that's good for 15 minutes or until the everyday key is replaced. The
context is the mail domain.

Under `/inbox/v0/`, all POST with a JSON body:

| Request | Body | Needs |
|---|---|---|
| `list` | `session` | everyday key |
| `get` | `session`, `id`; the reply is the sealed message | everyday key; not for held messages |
| `delete`, `restore` | `session`, `id` | everyday key; not for held messages |
| `copy` | `session`; the reply has the addresses and the owner's last approval of each | everyday key |
| `address` | `account`, `name`, `policy`, `sequence`, `sigs` | owner |
| `release` | `account`, `ids` (up to 4), `sigs` | owner |

The owner signs text, and the device shows it as it is:

```
inbox address NAME open|held|off sequence N
inbox release ID from DOMAIN, ID from DOMAIN (not proven)
```

The server writes the same text from its own records and checks both owner signatures on it. The
sequence can only go up, so an old approval can't be used again. A release doesn't need one, because
an id is never used twice.

Deleted messages have some space of their own, and they only count toward the size of the inbox
beyond that. Mail for an address that isn't set up is refused. `name+anything` goes to `name`. A
mail domain has to have `postmaster`, so that address is open unless you change it, and so is
`abuse`.


## 6. Trying it on one machine

You don't need a domain, a server or a device for this. A public test seed is used in place of your
key.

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

If you have a device, leave out `--software-seed`, and give the computer its everyday key first
(`python3 -m authority.cli everyday 0`). The tests are in `tests/test_inbox.py`.

### The window

`python3 -m inbox.app` opens the inbox in your browser. It shows the mail, what's held and waiting
for the device, the addresses, and whether the domain still points where it did. You claim an inbox
and replace a lost computer in the terminal.

The window runs on your computer. It can't run on the server, because the server isn't able to open
your mail, and if it sent you the page, someone who broke into it could change the page to steal
what it shows. It's three plain files in `host/inbox/ui/` and one typeface (Inter, under its own
license), without a framework, and it doesn't load anything from anywhere else. You could write a
different one.

While the device waits for you to approve something, the window shows the same text so you can
compare them. If they differ, believe the device.

Messages are shown as text. You can also look at a message in its own layout, in a frame that can't
run scripts or fetch anything, so the sender doesn't find out that you opened it. We made a test
message with 17 ways of calling home and none of them got through in Chromium. Tags that can make a
browser look up or connect to a name ahead of time are disabled too. Links work in the text. They
don't work in the layout, because there a link can say one thing and go somewhere else.

The program prints a link with a key in it and doesn't answer anyone who doesn't have the key. The
key comes after the `#`, because a browser doesn't send that part to anyone. We don't use a cookie
because the browser would send it to programs on other ports of the same computer as well. A layout
or an attachment gets a link that works once. Another program running as you can read the mail
anyway, as it can read the everyday key.

### In the desktop app

You can add an inbox to the desktop app at the bottom of the Device page, with the domain and the
claim code. If the inbox is already yours you don't need a code, only the device. Until you add one,
the app doesn't show anything about it.

It still runs as a separate program (`host/inbox/hosted.py`), which the app starts and which ends
with the app. This part reads mail from strangers, so if there's a bug somewhere it's likely to be
attacked there, and it's better if it doesn't have much.

- **It's given** its folder, the server's address, and the everyday key for the inbox's own domain.
  It can't get to the keyring, and it isn't told the key that the keys for other sites are made
  from.
- **When something needs the owner,** it sends the text to the app and the app asks the device.
  That's always done under the inbox's domain, so it can't ask in the name of another site.
- **A new everyday key** is given out from the Device page as it is for any other site, and the mail
  here is then encrypted again. It keeps the earlier keys, encrypted, for mail that's still on the
  server.
- **Only the inbox program connects to the server.** With Go through Tor, the app itself makes no
  connection to it.

That limits the damage but it isn't a wall. A program that has taken over your user account can read
the everyday key from the keyring by itself.


## 7. On a server

Start with a test server and accounts you don't care about. When you're ready to depend on it, get a
domain and a small server that are only for this.

- **DNS** needs an `A` record for the mail host, and an `MX` record for the domain that names it.
- **Port 25** has to be reachable from outside, and some hosts block it. It doesn't matter if they
  block outgoing mail.
- **Your side of it** (`--http`) stays on 127.0.0.1, behind a TLS front or a Tor onion service. An
  onion service doesn't need a certificate, and nobody can take its name away.
- **`--cert`** lets senders encrypt mail on the way in.
- `host/inbox/inbox.service` runs it under systemd as its own user, which can only write to its
  folder.
- **For backups,** each `fetch` also puts an encrypted copy of the server's settings on your
  computer next to the mail. If you lose the server, `restore-server` claims a new one and gives it
  the addresses again. It uses your old approvals where they still count and asks the device for the
  rest. If you make copies of the server's folder, nobody can read the mail from them, but they do
  say who the inbox belongs to and which domains wrote to your held addresses.
- When the certificate is renewed you have to restart it under `inbox.service`, because the
  certificate is handed over at the start.

Then run `domain --accept` on your computer to remember the records as they are now, and `run` to
fetch the mail and keep checking them.


## 8. Private and anonymous use

It's possible to have an inbox that doesn't have anyone's name on it.

- If you use `--proxy tor` at `claim`, everything goes through Tor from then on, including name
  lookups. If Tor is down, it fails. It never connects without it. The server then doesn't find out
  where your laptop is.
- The server keeps no log of who connects, whether that's you or someone sending mail.
- You don't need a browser to sign in.
- The server's resolver finds out which domains signed the mail you get, and the registry gets one
  question a day.
- Your computer asks Cloudflare and Google about the domain's records every few hours, through the
  proxy if there is one. The requests don't say what program they're from.
- It fetches at irregular times, so that there's no pattern in the hours.

We tested it over the real Tor network with the server behind an onion service. Claiming took 6
seconds, fetching 6, releasing 9, and a message of 8.6 MB took 74. Every connection went to Tor and
no name was looked up outside of it. With Tor stopped, everything failed and nothing went around it.

Most of the work in having an anonymous inbox is in how you buy it and set it up, and one slip can
connect it to your name. You'd need a domain and a server from two different companies, paid for
without a name, that you only ever reach through Tor, with an SSH key you use for nothing else.
[ANONYMOUS.md](ANONYMOUS.md) goes through the steps. Nobody has tested them from beginning to end.

You could also keep the server at home and rent one that only passes the connections through. Mail
would then be decrypted at home and the hosting company would see less. That could be added later.


## 9. State

These are built and tested:

- the server, with receiving, sealing, addresses, holding, sessions and STARTTLS
- the client, with claiming, fetching, reading, releasing, replacing a lost computer, a SOCKS proxy
  and the domain watch
- the window in the browser, and the inbox in the desktop app
- senders' signatures, against 80 real messages, the examples of the standard, and another program
  on 26,000 damaged ones
- warnings before the domain or the certificate runs out, and copies of the server's settings
- all of it through the real Tor network
- both implementations of the encryption, against each other and against RFC 8439
- a test server on the internet, which takes mail from outside providers

These are still open:

- The test server has only run for a short time, with throwaway accounts.
- Passing connections through to a machine at home isn't built.
- Sending the occasional reply through a service isn't built.
- Nobody outside the project has reviewed any of it.
