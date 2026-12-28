# The inbox

**Experimental.** This is an email inbox without a password that only your own key can open. It's in
`host/inbox/`. Nothing else depends on it, so you can leave it out.


## 1. Why

Sites that don't know about the key still want an email address, and whoever can open that mailbox
can reset the account. If you rent a mailbox from a provider, there's always some way in besides
your key. There's a password, or a recovery phone number, or a support desk that can be talked into
things. The only way around that is for the mailbox itself to belong to the key.

So this is a small server program that takes mail for one domain and one person. You run your own.
Nobody runs an inbox for anyone else ([PROJECT.md](PROJECT.md) section 3).


## 2. How it works

Mail comes in from anyone by ordinary SMTP. The server encrypts each message to your key as it
arrives and only stores the encrypted one. Your computer signs in with the everyday key, fetches the
encrypted messages and opens them there. They stay encrypted on its disk too.

You need the device for things that shouldn't happen without you. Those are taking over the inbox at
the start, adding or closing an address, releasing mail that's held, and replacing the key of a lost
computer. There's no password to reset, no web mail and no support desk. If you lose everything
else, your words bring back the key and the key opens the inbox.

It only receives mail. If you need to reply, that goes out through a sending service, which has
nothing to do with who can open the inbox.

### Held addresses

Say someone sits down at your laptop while it's unlocked. They could ask a site for a password reset
and read it in your mail. To prevent that, an address can be `held` instead of `open`. You can read
mail to an open address at the next fetch. Mail to a held one waits on the server until you approve
it on the device, which shows the message's number and the sender's domain:

```
inbox release 019b5c1f2a3b77e1 from github.com
```

So for the accounts that matter, you'd sign up with a held address such as `keys@...`. Whoever is at
your laptop can see that GitHub sent something, but they can't read it.

We could have tried to recognize messages that look like password resets and hold only those. That
would be a guess though, and someone could write a message that fools it.

If you don't want a held message, you can have it erased without reading it. That takes the device
as well, because otherwise somebody at your laptop could make a warning disappear. Nobody can bring
it back afterwards. Held mail gets half of the inbox's room at most, so strangers can't fill the
other half with it.

It's the server that makes the mail wait. The mail is encrypted to the everyday key like the rest,
so someone who has both that key and the server's disk can read it. The device has to show the
sender's domain, so the domain stays readable on the server's disk until you release the message.
It's the domain the sender gave, and when it says `(not proven)` nobody has confirmed it.


## 3. The sealing

It's made from secp256k1, SHA-256 and ChaCha20-Poly1305. Bitcoin nodes encrypt their connections
with the same parts (BIP324).

The server needs a public key to encrypt to. If someone could swap that key for theirs, they'd get
your mail. The server already has one key that nobody can swap, which is the everyday public key
`P`. It was set at sign-up and only changes with an owner signature. So the mail key is made from
that, in public, the way Taproot (BIP341) tweaks a key:

```
M = P + TH("authority/inbox/v0/mailkey", P) * G
```

You can make the matching secret the same way from your everyday secret. There's no request for
changing the mail key, so nobody can forge one, and when you replace the everyday key new mail goes
to the new one by itself. `TH` is BIP340's tagged hash.

Each message:

```
e random, E = e*G
key    = TH("authority/inbox/v0/seal", x(e*M) || x(E) || x(M))
sealed = "AKM0" || generation (4 bytes) || x(E) || ChaCha20-Poly1305(key, message)
```

The nonce is zero, which is safe because each key is only used once, and the first 40 bytes are
authenticated with the message. Who sent it, from which machine and when is inside, in the trace
lines. From outside you can see the size, the time it arrived, the generation of the key and, for a
held message, the sender's domain.

After you replace the key, older messages open with the old everyday branch, which the device can
always give again. The computer encrypts them to the new key as it fetches them.

This only depends on the curve, which isn't so for your owner signatures. Someone who records your
encrypted mail now could read it if they break the curve one day. The mail has already gone through
the sender's servers in the open though.


## 4. What it does not protect

**The domain.** Whoever controls the domain's records gets your next message, and the key can't do
anything about that. The computer remembers the records it saw at the start and compares them with
what two public resolvers say, so you'd notice a change, but it can't prevent one. For your account
at the registrar, use a security key, turn on the transfer lock, and pay for years ahead.

**The server.** Each message is readable at the moment it arrives. The hosting company, or someone
who breaks into the server, can read new mail from then on, but not what's already stored. Someone
who can log in to the server gets around held addresses too, so don't keep the SSH key on your
everyday laptop. It's a server on the internet and you have to keep it up to date.

**The way there.** Mail servers offer each other encryption, but a machine in between can remove the
offer. There are records that forbid that (MTA-STS, DANE), and they aren't set up here. The sender
and their provider have a copy in any case.

**Your laptop.** Someone who sits down at it while it's unlocked can read open mail and delete it.
You can bring back a deleted message for seven days, and the inbox shows you the ones that were
deleted from somewhere else, so they can't hide a password reset from you that way. The folder on
the disk also shows the domain, and when each message came and how big it was. The text is
encrypted.

**Lost mail.** A held message is only on the server until you release it, so if the server is lost,
the message is too. Copying it to the computer would defeat the purpose. A server can also withhold
mail. If someone takes the domain, they can get a certificate for it, stand between you and the real
server, and delete messages, though they can't open any.

**Your name.** If you're the only one using the domain, all the accounts signed up with it can be
connected, whatever comes before the @. Anybody can find out which addresses exist by trying them,
since mail for any other is refused, and the inbox's web address says which domain it's for. See
section 8.

**The sites.** If a site also takes a phone number, the account is only as safe as the phone number.

There's no spam filter. One network can leave up to 250 MB or 2,000 messages a day, and what we
refuse for being too big counts too. `postmaster` and `abuse` together can take 5 MB unless you've
set them up yourself.


### Who a message is from

Anyone can write any sender's name on an email. Most real ones also have a signature from the
sender's domain (DKIM), so the inbox checks it and tells you `Really from github.com`, or `Not
proven` and why. The name it shows is the domain that signed.

The public keys for this are in the DNS and change often, so the server has to look them up when the
message arrives. It encrypts what it found along with the message, and your computer checks the
signature. For a held message the server checks as well, and the device shows `from github.com` or
`from github.com (not proven)` before you release it. If the lookup fails you still get the message,
it's just unproven.

This means you have to believe the server about what the DNS said. Someone who has broken into it
can make a fake sender look proven. A real message that somebody forwards to you is still proven.

It's strict about what counts. A signature that leaves out the sender or the subject, covers only
part of the text, or has expired doesn't, and neither does a message with two senders in it. Some
senders don't sign the headers that say how the text is laid out, and whoever passes such a message
on could change those and make it show different words. So the headers only count if they're
ordinary ones and the text itself agrees with them. If it doesn't, the message is `Not proven` and
it tells you that's why. One thing is left that this can't catch. A message can say the same thing
twice, as text and as a page, and then you only see one of them. If somebody else's page was sent
along inside a message, it can be passed on so that its layout shows only that page. The text still
shows what the sender wrote, so go by the text.

These signatures use RSA, and nothing else here does. We only check them, and none of our own keys
depend on RSA.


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
| `discard` | `account`, `ids` (up to 4) or `last`, `sigs` | owner |

The owner signs text, and the device shows it as it is:

```
inbox address NAME open|held|off sequence N
inbox release ID from DOMAIN, ID from DOMAIN (not proven)
inbox discard ID from DOMAIN
inbox discard all N held up to ID
```

The server writes the same text from its own records and checks both owner signatures on it. The
sequence can only go up, so an old approval can't be used again. A release or a discard doesn't need
one, because an id is never used twice. Ids go up with time, so with the last of them the server can
erase everything that was held when you were asked, and nothing that came since.

Deleted messages have some space of their own, and they only count toward the size of the inbox
beyond that. Mail for an address that isn't set up is refused. If you haven't set up any yet, as on
a server that takes the place of a lost one, the sender is told to try again later. `name+anything`
goes to `name`. A mail domain has to have `postmaster`, so that address is open unless you change
it, and so is `abuse`.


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

The page comes from your own computer. It can't come from the server, because someone who broke into
the server could then change the page to steal what it shows. It's three plain files in
`host/inbox/ui/` and one typeface (Inter, under its own license), without a framework, and it
doesn't load anything from anywhere else.

While the device waits for you to approve something, the window shows the same text so you can
compare them. If they differ, believe the device.

Messages are shown as text. You can also look at a message in its own layout, in a frame that can't
run scripts or fetch anything, so the sender doesn't find out that you opened it. We made a test
message with 17 ways of calling home and none of them got through in Chromium. Tags that can make a
browser look up or connect to a name ahead of time, or that hold another page, are disabled too. If
you reach the inbox through Tor we don't offer the layout at all, because it's shown in your
ordinary browser and one mistake there would tell the sender where you are. Links work in the text.
They don't work in the layout, because there a link can say one thing and go somewhere else.

The program prints a link with a key in it and doesn't answer anyone who doesn't have the key. The
key comes after the `#`, because a browser doesn't send that part to anyone. A cookie would have
been simpler, but the browser would send it to programs on other ports of the same computer as well.
A layout or an attachment gets a link that works once. Another program running as you can read the
mail anyway, as it can read the everyday key.

### In the desktop app

You can add an inbox to the desktop app at the bottom of the Device page, with the domain and the
claim code. If the inbox is already yours you don't need a code, only the device. Until you add one,
the app doesn't show anything about it.

This part reads mail from strangers, so it's the part most likely to be attacked. That's why it
still runs as a separate program (`host/inbox/hosted.py`), which the app starts and which ends with
the app. The app gives it its folder, the server's address, and the everyday key for the inbox's own
domain. It can't get to the keyring, and it isn't told the key that the keys for other sites are
made from.

When something needs the owner, it sends the text to the app and the app asks the device. That's
always done under the inbox's domain, so it can't ask in the name of another site. If you replace
the everyday key on the Device page, the app gives it the new one and the mail here is encrypted
again. It keeps the earlier keys, encrypted, for mail that's still on the server. Only this program
connects to the server. With Go through Tor, the app itself makes no connection to it.

A program that has taken over your whole user account can still read the everyday key from the
keyring by itself.


## 7. On a server

Start with a test server and accounts you don't care about. When you're ready to depend on it, get a
domain and a small server that are only for this.

The DNS needs an `A` record for the mail host, and an `MX` record for the domain that names it. Port
25 has to be reachable from outside, and some hosts block it. It doesn't matter if they block
outgoing mail. `--cert` lets senders encrypt mail on the way in.

Your side of it (`--http`) stays on 127.0.0.1, behind a TLS front or a Tor onion service. An onion
service doesn't need a certificate, and nobody can take its name away. The inbox doesn't write down
who connects, but most TLS fronts do unless you turn that off.

`host/inbox/inbox.service` runs it under systemd as its own user, which can only write to its
folder. The certificate is handed over at the start, so you have to restart it when the certificate
is renewed.

Then run `domain --accept` on your computer to remember the records as they are now, and `run` to
fetch the mail and keep checking them.

Each `fetch` also puts an encrypted copy of the server's settings on your computer next to the mail.
If you lose the server, `restore-server` claims a new one and gives it the addresses again. It uses
your old approvals where they still count and asks the device for the rest. You can make copies of
the server's folder too. Nobody can read the mail from them, but they do say who the inbox belongs
to and which domains wrote to your held addresses.


## 8. Private and anonymous use

It's possible to have an inbox that doesn't have anyone's name on it. If you use `--proxy tor` at
`claim`, everything goes through Tor from then on, including name lookups, so the server doesn't
find out where your laptop is. If Tor is down, it fails. It never connects without it. You don't
need a browser to sign in, it fetches at irregular times so that there's no pattern in the hours,
and the server keeps no log of who connects.

Some others still learn a little. The server's resolver finds out which domains signed the mail you
get, and the registry gets one question a day, or one every six hours while it doesn't answer. The
server asks `data.iana.org` which registry that is. Those requests call themselves `inbox`. Your
computer asks Cloudflare and Google about the domain's records every few hours, through the proxy if
there is one. Its requests don't say what program they're from.

We tested it over the real Tor network with the server behind an onion service. Claiming took 6
seconds, fetching 6, releasing 9, and a message of 8.6 MB took 74. Every connection went to Tor and
no name was looked up outside of it. With Tor stopped, everything failed and nothing went around it.

Most of the work is in how you buy it and set it up, and one slip can connect it to your name. You'd
need a domain and a server from two different companies, paid for without a name, that you only ever
reach through Tor, with an SSH key you use for nothing else. [ANONYMOUS.md](ANONYMOUS.md) goes
through the steps. Nobody has tested them from beginning to end.

You could also keep the server at home and rent one that only passes the connections through. Mail
would then be decrypted at home and the hosting company would see less. That isn't built.


## 9. State

What's described here is built and tested, over the real Tor network too. We checked senders'
signatures against 80 real messages, the examples of the standard, and another program on 26,000
damaged ones. The two implementations of the encryption were checked against each other and against
RFC 8439. A test server on the internet takes mail from outside providers, but it's only run for a
short time, with throwaway accounts.

There's no way yet to send the occasional reply through a service. Nobody outside the project has
reviewed any of it.
