# An inbox without a name

How to set up [the inbox](INBOX.md) so that nothing about it says whose it is.
The software for this is built and tested through a real Tor.  The buying and the living
with it are not, so this is a guide to test and not a proven recipe.


## 1. What it can and cannot do

It can keep a name out of the records.  The domain company, the server company,
the sites and the internet provider each see a part, and no part has the name in
it.

| Who | What they see |
|---|---|
| the domain company | how the domain was paid for, and that it is managed through Tor |
| the server company | mail as it arrives, and Tor collecting it |
| a site | the address, and what is done there |
| the internet provider at home | that Tor is used, and when |

It cannot undo a slip.  One visit without Tor, one coin that leads back to a
person, or one reused password, name or SSH key ties everything to that person,
past and future.  Most people who were found were found that way.

It also cannot hide what ordinary email shows.  The sender's provider has a copy of
each message, and the server company could read a new one before it is sealed.
People who need to talk should use a messenger made for that, and keep the inbox
for sites.


## 2. A place to work from

A computer used for this and nothing else, or a USB stick with
[Tails](https://tails.net), which sends everything through Tor and forgets it all
when it is turned off.  Nothing from another life goes on it, no account, no
file and no browser that is signed in somewhere.

The device needs a seed of its own.  Keys from one seed cannot be linked by their
looks, since every site gets another one, but one seed for both lives means that
whoever finds the words finds both.

This software has not been tested on Tails.  Whether the device's USB port and the page
in the browser work there is the first thing to find out.


## 3. Paying

Cash and coins bought from a person leave the least behind.  Bitcoin bought at an
exchange with an identity card leads straight back through the public record of
payments, and sending it through a few more addresses does not change that.
Monero hides sender and amount by design, though the exchange still knows who
bought it and when.

The domain and the server should not be paid for from the same coins.


## 4. The domain

Registering one normally asks for a name and an address, and giving false ones is
a reason to lose it.  The way around is a company that registers the domain in its
own name and lets the customer use it.  Njalla is the best known.  It takes
an email address or a chat address, and Bitcoin or Monero.

The price of this is control.  The company is the owner on paper, can drop a
customer, and is reported to have done so.  Losing the domain loses the address, and whoever has
it next gets the mail that comes after.

Anything tied to the address should have another way in where the site offers one, such
as recovery codes written on paper.


## 5. The server

The smallest one that any company rents out is enough.  It should be another company
than the domain's, so that one letter does not reach both, and it has to
allow incoming connections on port 25, which is worth asking before paying.

It is only ever reached through Tor, with an SSH key made for it alone.

```
ssh-keygen -t ed25519 -C '' -f ~/.ssh/box
ssh -i ~/.ssh/box -o IdentitiesOnly=yes -o ProxyCommand='nc -X 5 -x 127.0.0.1:9050 %h %p' root@SERVER
```

The empty `-C ''` matters.  Without it the key carries the user's and the
computer's name.

Then the inbox goes on it as in [INBOX.md](INBOX.md) section 7, with an onion
service in place of a web address.  In `/etc/tor/torrc` on the server:

```
HiddenServiceDir /var/lib/tor/inbox
HiddenServicePort 80 127.0.0.1:8025
```

After Tor is restarted, `/var/lib/tor/inbox/hostname` has the address, a long name
that ends in `.onion`.  The holder's side then needs no web server and no
certificate, and the domain gives away nothing but where the mail goes in.

Two DNS records do that, an `A` record for the server and an `MX` record that names
it.


## 6. Claiming it

In the app, Add an inbox takes the domain, the claim code and the onion address,
with Go through Tor ticked.  Or in a terminal:

```
python3 -m inbox.client claim DOMAIN CODE --url http://NAME.onion --proxy tor
```

From then on everything of the inbox's goes through Tor.  If Tor is not running it
fails, and never goes around.  When a key is replaced, the app tells the sites
itself, and the Device page has its own Go through Tor for that.

Sites are visited in Tor Browser, with passwords copied over from the app.  Tor Browser
lets no page reach a program on the same computer, which also keeps sites from finding
out that the app is there.  Signing in with the key itself needs the browser extension
([PASSWORDS.md](PASSWORDS.md) section 6).  The Tor Project advises against any added
extension, since it can make one Tor Browser stand out from the others, so whoever needs
to stay unknown should leave it out.  In another browser the site sees the computer's own
address.


## 7. Living with it

- The laptop is not left on.  A computer that is taken while it runs is open,
  and the hours when an address goes quiet say something about where it is.
- Mail is fetched at irregular times, between 15 and 45 minutes apart through Tor.
  The server still sees when the computer is on at all.
- Two public resolvers are asked about the domain every few hours, through Tor.
- The folder on the computer names the domain, and says when mail came.  Its disk
  has to be encrypted.
- The way someone writes is a trace too, and so are the hours they are awake.
- The domain and the server run out.  The inbox warns ahead of the domain's date, and
  renewing is another payment that must not lead back.


## 8. What is tested

Claiming, fetching, releasing and an 8.6 MB message through a real Tor to an onion
service on the same machine, with every connection watched.  Nothing went around,
also with Tor stopped.

Tails, the companies and this guide from beginning to end are not tested.  Terms and
companies change, and what is said of Njalla is as of December 2026.
