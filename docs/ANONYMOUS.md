# An inbox without a name

This is about setting up [the inbox](INBOX.md) so that nothing about it says it's yours. The
software for it is built and has been tested over the real Tor network. Nobody has yet gone out and
bought the domain and server this way and lived with it for a while, so test this guide before you
trust it.


## 1. What it can and cannot do

Your name won't be in anyone's records. The domain company, the server company, the sites and your
internet provider each see one piece of it.

| Who | What they see |
|---|---|
| the domain company | how the domain was paid for, and that it's managed through Tor |
| the server company | mail as it arrives, and Tor collecting it |
| a site | the address, and what you do there |
| your internet provider at home | that you use Tor, and when |

It can't undo a mistake. If you visit once without Tor, pay with a coin that leads back to you, or
use a password, name or SSH key you've used before, then everything is connected to you, including
what you did before. Most people who've been found were found that way.

It also can't make email itself private. The sender's provider has a copy of every message, and the
server company could read a new one before it's encrypted. If you need to talk to someone, use a
messenger that's made for it, and keep the inbox for sites.


## 2. A place to work from

Use a computer that's only for this, or a USB stick with [Tails](https://tails.net), which sends
everything through Tor and forgets it when you turn it off. Don't put anything from the rest of your
life on it, and don't sign in to any of your other accounts there.

Use a separate seed on the device. The keys for different sites can't be connected by looking at
them, but if you use one seed for both and someone finds the words, they've found both.

The software hasn't been tested on Tails yet. The first things to find out are whether the device's
USB port works there, and whether the page in the browser does.


## 3. Paying

Cash, or coins you bought from a person, leave the least behind. If you bought bitcoins at an
exchange that has your ID, the public record of payments leads straight back to it, and sending them
through a few more addresses doesn't change that. Monero hides the sender and the amount, although
the exchange still knows who bought it and when.

Don't pay for the domain and the server with the same coins, or you've connected the two.


## 4. The domain

To register a domain you normally have to give a name and address, and if you give a false one
that's a reason to take the domain away. The way around it is a company that registers the domain in
its own name and lets you use it. The best known is Njalla. It only asks for an email or chat
address, and takes Bitcoin or Monero.

The trouble is that the company is then the owner on paper. It can drop you as a customer, and there
are reports that it has done that to people. If you lose the domain you lose the address, and
whoever gets it next gets your mail.

So if a site offers another way in, such as recovery codes, write those down on paper.


## 5. The server

The smallest one a company rents out is enough. Use a different company than for the domain, so that
one letter to one company doesn't get someone both. It has to allow incoming connections on port 25,
so ask before you pay.

Only ever connect to it through Tor, with an SSH key you've made just for it.

```
ssh-keygen -t ed25519 -C '' -f ~/.ssh/box
ssh -i ~/.ssh/box -o IdentitiesOnly=yes -o ProxyCommand='nc -X 5 -x 127.0.0.1:9050 %h %p' root@SERVER
```

Don't leave out the empty `-C ''`. Without it, the key has your user name and your computer's name
in it.

Then put the inbox on it as in [INBOX.md](INBOX.md) section 7, with an onion service in place of a
web address. In `/etc/tor/torrc` on the server:

```
HiddenServiceDir /var/lib/tor/inbox
HiddenServicePort 80 127.0.0.1:8025
```

After you restart Tor, the address is in `/var/lib/tor/inbox/hostname`. It's a long name that ends
in `.onion`. You don't need a web server or a certificate for your side of it, and all the domain
gives away is where the mail goes in.

That takes two DNS records, an `A` record for the server and an `MX` record that names it.


## 6. Claiming it

In the app, choose Add an inbox, enter the domain, the claim code and the onion address, and tick Go
through Tor. You can also do it in a terminal:

```
python3 -m inbox.client claim DOMAIN CODE --url http://NAME.onion --proxy tor
```

From then on, everything the inbox does goes through Tor. If Tor isn't running it fails, and it
never connects directly instead. Replacing a key is separate, because there the app contacts the
sites itself. The Device page has its own Go through Tor for that.

Visit sites in Tor Browser and copy the passwords over from the app. Tor Browser doesn't let a page
reach programs on your computer, so sites can't find out that you have the app. To sign in with the
key itself you'd need the browser extension ([PASSWORDS.md](PASSWORDS.md) section 6). The Tor
Project advises against adding any extension, since it can make your Tor Browser stand out from the
others, so leave it out if you need to stay unknown. If you use another browser, the site sees your
computer's real address.


## 7. Living with it

- Don't leave the laptop on. If someone takes it while it's running, it's open to them. The hours
  when an address goes quiet also say something about where you are.
- Mail is fetched at irregular times, 15 to 45 minutes apart through Tor. The server can still see
  when your computer is on at all.
- It asks two public resolvers about the domain every few hours, through Tor.
- The folder on your computer names the domain and says when mail came, so the disk has to be
  encrypted.
- How you write can give you away, and so can the hours you're awake.
- The domain and the server have to be renewed. You're warned before the domain's date. Each renewal
  is another payment that must not lead back to you.


## 8. What is tested

We've tested claiming, fetching, releasing and an 8.6 MB message over the real Tor network, to an
onion service on the same machine, while watching every connection. Nothing went around Tor, and
nothing did when we stopped Tor either.

We haven't tested Tails, any of the companies, or this guide from beginning to end. Companies change
their terms, and what it says about Njalla is as of December 2026.
